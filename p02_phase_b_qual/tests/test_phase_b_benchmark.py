"""Comprehensive inert unit, regression (A–H), real XML roundtrip, and real-sampling tracemalloc <= 2 MiB suite."""

import atexit
from contextlib import contextmanager
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import tracemalloc
import unittest
from unittest import mock
import zipfile

QUAL_DIR = Path(__file__).resolve().parents[1]
REPO_DIR = QUAL_DIR.parent
sys.path.insert(0, str(QUAL_DIR))

import fanin  # noqa: E402
import measure  # noqa: E402
import preflight_cgroup as pcg  # noqa: E402


CANDIDATE_SANDBOX_PATH = QUAL_DIR / 'candidate_sonar_sandbox.py'
OFFLINE_WORKFLOW_PATH = REPO_DIR / 'offline_workflow' / 'p02-phase-b-4vcpu-qual.yml'
SERIAL_SANDBOX_SHA256 = pcg.SNAPSHOT_SERIAL_SANDBOX_SHA256
EXPECTED_CAND_SHA = pcg.EXPECTED_CANDIDATE_SANDBOX_SHA256
EXPECTED_RC_SHA = pcg.EXPECTED_ROOT_CONTROLLER_SHA256
EXPECTED_RB_SHA = pcg.EXPECTED_ROOT_BOOTSTRAP_SHA256


EXACT_9FAF_SONAR_COVERAGE_SHA256 = '585d2498c6896cb18e182e8b83c2b68c9e7093f08a9e7133db1cda585f363225'
EXACT_9FAF_TOOLING_PINS = {
    'tools/ci/sonar_sandbox.py': pcg.SNAPSHOT_SERIAL_SANDBOX_SHA256,
    'tools/ci/core_coverage.py': pcg.SNAPSHOT_CORE_COVERAGE_SHA256,
    'tools/ci/sonar_coverage.py': EXACT_9FAF_SONAR_COVERAGE_SHA256,
    'tools/ci/sonar-project.properties': pcg.SNAPSHOT_SONAR_PROPERTIES_SHA256,
}
_TOOLING_MODULES = (
    'core_coverage', 'sonar_c', 'sonar_checkout', 'sonar_cloud', 'sonar_coverage',
    'sonar_exec', 'sonar_go', 'sonar_js', 'sonar_r5_python_copy', 'sonar_r5_roles',
    'sonar_r5_source', 'sonar_r5_stage', 'sonar_sandbox', 'sonar_state',
)


def _locate_git_object_store() -> Path:
    """Locate a read-only Git object store containing pinned SNAPSHOT_COMMIT+SNAPSHOT_TREE (NEVER imports its working tree)."""
    candidates = [REPO_DIR]
    env_repo = os.environ.get('OC_SANDBOX_REPO', '').strip()
    if env_repo:
        candidates.append(Path(env_repo))
    candidates.append(Path('/home/bruck/oc-sandbox'))
    for cand in candidates:
        if not cand.exists():
            continue
        phys = cand.resolve(strict=True)
        rev = subprocess.run(
            ['/usr/bin/git', '-C', str(phys), 'rev-parse', f'{pcg.SNAPSHOT_COMMIT}^{{commit}}', f'{pcg.SNAPSHOT_COMMIT}^{{tree}}'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )
        if rev.returncode == 0 and rev.stdout == f'{pcg.SNAPSHOT_COMMIT}\n{pcg.SNAPSHOT_TREE}\n'.encode('ascii'):
            return phys
    raise RuntimeError(f'Unable to locate read-only Git object store containing {pcg.SNAPSHOT_COMMIT} commit/tree')


def _verify_exact_9faf_tree(source_dir: Path) -> Path:
    """Verify source_dir on-disk tooling bytes match exact pinned SNAPSHOT_COMMIT Git blobs (refuses changed working tree)."""
    phys = source_dir.resolve(strict=True)
    for rel, expected_sha in EXACT_9FAF_TOOLING_PINS.items():
        fp = phys / rel
        if not fp.is_file():
            raise ValueError(f'Missing pinned snapshot file: {rel}')
        actual = hashlib.sha256(fp.read_bytes()).hexdigest()
        if actual != expected_sha:
            raise ValueError(f'Pinned snapshot mismatch for {rel}: {actual} != {expected_sha}')
    return phys


def _export_exact_9faf_source(dst: Path) -> Path:
    """Materialize a clean git archive export of exact SNAPSHOT_COMMIT and authenticate its pinned tooling bytes."""
    git_store = _locate_git_object_store()
    dst.mkdir(mode=0o700)
    arch = subprocess.run(
        ['/usr/bin/git', '-C', str(git_store), 'archive', '--format=tar', pcg.SNAPSHOT_COMMIT],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
    )
    import tarfile
    with tarfile.open(fileobj=io.BytesIO(arch.stdout), mode='r:') as tf:
        tf.extractall(path=dst, filter='data')
    return _verify_exact_9faf_tree(dst)


def _checkout_exact_9faf_git(dst: Path) -> Path:
    """Materialize an isolated clean detached Git checkout of exact SNAPSHOT_COMMIT offline from the local object store."""
    git_store = _locate_git_object_store()
    dst.mkdir(mode=0o700)
    git_env = {
        'PATH': '/usr/bin:/bin',
        'LANG': 'C',
        'GIT_CONFIG_NOSYSTEM': '1',
        'GIT_CONFIG_GLOBAL': '/dev/null',
        'GIT_TERMINAL_PROMPT': '0',
    }
    subprocess.run(['/usr/bin/git', '-C', str(dst), 'init', '-q'], env=git_env, check=True)
    subprocess.run(
        ['/usr/bin/git', '-C', str(dst), '-c', 'core.hooksPath=/dev/null', 'fetch', '-q', '--no-tags', '--depth', '1', str(git_store), pcg.SNAPSHOT_COMMIT],
        env=git_env, check=True,
    )
    subprocess.run(
        ['/usr/bin/git', '-C', str(dst), '-c', 'core.hooksPath=/dev/null', 'checkout', '-q', '--detach', 'FETCH_HEAD'],
        env=git_env, check=True,
    )
    return _verify_exact_9faf_tree(dst)


def _bind_exact_9faf_modules(clean_src: Path, names: tuple[str, ...]) -> dict:
    """Import requested tools/ci modules strictly from verified clean_src, evicting any foreign sys.modules entries."""
    import importlib
    phys = _verify_exact_9faf_tree(clean_src)
    tooling_dir = (phys / 'tools' / 'ci').resolve(strict=True)
    tooling_str = str(tooling_dir)

    # Evict any cached tools/ci module loaded from a different directory (e.g. a changed working tree)
    for mod_name in _TOOLING_MODULES:
        existing = sys.modules.get(mod_name)
        if existing is not None:
            ex_file = getattr(existing, '__file__', None)
            if not isinstance(ex_file, str) or Path(ex_file).resolve(strict=False).parent != tooling_dir:
                sys.modules.pop(mod_name, None)

    sys.path[:] = [p for p in sys.path if not (p.endswith('/tools/ci') and p != tooling_str)]
    if tooling_str not in sys.path:
        sys.path.insert(0, tooling_str)

    loaded = {}
    for mod_name in names:
        mod = importlib.import_module(mod_name)
        mod_path = Path(mod.__file__).resolve(strict=True)
        if mod_path.parent != tooling_dir:
            raise ValueError(f'Imported {mod_name} from unexpected origin {mod_path} (expected {tooling_dir})')
        rel = f'tools/ci/{mod_name}.py'
        if rel in EXACT_9FAF_TOOLING_PINS:
            actual = hashlib.sha256(mod_path.read_bytes()).hexdigest()
            if actual != EXACT_9FAF_TOOLING_PINS[rel]:
                raise ValueError(f'Imported {mod_name} bytes do not match exact snapshot pin')
        loaded[mod_name] = mod
    return loaded


class _TrulyUnmarkableInterrupt(InterruptedError):
    """Exception rejecting custom marker attributes while allowing CPython traceback/chaining fields."""

    _BUILTIN_EXC_ATTRS = frozenset({'__traceback__', '__cause__', '__context__', '__suppress_context__', '__notes__'})

    def __setattr__(self, name, value):
        if name in self._BUILTIN_EXC_ATTRS:
            return super().__setattr__(name, value)
        raise AttributeError(f'Unmarkable exception rejects custom attribute {name!r}')


def _make_proc_stat(pid: int, state: str, ppid: int, sid: int, starttime: int) -> str:
    fields = ['0'] * 20
    fields[0] = state
    fields[1] = str(ppid)
    fields[3] = str(sid)
    fields[19] = str(starttime)
    return f'{pid} (python3) ' + ' '.join(fields) + '\n'


def _make_fake_proc_and_cg(root: Path, init_pid: int, init_start: int, cg_rel: str, profile: pcg.RoleProfile | None = None):
    proc = root / 'proc'
    cg_root = root / 'cgroup'
    (proc / 'self').mkdir(parents=True)
    (proc / 'self' / 'cgroup').write_text('0::/system.slice/hosted-compute-agent.service\n', encoding='ascii')
    cg_dir = cg_root / cg_rel.lstrip('/')
    cg_dir.mkdir(parents=True)
    (cg_dir / 'cgroup.controllers').write_text('cpu memory pids\n', encoding='ascii')
    if profile is not None:
        (cg_dir / 'cpu.max').write_text(f'{profile.cpu_max}\n', encoding='ascii')
        (cg_dir / 'memory.max').write_text(f'{profile.memory_max}\n', encoding='ascii')
        (cg_dir / 'pids.max').write_text(f'{profile.pids_max}\n', encoding='ascii')
    (cg_dir / 'memory.peak').write_text('761856\n', encoding='ascii')
    (cg_dir / 'pids.peak').write_text('4\n', encoding='ascii')
    (cg_dir / 'memory.current').write_text('524288\n', encoding='ascii')
    (cg_dir / 'pids.current').write_text('2\n', encoding='ascii')
    (cg_dir / 'cpu.stat').write_text('usage_usec 4371\nuser_usec 0\nsystem_usec 4371\n', encoding='ascii')
    (cg_dir / 'cgroup.procs').write_text(f'{init_pid}\n', encoding='ascii')

    p_init = proc / str(init_pid)
    (p_init / 'ns').mkdir(parents=True)
    (p_init / 'ns' / 'pid').write_text('', encoding='ascii')
    (p_init / 'stat').write_bytes(_make_proc_stat(init_pid, 'S', 1, init_pid, init_start).encode('ascii'))
    (p_init / 'cgroup').write_text(f'0::{cg_rel}\n', encoding='ascii')
    return proc, cg_root, cg_dir


def _add_fake_proc(proc: Path, init_pid: int, pid: int, ppid: int, sid: int, starttime: int, cmdline: bytes, *, foreign_ns: bool = False):
    pdir = proc / str(pid)
    (pdir / 'ns').mkdir(parents=True, exist_ok=True)
    if foreign_ns:
        (pdir / 'ns' / 'pid').write_text('foreign', encoding='ascii')
    else:
        target = proc / str(init_pid) / 'ns' / 'pid'
        ns_path = pdir / 'ns' / 'pid'
        if ns_path.exists():
            ns_path.unlink()
        os.link(target, ns_path)
    (pdir / 'stat').write_bytes(_make_proc_stat(pid, 'S', ppid, sid, starttime).encode('ascii'))
    (pdir / 'cmdline').write_bytes(cmdline)


def _worker_cmd(basename: str) -> bytes:
    args = [
        '/measure/venv/bin/python', '-IB', '/inputs/measure.py', 'run', '--append',
        '-m', 'unittest', 'discover', '-s', 'tests', '-t', 'tests', f'--pattern={basename}',
    ]
    return ('\x00'.join(args) + '\x00').encode('ascii')


def _zip_bytes(entries: list[tuple[str, bytes, int | None]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data, mode in entries:
            info = zipfile.ZipInfo(name)
            if mode is not None:
                info.external_attr = mode << 16
            zf.writestr(info, data)
    return buf.getvalue()


_REAL_9FAF_FIXTURE = None


def _get_real_9faf_xml_fixture() -> dict:
    """Lazily materialize one clean detached SNAPSHOT_COMMIT Git checkout + minimally complete source-bound XMLs for tests."""
    global _REAL_9FAF_FIXTURE
    if _REAL_9FAF_FIXTURE is not None and _REAL_9FAF_FIXTURE['git_dir'].is_dir():
        return _REAL_9FAF_FIXTURE
    tmp_root = Path(tempfile.mkdtemp(prefix='oc-v6-9faf-fixture-')).resolve(strict=True)
    atexit.register(lambda p=tmp_root: shutil.rmtree(p, ignore_errors=True))
    git_dir = _checkout_exact_9faf_git(tmp_root / 'repo')
    canon_fn, derived = pcg.build_authenticated_canonicalizer(git_dir, verify_git_head=True)
    loaded, _ = pcg.authenticate_and_load_tooling(git_dir, ('core_coverage', 'sonar_coverage'), verify_git_head=False)
    wheel = loaded['core_coverage']
    coverage = loaded['sonar_coverage']
    measured = wheel.measured_files(git_dir)
    required, _empty = measured

    def _make_framed(group_name: str) -> bytes:
        parts = []
        for rel in sorted(required):
            if not wheel.reported_by(group_name, rel):
                continue
            if rel in wheel.CORES:
                line_xml = '<line number="1" hits="1" branch="true" condition-coverage="100% (2/2)"/>'
            else:
                line_xml = '<line number="1" hits="1"/>'
            parts.append(f'<class filename="{rel}"><lines>{line_xml}</lines></class>')
        body = '<coverage><packages><package><classes>' + ''.join(parts) + '</classes></package></packages></coverage>'
        return coverage.REPORT_HEADER + body.encode('utf-8')

    root_framed = _make_framed('root')
    dash_framed = _make_framed('own')
    canon_out = canon_fn({'root.xml': root_framed, 'dashboard.xml': dash_framed})
    _REAL_9FAF_FIXTURE = {
        'git_dir': git_dir,
        'root.xml': root_framed,
        'dashboard.xml': dash_framed,
        'report.xml': canon_out['report.xml'],
        'derived': derived,
        'canonicalizer': canon_fn,
    }
    return _REAL_9FAF_FIXTURE


C2_VALID_STUB_XML = (
    b'OC-COVERAGE-XML\n'
    b'<coverage><packages><package><classes>'
    b'<class filename="oc_bridge_merge.py"><lines>'
    b'<line number="1" hits="1"/><line number="2" hits="3"/>'
    b'</lines></class></classes></package></packages></coverage>'
)


def _valid_observer_record(profile: pcg.RoleProfile, *, extra=None) -> dict:
    cid = 'a' * 64
    scope = f'/user.slice/libpod-{cid}.scope'
    is_c1 = profile.name == 'control_c1'
    is_c2 = profile.name == 'control_c2'
    is_cand_root = profile.name == 'candidate_root'
    if is_cand_root:
        derived = _get_real_9faf_xml_fixture()['derived']
        r_workers = sorted(
            w for w in derived.get('root_worker_basenames', ()) if w != pcg.GOOGLE_SERIAL_BASENAME
        )
        four_names = r_workers[:4] if len(r_workers) >= 4 else [
            'test_a.py', 'test_b.py', 'test_c.py', 'test_d.py',
        ]
        min_pids = 5
        seen_wc = 5
    elif is_c1:
        four_names = sorted(f'test_c1_worker_{i}.py' for i in range(1, 5))
        min_pids = 5
        seen_wc = 4
    elif is_c2:
        four_names = None
        min_pids = 3
        seen_wc = 3
    else:
        four_names = None
        min_pids = 2
        seen_wc = 0
    rec = {
        'profile': profile.name,
        'passed': True,
        'reason': 'ok',
        'container_id': cid,
        'container_cgroup': scope,
        'container_cgroup_scope': scope,
        'container_cgroup_leaf': None,
        'dedicated_cgroup': True,
        'controllers_present': ['cpu', 'memory', 'pids'],
        'expected_limits': {
            'cpu.max': profile.cpu_max,
            'memory.max': profile.memory_max,
            'pids.max': profile.pids_max,
        },
        'observed_limits': {
            'cpu.max': profile.cpu_max,
            'memory.max': profile.memory_max,
            'pids.max': profile.pids_max,
        },
        'observed_peaks': {
            'memory.peak': '761856',
            'pids.peak': str(min_pids),
            'cpu.stat': 'usage_usec 4371',
        },
        'memory_current_max': 524288,
        'pids_current_max': min_pids,
        'discovery_attempts': 1,
        'discovery_ms': 1.0,
        'inspect_calls_total': 2,
        'discovery_bytes_read': 160,
        'live_ticks': 4,
        'accepted_live_ticks': 4,
        'max_pids_seen': min_pids,
        'recensus_count': 0,
        'observer_bytes_read': 16384,
        'observer_max_tick_bytes': 2048,
        'active_parallel_peak': 2 if is_c2 else (4 if profile.expects_controller_exec else 0),
        'four_workers_first_seen_ns': None if is_c2 else (1_000_000_000 if profile.expects_controller_exec else None),
        'four_workers_names': four_names,
        'last_parallel_worker_seen_ns': 1_300_000_000 if profile.expects_controller_exec else None,
        'google_serial_first_seen_ns': (2_200_000_000 if is_c2 else (1_900_000_000 if profile.name == 'candidate_root' else None)),
        'seen_worker_count': seen_wc,
        'unknown_worker_count': 0,
        'c1_signal_sent': is_c1,
        'orphan_reparented_seen': is_c2,
        'orphan_last_seen_ns': 1_600_000_000 if is_c2 else None,
        'last_live_ns': 2_600_000_000 if is_c2 else 2_200_000_000,
        'container_exit_ns': 2_700_000_000 if is_c2 else 2_250_000_000,
        'exit_tail_scope': 'post_exit_before_cgroup_teardown',
        'exit_tail_gap_ms': 0.0,
        'final_procs_empty': True,
        'post_pidfd_recheck_passed': True,
        'controller_exec_verified': True,
        'container_cgroup_retired': True,
    }
    if extra:
        rec.update(extra)
    return rec


def _make_hosted(workflow_sha: str) -> dict:
    return {
        'run_id': '50001',
        'run_attempt': '1',
        'github_sha': 'f' * 40,
        'workflow_path': pcg.PUBLIC_WORKFLOW_PATH,
        'workflow_sha256': workflow_sha,
        'github_repository': pcg.PUBLIC_REPO,
        'github_event_name': 'push',
        'github_ref': pcg.PUBLIC_BRANCH_REF,
        'runner_environment': pcg.HOST_ENV,
        'image_os': pcg.SNAPSHOT_IMAGE_OS,
        'image_version': '20261215.1.0',
        'cpu_count': 4,
        'sched_affinity_count': 4,
    }


def _valid_store_config_equivalence() -> dict:
    return {
        'containers_conf': pcg.EXPECTED_CONTAINERS_CONF,
        'storage_conf_nonpath': list(pcg.EXPECTED_STORAGE_CONF_NONPATH),
        'env_keys': list(pcg.EXPECTED_STORE_ENV_KEYS),
        'dbus_address': 'unix:path=/run/user/1000/bus',
        'path': '/usr/bin:/bin',
        'lang': 'C',
        'xdg_is_private_subdir': True,
        'flags_nonpath': [pcg.PODMAN, '--root', '--runroot', '--tmpdir', '--storage-driver=vfs', '--events-backend=file'],
    }


def _valid_inputs_manifest(arm: str, *, root_controller_sha: str = EXPECTED_RC_SHA) -> dict:
    derived = _get_real_9faf_xml_fixture()['derived']
    common = derived.get('common_inputs_manifest')
    if common is not None:
        manifest = dict(common)
    else:
        manifest = {
            'coverage-7.11.0-py3-none-any.whl': '1' * 64,
            'requirements.txt': '2' * 64,
            'measure.py': '3' * 64,
            'coverage.ini': '4' * 64,
            'own.ini': '5' * 64,
        }
    if arm == 'candidate':
        manifest['root-controller.py'] = root_controller_sha
    return manifest


def _recompute_arm_timings(rec: dict) -> dict:
    """Recompute coherent derived parent/control timing totals after mutating any component duration."""
    t = rec['timings']
    t['root_only_ns'] = t['root_pull_ns'] + t['root_measure_ns']
    t['dashboard_only_ns'] = t['own_pull_ns'] + t['own_measure_ns']
    t['arm_comparable_ns'] = t['root_only_ns'] + t['dashboard_only_ns'] + t['store_cleanup_ns']
    if rec.get('arm') == 'candidate' and isinstance(rec.get('controls'), dict):
        for cn in ('c1', 'c2'):
            ce = rec['controls'].get(cn)
            if isinstance(ce, dict) and all(type(ce.get(k)) is int for k in ('pull_ns', 'container_ns', 'cleanup_ns')):
                ce['total_ns'] = ce['pull_ns'] + ce['container_ns'] + ce['cleanup_ns']
                t[f'{cn}_ns'] = ce['total_ns']
    t['full_job_elapsed_ns'] = t['arm_comparable_ns'] + t['c3_ns'] + t['c1_ns'] + t['c2_ns'] + 500_000
    return rec


def _make_complete_arm_receipt(
    arm: str, workflow_sha: str, root_xml: bytes, dash_xml: bytes, rep_xml: bytes, *,
    root_pull=1_000_000_000, root_meas=5_000_000_000, own_pull=500_000_000, own_meas=2_000_000_000, cleanup=200_000_000,
) -> dict:
    root_only = root_pull + root_meas
    dash_only = own_pull + own_meas
    comp = root_only + dash_only + cleanup
    c3_ns = 100_000_000
    c1_ns = 3_700_000_000 if arm == 'candidate' else 0
    c2_ns = 4_700_000_000 if arm == 'candidate' else 0
    sv_labels = pcg.EXPECTED_STATVFS_CHECKPOINTS_SERIAL if arm == 'serial' else pcg.EXPECTED_STATVFS_CHECKPOINTS_CANDIDATE
    inputs_manifest = _valid_inputs_manifest(arm)
    inputs_sha = hashlib.sha256(measure.json_bytes(inputs_manifest)).hexdigest()
    derived = _get_real_9faf_xml_fixture()['derived']
    root_prof = pcg.CANDIDATE_ROOT_PROFILE if arm == 'candidate' else pcg.SERIAL_ROOT_PROFILE
    dash_prof = pcg.CANDIDATE_DASHBOARD_PROFILE if arm == 'candidate' else pcg.SERIAL_DASHBOARD_PROFILE
    rec = {
        'schema_version': 'phase-b-arm-v1',
        'arm': arm,
        'passed': True,
        'refusal_reason': None,
        'stderr_category': 'none',
        'cleanup_state': 'retired_clean',
        'hosted': _make_hosted(workflow_sha),
        'source': {'commit': pcg.SNAPSHOT_COMMIT, 'tree': pcg.SNAPSHOT_TREE},
        'effective_profile': {
            'cgroup_manager': 'systemd',
            'storage_driver': 'vfs',
            'two_image_vfs_retained': True,
            'retire_serial_root_image': False,
            'controls_post_main_isolated': arm == 'candidate',
        },
        'store_config_equivalence': _valid_store_config_equivalence(),
        'role_evidence': {
            'root': {
                'image': {
                    'ref': pcg.SNAPSHOT_ROOT_IMAGE_REF,
                    'leaf_manifest': pcg.SNAPSHOT_ROOT_LEAF_MANIFEST,
                    'config_digest': pcg.SNAPSHOT_ROOT_IMAGE_CONFIG,
                    'os': 'linux', 'arch': 'amd64', 'layers': 7,
                },
                'command': {
                    'jobs': derived['root_jobs_count'],
                    'roster_sha256': derived['root_roster_sha256'],
                    'script_sha256': EXPECTED_RB_SHA if arm == 'candidate' else pcg.SNAPSHOT_SERIAL_TEST_SCRIPT_SHA256,
                    'cpus': root_prof.cpus, 'pids': root_prof.pids, 'memory': root_prof.memory_flag,
                    'timeout': 1200, 'pull_timeout': 600, 'output_limit': pcg.REPORT_LIMIT,
                },
            },
            'dashboard': {
                'image': {
                    'ref': pcg.SNAPSHOT_OWN_IMAGE_REF,
                    'leaf_manifest': pcg.SNAPSHOT_OWN_LEAF_MANIFEST,
                    'config_digest': pcg.SNAPSHOT_OWN_IMAGE_CONFIG,
                    'os': 'linux', 'arch': 'amd64', 'layers': 7,
                },
                'command': {
                    'jobs': 1,
                    'roster_sha256': derived['own_roster_sha256'],
                    'script_sha256': pcg.SNAPSHOT_SERIAL_TEST_SCRIPT_SHA256,
                    'cpus': dash_prof.cpus, 'pids': dash_prof.pids, 'memory': dash_prof.memory_flag,
                    'timeout': 1200, 'pull_timeout': 600, 'output_limit': pcg.REPORT_LIMIT,
                },
            },
        },
        'inputs_manifest': inputs_manifest,
        'inputs_manifest_count': len(inputs_manifest),
        'inputs_sha256': inputs_sha,
        'statvfs_checkpoints': [{'label': lb, 'available_bytes': 10**9, 'free_bytes': 10**9, 'total_bytes': 2 * 10**9} for lb in sv_labels],
        'two_image_vfs_fit_verdict': {'passed': True, 'reason': 'two_image_vfs_retained_through_dashboard'},
        'launches': {
            'root': _valid_observer_record(pcg.CANDIDATE_ROOT_PROFILE if arm == 'candidate' else pcg.SERIAL_ROOT_PROFILE),
            'dashboard': _valid_observer_record(pcg.CANDIDATE_DASHBOARD_PROFILE if arm == 'candidate' else pcg.SERIAL_DASHBOARD_PROFILE),
        },
        'c3': {
            'passed': True,
            'pre_teardown_containers_empty': True,
            'observed_image_configs': sorted([pcg.SNAPSHOT_ROOT_IMAGE_CONFIG, pcg.SNAPSHOT_OWN_IMAGE_CONFIG]),
            'expected_image_configs': sorted([pcg.SNAPSHOT_ROOT_IMAGE_CONFIG, pcg.SNAPSHOT_OWN_IMAGE_CONFIG]),
            'c3_ns': c3_ns,
        },
        'controls': {},
        'timings': {
            'root_pull_ns': root_pull,
            'root_measure_ns': root_meas,
            'root_only_ns': root_only,
            'own_pull_ns': own_pull,
            'own_measure_ns': own_meas,
            'dashboard_only_ns': dash_only,
            'retire_ns': 0,
            'store_cleanup_ns': cleanup,
            'c3_ns': c3_ns,
            'c1_ns': c1_ns,
            'c2_ns': c2_ns,
            'arm_comparable_ns': comp,
            'full_job_elapsed_ns': comp + c3_ns + c1_ns + c2_ns + 500_000,
        },
        'retirement': {
            'store_retired': True,
            'store_root_lstat_enoent': True,
            'store_runtime_lstat_enoent': True,
            'copy_slot_retired': True,
        },
        'reports': {
            'root.xml': {'size': len(root_xml), 'sha256': hashlib.sha256(root_xml).hexdigest()},
            'dashboard.xml': {'size': len(dash_xml), 'sha256': hashlib.sha256(dash_xml).hexdigest()},
            'report.xml': {'size': len(rep_xml), 'sha256': hashlib.sha256(rep_xml).hexdigest()},
        },
    }
    if arm == 'serial':
        rec['serial_sandbox_sha256'] = SERIAL_SANDBOX_SHA256
    if arm == 'candidate':
        rec['candidate_sandbox_sha256'] = EXPECTED_CAND_SHA
        rec['root_controller_sha256'] = EXPECTED_RC_SHA
        rec['root_bootstrap_sha256'] = EXPECTED_RB_SHA
        rec['controls'] = {
            'c1': {
                'passed': True, 'cleanup_state': 'retired_clean', 'exit_code': 1, 'stdout_empty': True, 'stderr_category': 'none',
                'settled_disk_space_observed': False,
                'pull_ns': 500_000_000, 'container_ns': 3_000_000_000, 'cleanup_ns': 200_000_000, 'total_ns': c1_ns,
                'store_retired_enoent': True, 'observer': _valid_observer_record(pcg.CONTROL_C1_PROFILE),
            },
            'c2': {
                'passed': True, 'cleanup_state': 'retired_clean', 'exit_code': 0, 'stdout_empty': False, 'stderr_category': 'none',
                'settled_disk_space_observed': False,
                'pull_ns': 500_000_000, 'container_ns': 4_000_000_000, 'cleanup_ns': 200_000_000, 'total_ns': c2_ns,
                'store_retired_enoent': True, 'xml_verified': True, 'stub_line2_hits': 3,
                'observer': _valid_observer_record(pcg.CONTROL_C2_PROFILE),
            },
        }
    return rec


class _FakePoller:
    """Inert pidfd poller yielding scripted event sequences per poll() call."""

    def __init__(self, scripted_events):
        self._script = list(scripted_events)
        self._fd = None

    def register(self, fd, _mask):
        self._fd = fd

    def poll(self, _timeout_ms=None):
        if not self._script:
            return []
        ev = self._script.pop(0)
        if ev is None:
            return []
        return [(self._fd, ev)]


# ==============================================================================
# Core A6 Budget & Bounded Reader Tests
# ==============================================================================


class TestAllAttemptBudgetAndPositiveSizeEOF(unittest.TestCase):
    def test_complete_file_positive_eof_and_zero_overshoot(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'f.txt'
            p.write_bytes(b'a' * 63)
            budget = pcg.ObserverBudget(pcg.SERIAL_ROOT_PROFILE)
            budget.begin_tick()
            data = pcg._read_complete_bounded_file(p, 64, budget=budget, pool='live')
            self.assertEqual(data, b'a' * 63)
            self.assertEqual(budget.bytes_read, 63)

            p.write_bytes(b'b' * 100)
            read_counts = []
            orig_read = os.read

            def spy_read(fd, n):
                read_counts.append(n)
                self.assertGreater(n, 0, 'os.read(fd, 0) is strictly forbidden')
                return orig_read(fd, n)

            with mock.patch('preflight_cgroup.os.read', side_effect=spy_read):
                with self.assertRaises(pcg.FileReadLimitError):
                    pcg._read_complete_bounded_file(p, 64, budget=budget, pool='live')
            self.assertEqual(sum(read_counts), 64)
            self.assertEqual(budget.bytes_read, 63 + 64)

    def test_prefix_reader_stops_at_128_without_eof_and_never_calls_read_zero(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'cmdline'
            p.write_bytes(pcg.CONTROLLER_PREFIX_4ARGS + b'x' * 4000)
            budget = pcg.ObserverBudget(pcg.CANDIDATE_ROOT_PROFILE)
            budget.begin_tick()
            read_counts = []
            orig_read = os.read

            def spy_read(fd, n):
                self.assertGreater(n, 0)
                chunk = orig_read(fd, min(n, 37))
                read_counts.append(len(chunk))
                return chunk

            with mock.patch('preflight_cgroup.os.read', side_effect=spy_read):
                pref = pcg._read_bounded_prefix(p, 128, budget=budget, pool='live')
            self.assertEqual(len(pref), 128)
            self.assertTrue(pref.startswith(pcg.CONTROLLER_PREFIX_4ARGS))
            self.assertEqual(sum(read_counts), 128)
            self.assertEqual(budget.bytes_read, 128)

    def test_inspect_599_plus_1_and_combined_stdout_stderr_bound(self):
        calls = {'n': 0}

        def fake_runner(cmd, *, env, cwd, timeout, limit, charge_fn=None):
            calls['n'] += 1
            if charge_fn:
                charge_fn(64)
            return 1, b'', b'not yet'

        obs = pcg.PhaseBObserver(
            pcg.SERIAL_ROOT_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=Path('/tmp'),
            clock_ns=lambda: 1_000_000, inspect_runner=fake_runner,
        )
        with mock.patch.object(obs._stop_event, 'wait', return_value=False):
            cid, pid, attempts, _ = obs._discover_container()
        self.assertIsNone(cid)
        self.assertEqual(attempts, 599)
        self.assertEqual(obs.inspect_calls, 599)
        self.assertIsNone(obs._inspect_once())
        self.assertEqual(obs.inspect_calls, 600)
        with self.assertRaises(pcg.BudgetExceededError):
            obs._inspect_once()

        rc, out, err = pcg._run_bounded_command(
            [sys.executable, '-c', 'import sys; sys.stdout.write("A"*600); sys.stderr.write("B"*600)'],
            env=os.environ.copy(), cwd=Path('/tmp'), timeout=5.0, limit=1024,
        )
        self.assertEqual(rc, -2)
        self.assertEqual(err, b'output_limit')


# ==============================================================================
# Group A: Pre-Dispatch Custody & Outer Store/Copy/Synth Teardown Retention
# ==============================================================================


class TestGroupACustodyAndOuterTeardown(unittest.TestCase):
    def test_unmarkable_constructor_interruption_retains_store_pins_and_blocks_removal(self):
        """v1/v2-red -> v3-green: truly unmarkable InterruptedError at Popen keeps custody unsettled across observer+guard+outer Store."""
        sentinel_exc = _TrulyUnmarkableInterrupt('sigterm during Popen construction')
        with self.assertRaises(AttributeError):
            setattr(sentinel_exc, pcg._UNSETTLED_CHILD_REAP_ATTR, True)
        self.assertFalse(getattr(sentinel_exc, pcg._UNSETTLED_CHILD_REAP_ATTR, False))

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            store_root = td_path / 'main-store'
            runtime_parent = td_path / 'run-user'
            runtime_parent.mkdir(mode=0o700)
            copy_dir = td_path / 'copy-slot'
            copy_dir.mkdir(mode=0o700)
            (copy_dir / 'sentinel.py').write_text('x = 1\n', encoding='ascii')

            # Build real sonar_sandbox-like Store from exact verified db932fce clean export!
            clean_src = _export_exact_9faf_source(td_path / 'exact-9faf')
            prod_sb = _bind_exact_9faf_modules(clean_src, ('sonar_sandbox',))['sonar_sandbox']

            removed_container = {'called': False}
            cleaned_store = {'called': False}
            copy_retired = {'called': False}

            def fake_capture(cmd, *, env, cwd, **limits):
                if 'info' in cmd:
                    graph = Path(store_root) / 'graph'
                    run_dir = Path(env['XDG_RUNTIME_DIR']).parent / 'run'
                    return 0, f'{graph}|{run_dir}|vfs|true\n'.encode('ascii'), b''
                return 0, b'', b''

            teardown_gate = {'blocked': False, 'reason': None, 'client_blocked': False, 'client_reason': None}
            held_store = {}
            orig_mkdtemp = tempfile.mkdtemp

            with mock.patch.object(prod_sb, 'capture', side_effect=fake_capture), \
                 mock.patch.object(prod_sb, 'owner_directory', lambda p, private=True: os.lstat(p)), \
                 mock.patch.object(prod_sb.tempfile, 'mkdtemp', side_effect=lambda prefix, dir: orig_mkdtemp(prefix=prefix, dir=str(runtime_parent))), \
                 mock.patch('preflight_cgroup.subprocess.Popen', side_effect=sentinel_exc):
                try:
                    with pcg.open_guarded_private_store(prod_sb, store_root, teardown_gate, generic_measurement=True) as store:
                        held_store['store'] = store
                        orig_cleanup_real = store.cleanup

                        def track_cleanup():
                            cleaned_store['called'] = True
                            return orig_cleanup_real()

                        store.cleanup = track_cleanup
                        store.remove_container = lambda: removed_container.__setitem__('called', True)

                        obs = pcg.PhaseBObserver(
                            pcg.SERIAL_ROOT_PROFILE,
                            podman_flags=store.flags,
                            podman_env=store.env,
                            cwd=store.root,
                            expected_shell_prefix=pcg.build_expected_shell_prefix('echo ok'),
                            expected_full_cmdline=pcg.build_expected_shell_full_cmdline('echo ok', [('tests', 'tests', 't.py')]),
                        )

                        def fake_run(*args, **kwargs):
                            # Wait briefly so observer enters _run_bounded_command -> Popen -> raises UnmarkableInterrupt
                            obs._run_exited.wait(timeout=3.0)
                            with prod_sb.preserve_failure(store.remove_container, 'remove'):
                                return 0, b'', b''

                        store.run = fake_run
                        measure.run_observed_launch(
                            store, pcg.SERIAL_ROOT_PROFILE, prod_sb.PYTHON, (), ('-ec', 'echo ok'),
                            timeout=10, user='1000:1000',
                            observer_factory=lambda *a, **kw: obs,
                            teardown_gate=teardown_gate,
                            expected_shell_prefix=pcg.build_expected_shell_prefix('echo ok'),
                            expected_full_cmdline=pcg.build_expected_shell_full_cmdline('echo ok', [('tests', 'tests', 't.py')]),
                        )
                    self.fail('Expected _TrulyUnmarkableInterrupt to propagate')
                except _TrulyUnmarkableInterrupt as caught:
                    # Exact original exception identity preserved, AND marker assignment truly failed!
                    self.assertIs(caught, sentinel_exc)
                    self.assertFalse(getattr(caught, pcg._UNSETTLED_CHILD_REAP_ATTR, False))
                    self.assertFalse(pcg.has_unsettled_child_reap(caught))
                finally:
                    # Verify custody is blocked BEFORE test cleans up its own temp pins
                    store_obj = held_store['store']
                    self.assertTrue(pcg.teardown_gate_blocked(teardown_gate))
                    self.assertFalse(removed_container['called'], 'orig_remove MUST NOT run on unsettled custody')
                    self.assertFalse(cleaned_store['called'], 'Store.cleanup MUST NOT run on unsettled custody')
                    self.assertEqual(len(store_obj.pins), 2, 'Store open directory pins MUST remain held')
                    self.assertTrue(store_root.exists(), 'store_root MUST be retained')
                    self.assertTrue(store_obj.runtime.exists(), 'store.runtime MUST be retained')
                    if not pcg.teardown_gate_blocked(teardown_gate):
                        copy_retired['called'] = True
                    self.assertFalse(copy_retired['called'], 'copy slot MUST NOT retire on unsettled custody')
                    self.assertTrue((copy_dir / 'sentinel.py').exists())
                    # Release fds cleanly so TemporaryDirectory can exit
                    for fd in list(store_obj.pins.values()):
                        os.close(fd)
                    store_obj.pins.clear()

    def test_proven_pre_dispatch_refusal_settles_custody_cleanly(self):
        """Proven pre-dispatch FileNotFoundError clears pending token and leaves custody settled."""
        custody = pcg.new_custody_record()
        with mock.patch('preflight_cgroup.subprocess.Popen', side_effect=FileNotFoundError('no podman')):
            with self.assertRaises(FileNotFoundError):
                pcg._run_bounded_command(
                    ['/nonexistent/podman', 'inspect'], env={}, cwd=Path('/tmp'),
                    timeout=5.0, limit=4096, custody=custody,
                )
        self.assertFalse(pcg.custody_is_unsettled(custody))

    def test_control_uncertain_custody_retains_synthetic_source_tree(self):
        """v1/v2-red -> v3-green: truly unmarkable unsettled custody in C1/C2 retains synth_tree and ctrl_store_root."""
        sentinel = _TrulyUnmarkableInterrupt('unsettled control')
        with self.assertRaises(AttributeError):
            setattr(sentinel, pcg._UNSETTLED_CHILD_REAP_ATTR, True)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            scratch = root / 'scratch'
            scratch.mkdir(mode=0o700)
            tooling = root / 'tooling'
            tooling.mkdir(mode=0o700)

            class FakeSandbox:
                PYTHON = pcg.SNAPSHOT_ROOT_IMAGE_REF
                MEASURE_USER = 1000
                ROOT_BOOTSTRAP = 'trap "exit 143" TERM\nexec /measure/venv/bin/python -IB /inputs/root-controller.py controller "$@"\n'

            class FakeStore:
                def __init__(self, sroot: Path):
                    self.root = sroot
                    self.runtime = sroot / 'runtime'
                    self.root.mkdir(mode=0o700)
                    self.runtime.mkdir(mode=0o700)
                    self.flags = ['/usr/bin/podman']
                    self.env = {}
                    self.retired = False

                def verify(self):
                    pass

                def invoke(self, *args, **kwargs):
                    return 0, b'', b''

                def require(self, *args, **kwargs):
                    if args[:2] == ('image', 'inspect'):
                        return f'sha256:{pcg.SNAPSHOT_ROOT_IMAGE_CONFIG}|sha256:{pcg.SNAPSHOT_ROOT_LEAF_MANIFEST}|linux|amd64|7|x'.encode('ascii')
                    return b''

                def remove_container(self):
                    pass

                def run(self, *args, **kwargs):
                    # Trigger remove_container inside run like real Store.run
                    self.remove_container()
                    return 1, b'', b''

                def cleanup(self):
                    self.retired = True

            @contextmanager
            def fake_store_ctx(sroot):
                st = FakeStore(sroot)
                try:
                    yield st
                finally:
                    try:
                        st.cleanup()
                    except RuntimeError:
                        pass  # blocked by teardown_gate!

            class UnsettledObserver:
                def __init__(self, *args, **kwargs):
                    self._custody = pcg.new_custody_record()
                    self._custody['unsettled'] = True
                    self.error = sentinel
                    self.result = None
                    self._thread = None
                    self._started = True
                    self._start_pending = False
                    self.dispatch_never_occurred = False

                def start(self):
                    pass

                def is_alive(self):
                    return False

                def is_settled(self):
                    return False

                def stop_and_join(self, timeout=5.0):
                    pass

            statvfs_pts = []
            with self.assertRaises(_TrulyUnmarkableInterrupt) as ctx:
                measure.run_isolated_post_measurement_control(
                    'c1', pcg.CONTROL_C1_PROFILE, FakeSandbox, tooling, scratch, root, statvfs_pts,
                    store_ctx_factory=fake_store_ctx,
                    observer_factory=lambda *a, **kw: UnsettledObserver(),
                    worker_basenames=frozenset(f'test_c1_worker_{i}.py' for i in range(1, 5)),
                )
            self.assertIs(ctx.exception, sentinel)
            self.assertFalse(getattr(ctx.exception, pcg._UNSETTLED_CHILD_REAP_ATTR, False))
            self.assertFalse(pcg.has_unsettled_child_reap(ctx.exception))
            self.assertTrue((scratch / 'c1-scratch' / 'c1-synthetic-tree').exists(), 'synth_tree MUST be retained')
            self.assertTrue((scratch / 'c1-scratch' / 'store').exists(), 'ctrl_store_root MUST be retained')
            self.assertFalse(any(p['label'] == 'post_c1_cleanup' for p in statvfs_pts))


# ==============================================================================
# Group B: Affirmative PID Exit, Valid Final Evidence, & Raw Integer Nanoseconds
# ==============================================================================


class TestGroupBAffirmativeExitAndRawNanoseconds(unittest.TestCase):
    def _build_serial_observer(self, td: Path, *, poller_events, clock_values=None, init_script='echo serial-test-body'):
        init_pid, init_start = 4200, 99999
        cid = 'b' * 64
        cg_rel = f'/user.slice/libpod-{cid}.scope'
        proc, cg_root, cg_dir = _make_fake_proc_and_cg(td, init_pid, init_start, cg_rel, profile=pcg.SERIAL_ROOT_PROFILE)
        jobs = [('tests', 'tests', 'test_a.py')]
        full_cmd = pcg.build_expected_shell_full_cmdline(init_script, jobs)
        shell_pref = pcg.build_expected_shell_prefix(init_script)
        (proc / str(init_pid) / 'cmdline').write_bytes(full_cmd)

        ticks = iter(clock_values or [1_000_000 + i * 100_000 for i in range(50)])

        def clock_ns():
            return next(ticks, 9_999_999_999)

        def fake_inspect(cmd, *, env, cwd, timeout, limit, charge_fn=None):
            if charge_fn:
                charge_fn(72)
            return 0, f'{cid}|true|{init_pid}\n'.encode('ascii'), b''

        obs = pcg.PhaseBObserver(
            pcg.SERIAL_ROOT_PROFILE,
            podman_flags=['/usr/bin/podman'], podman_env={}, cwd=td,
            expected_shell_prefix=shell_pref,
            expected_full_cmdline=full_cmd,
            proc_root=proc, cgroup_root=cg_root,
            clock_ns=clock_ns,
            inspect_runner=fake_inspect,
            pidfd_opener=lambda pid: 99,
            poller_factory=lambda: _FakePoller(poller_events),
            close_fn=lambda fd: None,
        )
        return obs, proc, cg_dir, init_pid

    def test_stop_before_first_tick_refused(self):
        """v1-red / v2-green: stop set after discovery/startup but before first live tick cannot pass."""
        with tempfile.TemporaryDirectory() as td:
            obs, _, _, _ = self._build_serial_observer(Path(td), poller_events=[None])
            orig_read_m = pcg._read_metrics_5

            def stop_after_startup_metrics(cg, *, budget, pool):
                res = orig_read_m(cg, budget=budget, pool=pool)
                if pool == 'startup':
                    obs._stop_event.set()
                return res

            with mock.patch('preflight_cgroup._read_metrics_5', side_effect=stop_after_startup_metrics):
                obs._run_loop()
            self.assertFalse(obs.result['passed'])
            self.assertEqual(obs.result['accepted_live_ticks'], 0)
            self.assertEqual(obs.result['reason'], 'no_live_ticks_observed')

    def test_pollerr_and_pollnval_refused_without_exit_timestamp(self):
        """v1-red / v2-green: POLLERR and POLLNVAL are poll errors, NEVER affirmative kernel exits."""
        for ev in (select.POLLERR, select.POLLNVAL):
            with tempfile.TemporaryDirectory() as td:
                obs, _, _, _ = self._build_serial_observer(Path(td), poller_events=[ev])
                obs._run_loop()
                self.assertFalse(obs.result['passed'])
                self.assertEqual(obs.result['reason'], 'pidfd_poll_error')
                self.assertIsNone(obs.result['container_exit_ns'])

    def test_intermediate_init_miss_followed_by_liveness_refused(self):
        """v1-red / v2-green: init read miss without pidfd POLLIN followed by still-alive tick refuses observation."""
        with tempfile.TemporaryDirectory() as td:
            obs, proc, cg_dir, init_pid = self._build_serial_observer(Path(td), poller_events=[None, select.POLLIN])
            orig_stat_path = proc / str(init_pid) / 'stat'
            orig_stat_bytes = orig_stat_path.read_bytes()
            live_calls = {'n': 0}
            orig_read_complete = pcg._read_complete_bounded_file

            def flaky_init_stat(path, allowance, *, budget=None, pool='live'):
                if pool == 'live' and Path(path) == orig_stat_path:
                    live_calls['n'] += 1
                    if live_calls['n'] == 1:
                        raise FileNotFoundError('transient init miss')
                return orig_read_complete(path, allowance, budget=budget, pool=pool)

            with mock.patch('preflight_cgroup._read_complete_bounded_file', side_effect=flaky_init_stat):
                obs._run_loop()
            self.assertFalse(obs.result['passed'])
            self.assertEqual(obs.result['reason'], 'cgroup_pid_observation_incomplete')
            self.assertEqual(orig_stat_path.read_bytes(), orig_stat_bytes)

    def test_nonempty_final_cgroup_procs_refused(self):
        """v1-red / v2-green: readable non-empty final cgroup.procs refuses final exit observation."""
        with tempfile.TemporaryDirectory() as td:
            obs, _, cg_dir, init_pid = self._build_serial_observer(Path(td), poller_events=[select.POLLIN])
            # cgroup.procs STILL contains init_pid when pidfd fires POLLIN
            obs._run_loop()
            self.assertFalse(obs.result['passed'])
            self.assertFalse(obs.result['final_procs_empty'])
            self.assertEqual(obs.result['reason'], 'post_exit_cgroup_procs_nonempty')
            self.assertEqual(obs.result['exit_tail_scope'], 'unobserved')

    def test_missing_metric_with_existing_cgroup_dir_refused(self):
        """v1-red / v2-green: missing individual metric while cgroup dir STILL EXISTS is refused (not dir disappearance)."""
        with tempfile.TemporaryDirectory() as td:
            obs, _, cg_dir, _ = self._build_serial_observer(Path(td), poller_events=[select.POLLIN])

            orig_poll = _FakePoller.poll

            def empty_procs_and_unlink_metric(self_poller, timeout_ms=None):
                (cg_dir / 'cgroup.procs').write_text('', encoding='ascii')
                (cg_dir / 'memory.peak').unlink()
                return orig_poll(self_poller, timeout_ms)

            with mock.patch.object(_FakePoller, 'poll', empty_procs_and_unlink_metric):
                obs._run_loop()
            self.assertFalse(obs.result['passed'])
            self.assertEqual(obs.result['reason'], 'post_exit_cgroup_read_error')
            self.assertEqual(obs.result['exit_tail_scope'], 'unobserved')

    def test_raw_integer_nanosecond_tail_1e9_passes_1e9_plus_1_fails(self):
        """v1-red / v2-green: confirmed gone cgroup dir enforces raw integer ns <= 1_000_000_000 BEFORE rounding."""
        for tail_ns, expect_pass in ((1_000_000_000, True), (1_000_000_001, False)):
            with tempfile.TemporaryDirectory() as td:
                # Clocks: discover start, pre-dispatch check, discover hit, startup metrics, live tick metrics, final exit
                clocks = [100, 150, 200, 1_000, 2_000_000, 2_000_000 + tail_ns]
                obs, _, cg_dir, _ = self._build_serial_observer(
                    Path(td), poller_events=[select.POLLIN], clock_values=clocks
                )
                orig_poll = _FakePoller.poll

                def remove_cg_dir_on_exit(self_poller, timeout_ms=None):
                    shutil.rmtree(cg_dir)
                    return orig_poll(self_poller, timeout_ms)

                with mock.patch.object(_FakePoller, 'poll', remove_cg_dir_on_exit):
                    obs._run_loop()
                if expect_pass:
                    self.assertTrue(obs.result['passed'], f'Expected 1e9 ns tail to pass: {obs.result}')
                    self.assertEqual(obs.result['exit_tail_scope'], 'through_last_live_sample_before_exit')
                    self.assertEqual(obs.result['exit_tail_gap_ms'], 1000.0)
                else:
                    self.assertFalse(obs.result['passed'], '1e9 + 1 ns MUST fail even though it rounds to 1000.0 ms')
                    self.assertEqual(obs.result['reason'], 'exit_tail_gap_exceeded')
                    self.assertEqual(obs.result['exit_tail_scope'], 'unobserved')


# ==============================================================================
# Group C: Actual Staged Source Copy, Pinned Shell Prefix, & Default Factory Roster
# ==============================================================================


class TestGroupCSourceCopyPrefixAndDefaultFactory(unittest.TestCase):
    def test_same_shell_body_substitution_and_unrelated_bootstrap_refused(self):
        """v1-red / v2-green: changing shell script body while keeping PID/starttime/ns & /bin/sh -ec is refused."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            init_pid, init_start = 5100, 88888
            cg_rel = '/user.slice/libpod-sub.scope'
            proc, cg_root, cg_dir = _make_fake_proc_and_cg(root, init_pid, init_start, cg_rel, profile=pcg.SERIAL_ROOT_PROFILE)
            jobs = [('tests', 'tests', 'test_one.py')]
            legit_script = 'echo legitimate-pinned-serial-script-body'
            full_legit = pcg.build_expected_shell_full_cmdline(legit_script, jobs)
            pref_legit = pcg.build_expected_shell_prefix(legit_script)
            (proc / str(init_pid) / 'cmdline').write_bytes(full_legit)

            obs = pcg.PhaseBObserver(
                pcg.SERIAL_ROOT_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=root,
                expected_shell_prefix=pref_legit, expected_full_cmdline=full_legit,
                proc_root=proc, cgroup_root=cg_root, clock_ns=lambda: 10_000,
            )
            state = {
                'live_ticks': 0, 'accepted_live_ticks': 0, 'max_pids_seen': 0, 'recensus_count': 0,
                'observed_peaks': None, 'memory_current_max': 0, 'pids_current_max': 0, 'last_live_ns': None,
                'reason': 'ok',
            }
            ns_id = pcg._pid_ns_id(proc, init_pid)
            # Tick 1: genuine pinned full startup passes
            ok1, _ = obs.sample_live_tick(cg_dir, init_pid, init_start, ns_id, state, 'c' * 64)
            self.assertTrue(ok1)
            self.assertTrue(obs._full_cmdline_verified)

            # Tick 2: substitute ONLY the shell body while retaining PID/starttime/ns and /bin/sh -ec
            evil_cmd = b'/bin/sh\x00-ec\x00echo DIFFERENT_SCRIPT_SUBSTITUTED\x00measure\x00'
            (proc / str(init_pid) / 'cmdline').write_bytes(evil_cmd)
            ok2, _ = obs.sample_live_tick(cg_dir, init_pid, init_start, ns_id, state, 'c' * 64)
            self.assertFalse(ok2)
            self.assertEqual(state['reason'], 'pid1_shell_prefix_mismatch')

            # Candidate role: unrelated initial bootstrap shell body refused; genuine bootstrap -> controller passes
            cand_boot = 'trap "exit 143" TERM\nexec /measure/venv/bin/python -IB /inputs/root-controller.py controller "$@"\n'
            cand_pref = pcg.build_expected_shell_prefix(cand_boot)
            cand_full_ctrl = pcg.build_expected_controller_full_cmdline(jobs)
            obs_c = pcg.PhaseBObserver(
                pcg.CANDIDATE_ROOT_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=root,
                expected_shell_prefix=cand_pref, expected_full_cmdline=cand_full_ctrl,
                proc_root=proc, cgroup_root=cg_root, clock_ns=lambda: 20_000,
            )
            obs_c.budget.begin_tick()
            (proc / str(init_pid) / 'cmdline').write_bytes(b'/bin/sh\x00-ec\x00unrelated-bootstrap\x00')
            ok_u, r_u = obs_c._verify_pid1_prefix_and_state(init_pid)
            self.assertFalse(ok_u)
            self.assertEqual(r_u, 'pid1_shell_prefix_mismatch')

            # Genuine bootstrap -> controller transition succeeds
            (proc / str(init_pid) / 'cmdline').write_bytes(pcg.build_expected_shell_full_cmdline(cand_boot, jobs))
            ok_b, r_b = obs_c._verify_pid1_prefix_and_state(init_pid)
            self.assertTrue(ok_b, r_b)
            self.assertEqual(obs_c._pid1_state, 'bootstrap')
            (proc / str(init_pid) / 'cmdline').write_bytes(cand_full_ctrl)
            ok_ctrl, r_ctrl = obs_c._verify_pid1_prefix_and_state(init_pid)
            self.assertTrue(ok_ctrl, r_ctrl)
            self.assertEqual(obs_c._pid1_state, 'controller')
            self.assertTrue(obs_c._full_cmdline_verified)

            # Reversed controller -> bootstrap refused
            (proc / str(init_pid) / 'cmdline').write_bytes(pcg.build_expected_shell_full_cmdline(cand_boot, jobs))
            ok_rev, r_rev = obs_c._verify_pid1_prefix_and_state(init_pid)
            self.assertFalse(ok_rev)
            self.assertEqual(r_rev, 'pid1_reversed_exec_transition')

            # Already-exec'd controller directly on tick 1 passes
            obs_direct = pcg.PhaseBObserver(
                pcg.CANDIDATE_ROOT_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=root,
                expected_shell_prefix=cand_pref, expected_full_cmdline=cand_full_ctrl,
                proc_root=proc, cgroup_root=cg_root, clock_ns=lambda: 30_000,
            )
            obs_direct.budget.begin_tick()
            (proc / str(init_pid) / 'cmdline').write_bytes(cand_full_ctrl)
            ok_d, r_d = obs_direct._verify_pid1_prefix_and_state(init_pid)
            self.assertTrue(ok_d, r_d)
            self.assertEqual(obs_direct._pid1_state, 'controller')

    def test_default_observer_factory_binds_exact_argv_prefix_and_c1_c2_rosters(self):
        """v1-red / v2-green: default observer_factory passes exact shell prefix, full cmdline, and C1/C2 rosters."""
        factory = measure.make_default_observer_factory()

        class DummyStore:
            flags = ['/usr/bin/podman']
            env = {'PATH': '/usr/bin:/bin'}
            root = Path('/tmp')

        c1_roster = frozenset(f'test_c1_worker_{i}.py' for i in range(1, 5))
        c1_jobs = [('tests', 'tests', n) for n in sorted(c1_roster)]
        boot = 'trap "exit 143" TERM\nexec /measure/venv/bin/python -IB /inputs/root-controller.py controller "$@"\n'
        pref = pcg.build_expected_shell_prefix(boot)
        full = pcg.build_expected_controller_full_cmdline(c1_jobs)

        obs = measure._invoke_observer_factory(
            factory, pcg.CONTROL_C1_PROFILE, DummyStore(),
            expected_worker_basenames=c1_roster,
            expected_shell_prefix=pref,
            expected_full_cmdline=full,
        )
        self.assertEqual(obs._expected_workers, c1_roster)
        self.assertEqual(obs._expected_shell_prefix, pref)
        self.assertEqual(obs._expected_full_cmdline, full)
        self.assertTrue(obs._c1_signal_enabled)
        self.assertFalse(obs._c2_orphan_check)

        # Verify observer accepts valid C1 worker and refuses unknown worker or wrong argv
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            init_pid, init_start = 6100, 77777
            proc, cg_root, cg_dir = _make_fake_proc_and_cg(root, init_pid, init_start, '/user.slice/libpod-c1.scope', pcg.CONTROL_C1_PROFILE)
            (proc / str(init_pid) / 'cmdline').write_bytes(full)
            _add_fake_proc(proc, init_pid, 6101, init_pid, 6101, 77780, _worker_cmd('test_c1_worker_1.py'))
            (cg_dir / 'cgroup.procs').write_text(f'{init_pid}\n6101\n', encoding='ascii')

            obs._proc_root = proc
            obs._cgroup_root = cg_root
            obs._clock_ns = lambda: 50_000
            state = {
                'live_ticks': 0, 'accepted_live_ticks': 0, 'max_pids_seen': 0, 'recensus_count': 0,
                'observed_peaks': None, 'memory_current_max': 0, 'pids_current_max': 0, 'last_live_ns': None,
                'active_parallel_peak': 0, 'four_workers_first_seen_ns': None, 'last_parallel_worker_seen_ns': None,
                'google_serial_first_seen_ns': None, 'unknown_worker_count': 0, 'c1_signal_sent': False,
                'orphan_reparented_seen': False, 'orphan_last_seen_ns': None, 'reason': 'ok',
            }
            ok, _ = obs.sample_live_tick(cg_dir, init_pid, init_start, pcg._pid_ns_id(proc, init_pid), state, 'd' * 64)
            self.assertTrue(ok, state)
            self.assertIn('test_c1_worker_1.py', obs._seen_worker_basenames)

            # Inject an unexpected worker basename -> refused!
            _add_fake_proc(proc, init_pid, 6102, init_pid, 6101, 77781, _worker_cmd('test_not_in_c1_roster.py'))
            (cg_dir / 'cgroup.procs').write_text(f'{init_pid}\n6101\n6102\n', encoding='ascii')
            ok_bad, _ = obs.sample_live_tick(cg_dir, init_pid, init_start, pcg._pid_ns_id(proc, init_pid), state, 'd' * 64)
            self.assertFalse(ok_bad)
            self.assertEqual(state['reason'], 'unknown_worker_basename')

    def test_real_default_python_copy_slot_populates_source_and_retires_cleanly(self):
        """v1-red / v2-green: real production db932fce sonar_r5_roles + sonar_r5_python_copy populates /work (never empty!)."""
        with tempfile.TemporaryDirectory() as td:
            td_phys = Path(td).resolve(strict=True)
            clean_src = _export_exact_9faf_source(td_phys / 'clean-source')
            prod_cov = _bind_exact_9faf_modules(clean_src, ('sonar_coverage',))['sonar_coverage']

            scratch = td_phys / 'scratch'
            scratch.mkdir(mode=0o700)
            with measure._default_python_copy_slot(clean_src, scratch, prod_cov) as slot:
                mounted = slot.stage()
                self.assertTrue(mounted.is_dir())
                self.assertTrue((mounted / 'tools' / 'ci' / 'sonar_sandbox.py').is_file(),
                                'Staged Python copy MUST contain actual pinned source files, not an empty directory')
                self.assertEqual(
                    hashlib.sha256((mounted / 'tools' / 'ci' / 'sonar_sandbox.py').read_bytes()).hexdigest(),
                    SERIAL_SANDBOX_SHA256,
                )
                self.assertEqual(
                    hashlib.sha256((mounted / 'tools' / 'ci' / 'sonar_coverage.py').read_bytes()).hexdigest(),
                    EXACT_9FAF_SONAR_COVERAGE_SHA256,
                )
                slot.recheck()
                slot.retire()
                self.assertFalse(slot.present())
                self.assertFalse(mounted.exists())


# ==============================================================================
# Group D: Coherent Real Production XML Merger & Canonicalizer Roundtrip
# ==============================================================================


class TestGroupDRealProductionXMLRoundtrip(unittest.TestCase):
    def _build_full_valid_role_xmls(self, prod_repo: Path, wheel, coverage):
        """Construct genuine raw framed root.xml and dashboard.xml covering 100% of real db932fce measured files."""
        measured = wheel.measured_files(prod_repo)
        required, _empty = measured

        def _make_framed(group_name: str, *, mutate_line=None, mutate_branch=None, add_foreign=None) -> bytes:
            classes_parts = []
            for rel in sorted(required):
                if not wheel.reported_by(group_name, rel):
                    continue
                n_lines = max(1, len((prod_repo / rel).read_bytes().splitlines()))
                hits = '0' if mutate_line == rel else '1'
                if rel in wheel.CORES:
                    if hits == '0':
                        cond = '0% (0/2)'
                    elif mutate_branch == rel:
                        cond = '50% (1/2)'
                    else:
                        cond = '100% (2/2)'
                    line_xml = f'<line number="1" hits="{hits}" branch="true" condition-coverage="{cond}"/>'
                else:
                    line_xml = f'<line number="1" hits="{hits}"/>'
                classes_parts.append(f'<class filename="{rel}"><lines>{line_xml}</lines></class>')
            if add_foreign is not None:
                classes_parts.append(f'<class filename="{add_foreign}"><lines><line number="1" hits="1"/></lines></class>')
            body = '<coverage><packages><package><classes>' + ''.join(classes_parts) + '</classes></package></packages></coverage>'
            return coverage.REPORT_HEADER + body.encode('utf-8')

        return _make_framed

    def test_changed_working_tree_merger_refused_even_when_9faf_git_object_exists(self):
        """v4-red / v5-green: changed working-tree sonar_coverage.py MUST be refused even when db932fce Git object exists."""
        with tempfile.TemporaryDirectory() as td:
            td_phys = Path(td).resolve(strict=True)
            clean_src = _export_exact_9faf_source(td_phys / 'exact-9faf')
            mutated_src = td_phys / 'changed-working-tree'
            shutil.copytree(clean_src, mutated_src)
            cov_path = mutated_src / 'tools' / 'ci' / 'sonar_coverage.py'
            cov_path.write_bytes(cov_path.read_bytes() + b'\n# working-tree drift\n')
            with self.assertRaises(ValueError):
                _verify_exact_9faf_tree(mutated_src)
            with self.assertRaises(ValueError):
                _bind_exact_9faf_modules(mutated_src, ('sonar_coverage',))

            # Pre-seed a foreign sys.modules['sonar_coverage'] and prove _bind_exact_9faf_modules evicts it and binds exact 9faf!
            import types
            stale_mod = types.ModuleType('sonar_coverage')
            stale_mod.__file__ = str(cov_path)
            sys.modules['sonar_coverage'] = stale_mod
            bound = _bind_exact_9faf_modules(clean_src, ('sonar_coverage',))['sonar_coverage']
            self.assertIsNot(bound, stale_mod)
            self.assertEqual(Path(bound.__file__).resolve(), (clean_src / 'tools' / 'ci' / 'sonar_coverage.py').resolve())
            self.assertEqual(hashlib.sha256(Path(bound.__file__).read_bytes()).hexdigest(), EXACT_9FAF_SONAR_COVERAGE_SHA256)

    def test_real_9faf_merger_and_canonicalizer_roundtrip_and_mutations(self):
        """v1-red / v2-green / db932fce: ACTUAL db932fce export sonar_coverage (585d2498...) roundtrip + mutations."""
        wf_sha = '1' * 64
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve(strict=True)
            clean_src = _checkout_exact_9faf_git(root / 'exact-9faf')
            mods = _bind_exact_9faf_modules(clean_src, ('core_coverage', 'sonar_coverage'))
            wheel = mods['core_coverage']
            coverage = mods['sonar_coverage']
            self.assertEqual(
                hashlib.sha256(Path(coverage.__file__).read_bytes()).hexdigest(),
                EXACT_9FAF_SONAR_COVERAGE_SHA256,
            )

            make_framed = self._build_full_valid_role_xmls(clean_src, wheel, coverage)
            root_framed = make_framed('root')
            dash_framed = make_framed('own')

            # Measure's real production merge + canonicalize step produces UNFRAMED canonical report.xml
            from functools import partial
            accepts = [partial(wheel.reported_by, 'root'), partial(wheel.reported_by, 'own')]
            merged_framed = coverage.merge_reports([root_framed, dash_framed], accepts)
            measured = wheel.measured_files(clean_src)
            canonical_unframed = coverage.canonical_report(merged_framed, clean_src, measured, wheel.CORES).xml
            self.assertFalse(canonical_unframed.startswith(coverage.REPORT_HEADER))

            s_dir = root / 'serial'
            c_dir = root / 'candidate'
            s_dir.mkdir(mode=0o700)
            c_dir.mkdir(mode=0o700)

            s_rec = _make_complete_arm_receipt('serial', wf_sha, root_framed, dash_framed, canonical_unframed)
            c_rec = _make_complete_arm_receipt('candidate', wf_sha, root_framed, dash_framed, canonical_unframed)

            def write_arm(d: Path, rec: dict, r_xml: bytes, d_xml: bytes, rep_xml: bytes):
                (d / 'receipt.json').write_bytes(measure.json_bytes(rec) + b'\n')
                (d / 'root.xml').write_bytes(r_xml)
                (d / 'dashboard.xml').write_bytes(d_xml)
                (d / 'report.xml').write_bytes(rep_xml)

            write_arm(s_dir, s_rec, root_framed, dash_framed, canonical_unframed)
            write_arm(c_dir, c_rec, root_framed, dash_framed, canonical_unframed)

            expected_run = {k: v for k, v in _make_hosted(wf_sha).items() if k not in ('image_os', 'image_version', 'cpu_count', 'sched_affinity_count')}
            prod_canon = fanin.build_production_canonicalizer(clean_src)

            # 1. Healthy real production roundtrip PASSES!
            cmp_res = fanin.compare_arms(
                serial_dir=s_dir, candidate_dir=c_dir,
                candidate_sandbox_path=CANDIDATE_SANDBOX_PATH,
                serial_sandbox_sha256=SERIAL_SANDBOX_SHA256,
                expected_run=expected_run,
                canonicalizer=prod_canon,
            )
            self.assertTrue(cmp_res['benchmark_parity_and_timing_verdict']['passed'])
            self.assertEqual(cmp_res['canonical_report_sha256'], hashlib.sha256(canonical_unframed).hexdigest())

            # 2. Framed report.xml (the v1 bug!) MUST be refused!
            s_rec_framed = _make_complete_arm_receipt('serial', wf_sha, root_framed, dash_framed, merged_framed)
            write_arm(s_dir, s_rec_framed, root_framed, dash_framed, merged_framed)
            with self.assertRaises(fanin.Refused):
                fanin.compare_arms(
                    serial_dir=s_dir, candidate_dir=c_dir,
                    candidate_sandbox_path=CANDIDATE_SANDBOX_PATH,
                    serial_sandbox_sha256=SERIAL_SANDBOX_SHA256,
                    expected_run=expected_run,
                    canonicalizer=prod_canon,
                )
            write_arm(s_dir, s_rec, root_framed, dash_framed, canonical_unframed)

            # 3. Cross-owner file in root.xml refused by real merge_reports!
            own_file = next(rel for rel in sorted(measured[0]) if wheel.reported_by('own', rel))
            bad_owner_root = make_framed('root', add_foreign=own_file)
            c_rec_owner = _make_complete_arm_receipt('candidate', wf_sha, bad_owner_root, dash_framed, canonical_unframed)
            write_arm(c_dir, c_rec_owner, bad_owner_root, dash_framed, canonical_unframed)
            with self.assertRaises(Exception):
                fanin.compare_arms(
                    serial_dir=s_dir, candidate_dir=c_dir,
                    candidate_sandbox_path=CANDIDATE_SANDBOX_PATH,
                    serial_sandbox_sha256=SERIAL_SANDBOX_SHA256,
                    expected_run=expected_run,
                    canonicalizer=prod_canon,
                )

            # 4. Line-hit mutation in candidate root.xml refused!
            core_file = next(iter(sorted(wheel.CORES)))
            mut_line_root = make_framed('root', mutate_line=core_file)
            c_rec_line = _make_complete_arm_receipt('candidate', wf_sha, mut_line_root, dash_framed, canonical_unframed)
            write_arm(c_dir, c_rec_line, mut_line_root, dash_framed, canonical_unframed)
            with self.assertRaises(fanin.Refused):
                fanin.compare_arms(
                    serial_dir=s_dir, candidate_dir=c_dir,
                    candidate_sandbox_path=CANDIDATE_SANDBOX_PATH,
                    serial_sandbox_sha256=SERIAL_SANDBOX_SHA256,
                    expected_run=expected_run,
                    canonicalizer=prod_canon,
                )

            # 5. Branch condition mutation in candidate root.xml refused!
            mut_branch_root = make_framed('root', mutate_branch=core_file)
            c_rec_branch = _make_complete_arm_receipt('candidate', wf_sha, mut_branch_root, dash_framed, canonical_unframed)
            write_arm(c_dir, c_rec_branch, mut_branch_root, dash_framed, canonical_unframed)
            with self.assertRaises(fanin.Refused):
                fanin.compare_arms(
                    serial_dir=s_dir, candidate_dir=c_dir,
                    candidate_sandbox_path=CANDIDATE_SANDBOX_PATH,
                    serial_sandbox_sha256=SERIAL_SANDBOX_SHA256,
                    expected_run=expected_run,
                    canonicalizer=prod_canon,
                )


# ==============================================================================
# Group E: External Readback Full 3-Receipt Binding & Coherence
# ==============================================================================


class TestGroupEExternalReadbackBindings(unittest.TestCase):
    def _build_valid_packet(self):
        wf_bytes = OFFLINE_WORKFLOW_PATH.read_bytes()
        wf_sha = hashlib.sha256(wf_bytes).hexdigest()
        fix = _get_real_9faf_xml_fixture()
        r_xml = fix['root.xml']
        d_xml = fix['dashboard.xml']
        rep_xml = fix['report.xml']
        s_rec = _make_complete_arm_receipt('serial', wf_sha, r_xml, d_xml, rep_xml, root_pull=1_000_000_000, root_meas=6_000_000_000, own_pull=500_000_000, own_meas=2_000_000_000, cleanup=200_000_000)
        c_rec = _make_complete_arm_receipt('candidate', wf_sha, r_xml, d_xml, rep_xml, root_pull=1_000_000_000, root_meas=5_000_000_000, own_pull=500_000_000, own_meas=2_000_000_000, cleanup=200_000_000)
        s_comp = s_rec['timings']['arm_comparable_ns']
        c_comp = c_rec['timings']['arm_comparable_ns']
        m_rec = {
            'schema_version': 'phase-b-compare-v1',
            'hosted': _make_hosted(wf_sha),
            'serial_sandbox_sha256': SERIAL_SANDBOX_SHA256,
            'candidate_sandbox_sha256': EXPECTED_CAND_SHA,
            'root_controller_sha256': EXPECTED_RC_SHA,
            'root_bootstrap_sha256': EXPECTED_RB_SHA,
            'ast_systemd_dbus_verified': True,
            'canonical_report_sha256': hashlib.sha256(rep_xml).hexdigest(),
            'benchmark_parity_and_timing_verdict': {
                'passed': True,
                'canonical_xml_byte_identical': True,
                'signed_deltas_ns': {
                    'arm_comparable_ns': c_comp - s_comp,
                    'root_only_ns': c_rec['timings']['root_only_ns'] - s_rec['timings']['root_only_ns'],
                    'dashboard_only_ns': c_rec['timings']['dashboard_only_ns'] - s_rec['timings']['dashboard_only_ns'],
                },
                'serial_arm_comparable_ns': s_comp,
                'candidate_arm_comparable_ns': c_comp,
                'serial_timings': dict(s_rec['timings']),
                'candidate_timings': dict(c_rec['timings']),
            },
            'two_image_vfs_fit_verdict': {'passed': True, 'serial_checkpoints': 5, 'candidate_checkpoints': 9},
            'production_transfer_verdict': {
                'status': 'open_pending_root_transfer_disposition',
                'material_differences_carried': list(pcg.REQUIRED_TRANSFER_DIFFERENCES),
                'production_saving_attributed': False,
            },
            'current_qualified_production_saving_seconds': None,
        }
        return wf_bytes, wf_sha, r_xml, d_xml, rep_xml, s_rec, c_rec, m_rec

    def _verify(self, wf_bytes, wf_sha, r_xml, d_xml, rep_xml, s_rec, c_rec, m_rec):
        fix = _get_real_9faf_xml_fixture()
        sz = _zip_bytes([
            ('receipt.json', measure.json_bytes(s_rec), None),
            ('root.xml', r_xml, None), ('dashboard.xml', d_xml, None), ('report.xml', rep_xml, None),
        ])
        cz = _zip_bytes([
            ('receipt.json', measure.json_bytes(c_rec), None),
            ('root.xml', r_xml, None), ('dashboard.xml', d_xml, None), ('report.xml', rep_xml, None),
        ])
        mz = _zip_bytes([('compare-receipt.json', measure.json_bytes(m_rec), None)])
        return pcg.verify_phase_b_external_readback(
            serial_zip_bytes=sz, candidate_zip_bytes=cz, compare_zip_bytes=mz,
            serial_zip_sha256=hashlib.sha256(sz).hexdigest(),
            candidate_zip_sha256=hashlib.sha256(cz).hexdigest(),
            compare_zip_sha256=hashlib.sha256(mz).hexdigest(),
            run_id='50001', run_attempt='1', head_sha='f' * 40,
            workflow_path=pcg.PUBLIC_WORKFLOW_PATH,
            workflow_bytes_at_head=wf_bytes, expected_workflow_sha256=wf_sha,
            git_dir=fix['git_dir'],
        )

    def test_valid_readback_and_all_stale_or_inconsistent_refusals(self):
        """v1-red / v2-green: stale compare identity/digest, swapped arm/schema, false arm passed, tampered delta all refused."""
        pkt = self._build_valid_packet()
        res = self._verify(*pkt)
        self.assertTrue(res['verified'])
        self.assertIsNone(res['current_qualified_production_saving_seconds'])

        # Mutate each independent binding one by one and require refusal!
        def mutate_and_assert_refused(mutator, label):
            wf_b, wf_s, rx, dx, repx, sr, cr, mr = self._build_valid_packet()
            mutator(sr, cr, mr)
            with self.assertRaises(ValueError, msg=f'Expected refusal for {label}'):
                self._verify(wf_b, wf_s, rx, dx, repx, sr, cr, mr)

        mutate_and_assert_refused(lambda s, c, m: m['hosted'].__setitem__('run_id', '99999'), 'stale compare run_id')
        mutate_and_assert_refused(lambda s, c, m: m['hosted'].__setitem__('github_sha', 'e' * 40), 'stale compare head_sha')
        mutate_and_assert_refused(lambda s, c, m: m['hosted'].__setitem__('run_attempt', '2'), 'stale compare attempt')
        mutate_and_assert_refused(lambda s, c, m: m['hosted'].__setitem__('workflow_sha256', '0' * 64), 'stale compare workflow_sha')
        mutate_and_assert_refused(lambda s, c, m: m.__setitem__('canonical_report_sha256', '0' * 64), 'stale compare report digest')
        mutate_and_assert_refused(lambda s, c, m: s.__setitem__('arm', 'candidate'), 'swapped serial arm label')
        mutate_and_assert_refused(lambda s, c, m: s.__setitem__('schema_version', 'phase-b-arm-v99'), 'wrong arm schema')
        mutate_and_assert_refused(lambda s, c, m: s.__setitem__('passed', False), 'false arm passed with valid ZIP hashes')
        mutate_and_assert_refused(lambda s, c, m: m['benchmark_parity_and_timing_verdict']['signed_deltas_ns'].__setitem__('root_only_ns', -999), 'inconsistent compare delta')


# ==============================================================================
# Group F: Structural AST-Only Checks & Independently Pinned Component Hashes
# ==============================================================================


class TestGroupFStructuralASTAndPinnedComponents(unittest.TestCase):
    def test_mutated_controller_literal_ineffective_guard_and_mismatched_arm_hash_refused(self):
        """v1-red / v2-green: mutated controller literal, ineffective guard with residual tokens, and mismatched arm component hash refused."""
        ast_ok = fanin.verify_candidate_sandbox_ast_only(
            CANDIDATE_SANDBOX_PATH, serial_sandbox_sha256=SERIAL_SANDBOX_SHA256
        )
        self.assertEqual(ast_ok['candidate_sandbox_sha256'], EXPECTED_CAND_SHA)
        self.assertEqual(ast_ok['root_controller_sha256'], EXPECTED_RC_SHA)
        self.assertEqual(ast_ok['root_bootstrap_sha256'], EXPECTED_RB_SHA)

        orig_text = CANDIDATE_SANDBOX_PATH.read_text(encoding='utf-8')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # 1. Mutated ROOT_CONTROLLER literal -> refused by independent pin
            mut_ctrl = root / 'mut_ctrl.py'
            mut_ctrl.write_text(orig_text.replace('POLL = 0.02', 'POLL = 0.05'), encoding='utf-8')
            with self.assertRaises(fanin.Refused):
                fanin.verify_candidate_sandbox_ast_only(mut_ctrl, serial_sandbox_sha256=SERIAL_SANDBOX_SHA256)

            # 2. Ineffective verify_no_container_dbus with residual 'dbus'/'/run/user/' dead strings -> refused even with updated hash pin!
            ineffective_fn = (
                'def verify_no_container_dbus(args):\n'
                '    """dbus /run/user/"""\n'
                '    _dead = ("dbus", "/run/user/")\n'
                '    return None\n'
            )
            start = orig_text.index('def verify_no_container_dbus(args):')
            end = orig_text.index('\ndef podman_environment(')
            mut_guard_text = orig_text[:start] + ineffective_fn + orig_text[end:]
            mut_guard = root / 'mut_guard.py'
            mut_guard.write_text(mut_guard_text, encoding='utf-8')
            mut_guard_sha = hashlib.sha256(mut_guard.read_bytes()).hexdigest()
            with self.assertRaises(fanin.Refused):
                fanin.verify_candidate_sandbox_ast_only(
                    mut_guard,
                    serial_sandbox_sha256=SERIAL_SANDBOX_SHA256,
                    expected_candidate_sandbox_sha256=mut_guard_sha,
                )

            # 3. Store.run hiding verify_no_container_dbus inside `if False:` -> refused even with updated hash pin!
            mut_run_text = orig_text.replace(
                '    def run(self, image, args, entry, *, limit, timeout, payload=None, user=\'0\'):\n        verify_no_container_dbus(args)',
                '    def run(self, image, args, entry, *, limit, timeout, payload=None, user=\'0\'):\n        if False:\n            verify_no_container_dbus(args)',
            )
            mut_run = root / 'mut_run.py'
            mut_run.write_text(mut_run_text, encoding='utf-8')
            mut_run_sha = hashlib.sha256(mut_run.read_bytes()).hexdigest()
            with self.assertRaises(fanin.Refused):
                fanin.verify_candidate_sandbox_ast_only(
                    mut_run,
                    serial_sandbox_sha256=SERIAL_SANDBOX_SHA256,
                    expected_candidate_sandbox_sha256=mut_run_sha,
                )

            # 4. Mismatched recorded root_controller_sha256 in candidate arm receipt -> refused by compare_arms!
            wf_sha = '2' * 64
            r_xml = b'OC-COVERAGE-XML\n<coverage/>'
            rep_xml = b'<?xml version="1.0"?><coverage/>'
            s_dir, c_dir = root / 's', root / 'c'
            s_dir.mkdir(mode=0o700)
            c_dir.mkdir(mode=0o700)
            s_rec = _make_complete_arm_receipt('serial', wf_sha, r_xml, r_xml, rep_xml)
            c_rec = _make_complete_arm_receipt('candidate', wf_sha, r_xml, r_xml, rep_xml)
            c_rec['root_controller_sha256'] = '9' * 64  # tamper recorded arm hash!
            for d, rec in ((s_dir, s_rec), (c_dir, c_rec)):
                (d / 'receipt.json').write_bytes(measure.json_bytes(rec) + b'\n')
                (d / 'root.xml').write_bytes(r_xml)
                (d / 'dashboard.xml').write_bytes(r_xml)
                (d / 'report.xml').write_bytes(rep_xml)
            expected_run = {k: v for k, v in _make_hosted(wf_sha).items() if k not in ('image_os', 'image_version', 'cpu_count', 'sched_affinity_count')}
            with self.assertRaises(fanin.Refused):
                fanin.compare_arms(
                    serial_dir=s_dir, candidate_dir=c_dir,
                    candidate_sandbox_path=CANDIDATE_SANDBOX_PATH,
                    serial_sandbox_sha256=SERIAL_SANDBOX_SHA256,
                    expected_run=expected_run,
                    expected_common_inputs=_get_real_9faf_xml_fixture()['derived'].get('common_inputs_manifest'),
                )


# ==============================================================================
# Group G: Public-Safe Refusal Codes, Fail-Closed passed=False, & ENOSPC Post-Cleanup statvfs
# ==============================================================================


class TestGroupGPublicSafeRefusalsAndENOSPC(unittest.TestCase):
    def _run_arm_with_fault(self, *, fault_stage: str, sentinel_path: str = '/home/secret-workstation-user/private/leak'):
        wf_sha = '3' * 64

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve(strict=True)
            prod_repo = _export_exact_9faf_source(root / 'exact-9faf')
            _bind_exact_9faf_modules(prod_repo, ('core_coverage', 'sonar_coverage', 'sonar_sandbox'))
            scratch = root / 'scratch'
            scratch.mkdir(mode=0o700)
            out_dir = root / 'out'
            out_dir.mkdir(mode=0o700)

            class FakeSlot:
                def __init__(self, sdir: Path):
                    self._dir = sdir / 'fake-copy'
                    self._retired = False

                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

                def stage(self):
                    self._dir.mkdir(mode=0o700)
                    (self._dir / 'stub.py').write_text('x = 1\n', encoding='ascii')
                    return self._dir

                def recheck(self):
                    pass

                def present(self):
                    return self._dir.exists()

                def retire(self):
                    shutil.rmtree(self._dir)
                    self._retired = True

            class FakeStore:
                def __init__(self, sroot: Path):
                    self.root = sroot
                    self.runtime = sroot / 'runtime'
                    self.root.mkdir(mode=0o700)
                    self.runtime.mkdir(mode=0o700)
                    (self.runtime / 'xdg').mkdir(mode=0o700)
                    conf = self.root / 'containers.conf'
                    conf.write_text('[engine]\nlock_type="file"\ncgroup_manager="systemd"\n', encoding='ascii')
                    stor = self.root / 'storage.conf'
                    stor.write_text('[storage]\ndriver="vfs"\n', encoding='ascii')
                    self.flags = ['/usr/bin/podman', '--storage-driver=vfs']
                    self.env = {
                        'PATH': '/usr/bin:/bin', 'LANG': 'C',
                        'CONTAINERS_CONF': str(conf), 'CONTAINERS_STORAGE_CONF': str(stor),
                        'XDG_RUNTIME_DIR': str(self.runtime / 'xdg'),
                        'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/run/user/1000/bus',
                    }
                    self.retired = False

                def verify(self):
                    pass

                def invoke(self, *args, **kwargs):
                    if args[:2] == ('pull', '--quiet') and args[2] == pcg.SNAPSHOT_OWN_IMAGE_REF and fault_stage == 'enospc_own_pull':
                        return 125, b'', f'Error: writing blob at {sentinel_path}: No space left on device\n'.encode('utf-8')
                    return 0, b'', b''

                def require(self, *args, **kwargs):
                    if args[:2] == ('image', 'inspect'):
                        role = 'root' if args[4] == pcg.SNAPSHOT_ROOT_IMAGE_REF else 'dashboard'
                        leaf, cfg = measure.IMAGE_PROOF[role]
                        return f'sha256:{cfg}|sha256:{leaf}|linux|amd64|7|x'.encode('ascii')
                    if args[:2] == ('images', '--all'):
                        return f'sha256:{pcg.SNAPSHOT_ROOT_IMAGE_CONFIG}\nsha256:{pcg.SNAPSHOT_OWN_IMAGE_CONFIG}\n'.encode('ascii')
                    return b''

                def remove_container(self):
                    pass

                def run(self, *args, **kwargs):
                    self.remove_container()
                    return 0, b'OC-COVERAGE-XML\n<coverage/>', b''

                def cleanup(self):
                    shutil.rmtree(self.runtime)
                    shutil.rmtree(self.root)
                    self.retired = True

            @contextmanager
            def fake_store_ctx(sroot):
                st = FakeStore(sroot)
                try:
                    yield st
                finally:
                    st.cleanup()

            class PassingObserver:
                def __init__(self, profile, *args, **kwargs):
                    self.profile = profile
                    self._custody = pcg.new_custody_record()
                    self._thread = None
                    self._started = True
                    self._start_pending = False
                    self.dispatch_never_occurred = False
                    self.error = None
                    self.result = _valid_observer_record(profile)

                def start(self):
                    pass

                def is_alive(self):
                    return False

                def is_settled(self):
                    return True

                def stop_and_join(self, timeout=5.0):
                    pass

            write_calls = {'n': 0}
            orig_write_receipt = measure.write_public_safe_receipt

            def flaky_first_receipt(odir, payload):
                write_calls['n'] += 1
                if fault_stage == 'failed_first_receipt_write' and write_calls['n'] == 1:
                    raise OSError(errno.EIO, f'Transient write failure at {sentinel_path}')
                return orig_write_receipt(odir, payload)

            def fault_checkout_verifier(_gdir):
                if fault_stage == 'sentinel_path_leak':
                    raise RuntimeError(f'Host error leaking {sentinel_path} and native stderr')

            with mock.patch.object(pcg, 'configure_systemd_cgroup_store', return_value={'cgroup_manager': 'systemd'}), \
                 mock.patch.object(measure, 'write_public_safe_receipt', side_effect=flaky_first_receipt):
                with self.assertRaises(BaseException):
                    measure.run_arm(
                        'serial',
                        git_dir=prod_repo,
                        scratch_dir=scratch,
                        out_dir=out_dir,
                        workflow_sha256=wf_sha,
                        hosted_override=_make_hosted(wf_sha),
                        store_ctx_factory=fake_store_ctx,
                        observer_factory=lambda prof, st, **kw: PassingObserver(prof),
                        tooling_builder=lambda sd, sb: sd / 'tooling',
                        jobs_provider=lambda gd: ([('tests', 'tests', 't_a.py')], [('tools/dashboard/tests', '.', 'test_d.py')]),
                        report_merger=lambda r, o: b'<?xml version="1.0"?><coverage/>',
                        checkout_verifier=fault_checkout_verifier,
                        source_copy_slot_factory=lambda gd, sd: FakeSlot(sd),
                        cgroup_retire_fn=lambda p: True,
                    )

            raw_receipt = (out_dir / 'receipt.json').read_text(encoding='ascii')
            self.assertNotIn(sentinel_path, raw_receipt, 'Raw workstation path MUST NEVER leak into public receipt')
            return json.loads(raw_receipt)

    def test_sentinel_path_never_leaks_and_failed_first_write_forces_passed_false(self):
        """v1-red / v2-green: zero raw exception text/path leakage; failed first receipt write still emits passed=False."""
        rec1 = self._run_arm_with_fault(fault_stage='sentinel_path_leak')
        self.assertFalse(rec1['passed'])
        self.assertIn(rec1['refusal_reason'], measure.REFUSAL_CODES)

        rec2 = self._run_arm_with_fault(fault_stage='failed_first_receipt_write')
        self.assertFalse(rec2['passed'], 'Failed first write MUST force passed=False on refusal receipt')
        self.assertEqual(rec2['refusal_reason'], 'receipt_write_failed')

    def test_enospc_preserves_pre_pull_and_post_main_cleanup_statvfs(self):
        """v1-red / v2-green: ENOSPC during own_pull retains truthful pre/pull/post_main_cleanup statvfs & retired_clean."""
        rec = self._run_arm_with_fault(fault_stage='enospc_own_pull')
        self.assertFalse(rec['passed'])
        self.assertEqual(rec['refusal_reason'], 'disk_space_enospc')
        self.assertEqual(rec['stderr_category'], 'disk_space')
        self.assertEqual(rec['two_image_vfs_fit_verdict'], {'passed': False, 'reason': 'disk_space_enospc'})
        self.assertEqual(rec['cleanup_state'], 'retired_clean')
        labels = [pt['label'] for pt in rec['statvfs_checkpoints']]
        self.assertEqual(labels, ['pre_root_pull', 'post_root_measure', 'pre_own_pull', 'post_main_cleanup'])
        self.assertTrue(all(rec['retirement'].values()))


# ==============================================================================
# Group H: root_only_ns / dashboard_only_ns, 0700 Compare Dirs, & REAL Sampling tracemalloc <= 2 MiB
# ==============================================================================


class TestGroupHMetricsWorkflowAndRealSamplingTracemalloc(unittest.TestCase):
    def test_offline_workflow_creates_0700_nonlinked_compare_dirs_before_download(self):
        """v1-red / v2-green: offline workflow explicitly creates/checks 0700 non-linked arm-serial & arm-candidate BEFORE download."""
        wf = OFFLINE_WORKFLOW_PATH.read_text(encoding='utf-8')
        prep_idx = wf.index('mkdir -m 0700 "$RUNNER_TEMP/arm-serial" "$RUNNER_TEMP/arm-candidate"')
        dl_serial_idx = wf.index('name: Download serial arm artifact')
        dl_cand_idx = wf.index('name: Download candidate arm artifact')
        self.assertLess(prep_idx, dl_serial_idx)
        self.assertLess(prep_idx, dl_cand_idx)
        self.assertIn('test -d "$d" && test ! -L "$d"', wf)
        self.assertIn("stat -c '%a'", wf)
        self.assertIn('--expected-candidate-sha256', wf)
        self.assertIn('--expected-root-controller-sha256', wf)
        self.assertIn('--expected-root-bootstrap-sha256', wf)

    def test_real_sampling_tracemalloc_4800_ticks_512_pids_108_names_under_2mib(self):
        """v1-red / v2-green: REAL PhaseBObserver.sample_live_tick() tracemalloc <= 2 MiB across 4,800 ticks @ 512 PIDs & 108 names.

        Isolates ONLY the lifetime byte circuit breaker as A6 §3.3(4) explicitly permits, while exercising
        the ACTUAL _read_complete_bounded_file, _read_bounded_prefix, _run_ancestry_pass, _verify_pid1_prefix_and_state,
        _read_metrics_5, _parse_worker_argv, PPID retry, Pass-2 re-census, peak coexistence, and all 108 worker names!
        """
        # Build immutable pre-allocated inert virtual filesystem backing 512 PIDs BEFORE tracemalloc.start()
        init_pid, init_start = 100, 12345
        proc_root = Path('/virt/proc')
        cg_dir = Path('/virt/cg/libpod-cand.scope')

        # 512 PIDs: init (100), 4 direct parallel worker slots (101..104), plus 507 descendants (105..611)
        all_pids_normal = list(range(100, 612))  # 512 PIDs
        assert len(all_pids_normal) == 512
        all_pids_after_recensus = [p for p in all_pids_normal if p != 150]  # 511 PIDs after early PID 150 vanishes (50 + 511 = 561 <= 640!)

        parallel_names = [f'test_suite_{i:03d}.py' for i in range(107)]
        all_108_names = [*parallel_names, pcg.GOOGLE_SERIAL_BASENAME]
        assert len(all_108_names) == 108

        jobs = [('tests', 'tests', n) for n in all_108_names]
        boot_script = 'trap "exit 143" TERM\nexec /measure/venv/bin/python -IB /inputs/root-controller.py controller "$@"\n'
        shell_pref = pcg.build_expected_shell_prefix(boot_script)
        ctrl_full = pcg.build_expected_controller_full_cmdline(jobs)
        worker_cmds = {n: _worker_cmd(n) for n in all_108_names}

        procs_bytes_512 = ('\n'.join(str(p) for p in all_pids_normal) + '\n').encode('ascii')
        procs_bytes_511 = ('\n'.join(str(p) for p in all_pids_after_recensus) + '\n').encode('ascii')
        procs_bytes_google = b'100\n101\n'

        static_files: dict[str, bytes] = {
            str(cg_dir / 'memory.peak'): b'209715200\n',
            str(cg_dir / 'pids.peak'): b'512\n',
            str(cg_dir / 'memory.current'): b'104857600\n',
            str(cg_dir / 'pids.current'): b'512\n',
            str(cg_dir / 'cpu.stat'): b'usage_usec 999999\nuser_usec 500000\nsystem_usec 499999\n',
            str(proc_root / str(init_pid) / 'stat'): _make_proc_stat(init_pid, 'S', 1, init_pid, init_start).encode('ascii'),
            str(proc_root / str(init_pid) / 'cmdline'): ctrl_full,
        }
        for p in range(101, 105):
            static_files[str(proc_root / str(p) / 'stat')] = _make_proc_stat(p, 'S', init_pid, p, init_start + p).encode('ascii')
        for p in range(105, 612):
            parent = 101 + ((p - 105) % 4)
            static_files[str(proc_root / str(p) / 'stat')] = _make_proc_stat(p, 'S', parent, parent, init_start + p).encode('ascii')
        retry_stat_bad = _make_proc_stat(105, 'S', 0, 101, init_start + 105).encode('ascii')

        reg_st = os.stat_result((stat.S_IFREG | 0o444, 1, 1, 1, 0, 0, 64, 0, 0, 0))
        ns_st = os.stat_result((stat.S_IFREG | 0o444, 424242, 77, 1, 0, 0, 0, 0, 0, 0))

        # Mutable tick scenario controller (kept outside observer; zero unbounded growth)
        sim = {
            'tick': 0,
            'retry_phase': 0,
            'recensus_phase': 0,
            'next_fd': 1000,
            'open_fds': {},
            'slot_cmds': [worker_cmds[parallel_names[i]] for i in range(4)],
        }
        cg_procs_str = str(cg_dir / 'cgroup.procs')
        stat_105_str = str(proc_root / '105' / 'stat')
        stat_150_str = str(proc_root / '150' / 'stat')
        slot_cmd_paths = {str(proc_root / str(101 + i) / 'cmdline'): i for i in range(4)}

        def fake_open(path, flags, *args, **kwargs):
            ps = str(path)
            if ps == cg_procs_str:
                if sim['tick'] == 4799:
                    data = procs_bytes_google
                elif sim['recensus_phase'] == 2:
                    data = procs_bytes_511
                else:
                    data = procs_bytes_512
            elif ps == stat_150_str and sim['recensus_phase'] == 1:
                sim['recensus_phase'] = 2
                raise FileNotFoundError('vanished prev verified pid 150')
            elif ps == stat_105_str and sim['retry_phase'] == 1:
                sim['retry_phase'] = 2
                data = retry_stat_bad
            elif ps in slot_cmd_paths:
                data = sim['slot_cmds'][slot_cmd_paths[ps]]
            else:
                data = static_files[ps]
            fd = sim['next_fd']
            sim['next_fd'] += 1
            sim['open_fds'][fd] = (data, 0)
            return fd

        def fake_fstat(fd):
            return reg_st

        def fake_read(fd, n):
            data, pos = sim['open_fds'][fd]
            if pos >= len(data):
                return b''
            chunk = data[pos:pos + n]
            sim['open_fds'][fd] = (data, pos + len(chunk))
            return chunk

        def fake_close(fd):
            sim['open_fds'].pop(fd, None)

        def fake_stat(path, *args, **kwargs):
            return ns_st

        ns_id = (ns_st.st_dev, ns_st.st_ino)
        clock_box = [1_000_000]

        def clock_ns():
            clock_box[0] += 250_000_000
            return clock_box[0]

        # Start tracemalloc BEFORE allocating observer, roster, and state!
        tracemalloc.start()
        try:
            roster = frozenset(all_108_names)
            obs = pcg.PhaseBObserver(
                pcg.CANDIDATE_ROOT_PROFILE,
                podman_flags=['/usr/bin/podman'], podman_env={}, cwd=Path('/tmp'),
                expected_worker_basenames=roster,
                expected_shell_prefix=shell_pref,
                expected_full_cmdline=ctrl_full,
                proc_root=proc_root, cgroup_root=Path('/virt/cg'),
                clock_ns=clock_ns,
            )
            state = {
                'live_ticks': 0, 'accepted_live_ticks': 0, 'max_pids_seen': 0, 'recensus_count': 0,
                'observed_peaks': None, 'memory_current_max': 0, 'pids_current_max': 0, 'last_live_ns': None,
                'active_parallel_peak': 0, 'four_workers_first_seen_ns': None, 'last_parallel_worker_seen_ns': None,
                'google_serial_first_seen_ns': None, 'unknown_worker_count': 0, 'c1_signal_sent': False,
                'orphan_reparented_seen': False, 'orphan_last_seen_ns': None, 'reason': 'ok',
            }
            cid = 'e' * 64
            mid_current = 0
            with mock.patch('preflight_cgroup.os.open', new=fake_open), \
                 mock.patch('preflight_cgroup.os.fstat', new=fake_fstat), \
                 mock.patch('preflight_cgroup.os.read', new=fake_read), \
                 mock.patch('preflight_cgroup.os.close', new=fake_close), \
                 mock.patch('preflight_cgroup.os.stat', new=fake_stat):
                for tick_idx in range(4_800):
                    sim['tick'] = tick_idx
                    # Isolate ONLY the lifetime byte circuit breaker per A6 §3.3(4) (keep real tick_limit & per-file limits!)
                    obs.budget.live_remaining = pcg.TICK_CEILING_512_B * 2
                    if tick_idx == 10:
                        sim['retry_phase'] = 1  # exercise bounded PPID retry!
                    else:
                        sim['retry_phase'] = 0
                    if tick_idx == 20:
                        sim['recensus_phase'] = 1  # exercise full Pass-2 discard & re-census!
                    else:
                        sim['recensus_phase'] = 0

                    if tick_idx == 4_799:
                        sim['slot_cmds'][0] = worker_cmds[pcg.GOOGLE_SERIAL_BASENAME]
                    else:
                        base = (tick_idx * 4) % 107
                        for slot_i in range(4):
                            sim['slot_cmds'][slot_i] = worker_cmds[parallel_names[(base + slot_i) % 107]]

                    ok, tag = obs.sample_live_tick(cg_dir, init_pid, init_start, ns_id, state, cid)
                    self.assertTrue(ok, f'tick {tick_idx} failed: {state["reason"]}')
                    self.assertEqual(tag, 'ok')
                    if tick_idx == 2_400:
                        mid_current, _ = tracemalloc.get_traced_memory()

            end_current, peak_traced = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        self.assertEqual(state['accepted_live_ticks'], 4_800)
        self.assertEqual(state['max_pids_seen'], 512)
        self.assertEqual(state['recensus_count'], 1)
        self.assertEqual(state['active_parallel_peak'], 4)
        self.assertEqual(len(obs._seen_worker_basenames), 108)
        self.assertIsNotNone(state['four_workers_first_seen_ns'])
        self.assertIsNotNone(state['google_serial_first_seen_ns'])
        self.assertLess(state['last_parallel_worker_seen_ns'], state['google_serial_first_seen_ns'])
        self.assertLessEqual(peak_traced, 2 * 1024 * 1024, f'Real sampling peak {peak_traced} B exceeded 2 MiB')
        self.assertLess(abs(end_current - mid_current), 65_536, f'Non-O(1) retention drift: mid={mid_current} end={end_current}')
        self.assertEqual(len(sim['open_fds']), 0)


# ==============================================================================
# Gate 2 v3 Targeted Controls (Fixes 1–6: Isolated -IB CLI, Real PythonCopy Lifetime,
# Candidate Whole-Arm Control Custody, v19 Peak Validity, Lifetime & Pass-2 Exhaustion)
# ==============================================================================


class TestV3IsolatedCLIAndRealCopyWholeArm(unittest.TestCase):
    def _export_clean_9faf_source(self, dst: Path):
        clean_src = _export_exact_9faf_source(dst)
        _bind_exact_9faf_modules(clean_src, ('core_coverage', 'sonar_coverage', 'sonar_sandbox'))
        return clean_src

    def test_isolated_python_IB_cli_entry_without_sys_path(self):
        """v2-red / v3-green (Fix #1): exact workflow python3 -IB measure.py and fanin.py resolve sibling preflight_cgroup."""
        env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': '/tmp', 'LANG': 'C'}
        for script_name in ('measure.py', 'fanin.py'):
            script_path = QUAL_DIR / script_name
            proc = subprocess.run(
                [sys.executable, '-IB', str(script_path), '--help'],
                cwd='/tmp', env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15, check=False,
            )
            self.assertEqual(proc.returncode, 0, f'{script_name} failed under python3 -IB: {proc.stderr.decode("utf-8", "replace")}')
            self.assertIn(b'usage:', proc.stdout.lower())

        # Also prove isolated -IB direct module import with QUAL_DIR absent from sys.path
        probe_code = (
            'import importlib.util, sys\n'
            f'p = {str(QUAL_DIR)!r}\n'
            'assert p not in sys.path\n'
            'for n in ("measure.py", "fanin.py"):\n'
            '    spec = importlib.util.spec_from_file_location("iso_" + n[:-3], p + "/" + n)\n'
            '    m = importlib.util.module_from_spec(spec)\n'
            '    spec.loader.exec_module(m)\n'
            '    assert hasattr(m, "pcg") and hasattr(m.pcg, "PhaseBObserver")\n'
        )
        proc2 = subprocess.run(
            [sys.executable, '-IB', '-c', probe_code],
            cwd='/tmp', env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15, check=False,
        )
        self.assertEqual(proc2.returncode, 0, f'Isolated -IB import failed: {proc2.stderr.decode("utf-8", "replace")}')

    def test_whole_run_arm_with_real_default_python_copy_slot_healthy_and_earlier_failure(self):
        """v2-red / v3-green (Fix #2): WHOLE run_arm with real default PythonCopy (whose scratch_fd closes at context exit)."""
        wf_sha = '4' * 64

        class InertStore:
            def __init__(self, sroot: Path, fail_on_own_pull: Exception | None = None):
                self.root = sroot
                self.runtime = sroot / 'runtime'
                self.root.mkdir(mode=0o700)
                self.runtime.mkdir(mode=0o700)
                (self.runtime / 'xdg').mkdir(mode=0o700)
                conf = self.root / 'containers.conf'
                conf.write_text('[engine]\nlock_type="file"\ncgroup_manager="systemd"\n', encoding='ascii')
                stor = self.root / 'storage.conf'
                stor.write_text('[storage]\ndriver="vfs"\n', encoding='ascii')
                self.flags = ['/usr/bin/podman', '--storage-driver=vfs']
                self.env = {
                    'PATH': '/usr/bin:/bin', 'LANG': 'C',
                    'CONTAINERS_CONF': str(conf), 'CONTAINERS_STORAGE_CONF': str(stor),
                    'XDG_RUNTIME_DIR': str(self.runtime / 'xdg'),
                    'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/run/user/1000/bus',
                }
                self.retired = False
                self._fail_on_own_pull = fail_on_own_pull

            def verify(self):
                pass

            def invoke(self, *args, **kwargs):
                return 0, b'', b''

            def require(self, *args, **kwargs):
                if args[:2] == ('image', 'inspect') and args[4] == pcg.SNAPSHOT_OWN_IMAGE_REF and self._fail_on_own_pull is not None:
                    raise self._fail_on_own_pull
                if args[:2] == ('image', 'inspect'):
                    role = 'root' if args[4] == pcg.SNAPSHOT_ROOT_IMAGE_REF else 'dashboard'
                    leaf, cfg = measure.IMAGE_PROOF[role]
                    return f'sha256:{cfg}|sha256:{leaf}|linux|amd64|7|x'.encode('ascii')
                if args[:2] == ('images', '--all'):
                    return f'sha256:{pcg.SNAPSHOT_ROOT_IMAGE_CONFIG}\nsha256:{pcg.SNAPSHOT_OWN_IMAGE_CONFIG}\n'.encode('ascii')
                return b''

            def remove_container(self):
                pass

            def run(self, *args, **kwargs):
                self.remove_container()
                return 0, b'OC-COVERAGE-XML\n<coverage/>', b''

            def cleanup(self):
                shutil.rmtree(self.runtime)
                shutil.rmtree(self.root)
                self.retired = True

        class PassingObserver:
            def __init__(self, profile, *args, **kwargs):
                self.profile = profile
                self._custody = pcg.new_custody_record()
                self._thread = None
                self._started = True
                self._start_pending = False
                self.dispatch_never_occurred = False
                self.error = None
                self.result = _valid_observer_record(profile)

            def start(self):
                pass

            def is_alive(self):
                return False

            def is_settled(self):
                return True

            def stop_and_join(self, timeout=5.0):
                pass

        with tempfile.TemporaryDirectory() as td:
            td_phys = Path(td).resolve(strict=True)
            clean_src = self._export_clean_9faf_source(td_phys / 'clean-src')

            # (a) Healthy WHOLE run_arm with real default _default_python_copy_slot (source_copy_slot_factory=None!)
            scratch1 = td_phys / 'scratch-ok'
            out1 = td_phys / 'out-ok'
            scratch1.mkdir(mode=0o700)
            out1.mkdir(mode=0o700)

            @contextmanager
            def ok_store_ctx(sroot):
                st = InertStore(sroot)
                try:
                    yield st
                finally:
                    st.cleanup()

            with mock.patch.object(measure.pcg, 'configure_systemd_cgroup_store', return_value={'cgroup_manager': 'systemd'}):
                rec_ok = measure.run_arm(
                    'serial',
                    git_dir=clean_src, scratch_dir=scratch1, out_dir=out1,
                    workflow_sha256=wf_sha,
                    hosted_override=_make_hosted(wf_sha),
                    store_ctx_factory=ok_store_ctx,
                    observer_factory=lambda prof, st, **kw: PassingObserver(prof),
                    tooling_builder=lambda sd, sb: sd / 'tooling',
                    jobs_provider=lambda gd: ([('tests', 'tests', 't_a.py')], [('tools/dashboard/tests', '.', 'test_d.py')]),
                    report_merger=lambda r, o: b'<?xml version="1.0"?><coverage/>',
                    checkout_verifier=lambda gd: None,
                    source_copy_slot_factory=None,  # REAL production PythonCopy!
                    cgroup_retire_fn=lambda p: True,
                )
            self.assertTrue(rec_ok['passed'])
            self.assertEqual(rec_ok['cleanup_state'], 'retired_clean')
            self.assertTrue(all(rec_ok['retirement'].values()))
            self.assertFalse((scratch1 / 'python-copy').exists())

            # (b) Earlier failure WHOLE run_arm with real default PythonCopy -> exact primary exc & safe refusal receipt (NO EBADF!)
            scratch2 = td_phys / 'scratch-fail'
            out2 = td_phys / 'out-fail'
            scratch2.mkdir(mode=0o700)
            out2.mkdir(mode=0o700)
            primary_err = OSError(errno.ENOSPC, 'disk full during own pull')

            @contextmanager
            def fail_store_ctx(sroot):
                st = InertStore(sroot, fail_on_own_pull=primary_err)
                try:
                    yield st
                finally:
                    st.cleanup()

            with mock.patch.object(measure.pcg, 'configure_systemd_cgroup_store', return_value={'cgroup_manager': 'systemd'}):
                with self.assertRaises(OSError) as ctx:
                    measure.run_arm(
                        'serial',
                        git_dir=clean_src, scratch_dir=scratch2, out_dir=out2,
                        workflow_sha256=wf_sha,
                        hosted_override=_make_hosted(wf_sha),
                        store_ctx_factory=fail_store_ctx,
                        observer_factory=lambda prof, st, **kw: PassingObserver(prof),
                        tooling_builder=lambda sd, sb: sd / 'tooling',
                        jobs_provider=lambda gd: ([('tests', 'tests', 't_a.py')], [('tools/dashboard/tests', '.', 'test_d.py')]),
                        report_merger=lambda r, o: b'<?xml version="1.0"?><coverage/>',
                        checkout_verifier=lambda gd: None,
                        source_copy_slot_factory=None,  # REAL production PythonCopy!
                        cgroup_retire_fn=lambda p: True,
                    )
            self.assertIs(ctx.exception, primary_err)
            refusal = json.loads((out2 / 'receipt.json').read_text(encoding='ascii'))
            self.assertFalse(refusal['passed'])
            self.assertEqual(refusal['refusal_reason'], 'disk_space_enospc')
            self.assertEqual(refusal['cleanup_state'], 'retired_clean')
            self.assertTrue(refusal['retirement']['copy_slot_retired'])

    def test_candidate_whole_run_arm_uncertain_c1_custody_marks_overall_unretired_uncertain(self):
        """v2-red / v3-green (Fix #3): main retires cleanly, C1 hits unsettled custody -> overall cleanup_state='unretired_uncertain'."""
        wf_sha = '5' * 64
        sentinel = _TrulyUnmarkableInterrupt('unsettled C1 constructor interrupt')
        with self.assertRaises(AttributeError):
            setattr(sentinel, pcg._UNSETTLED_CHILD_REAP_ATTR, True)

        with tempfile.TemporaryDirectory() as td:
            td_phys = Path(td).resolve(strict=True)
            clean_src = self._export_clean_9faf_source(td_phys / 'clean-src')
            scratch = td_phys / 'scratch'
            out_dir = td_phys / 'out'
            scratch.mkdir(mode=0o700)
            out_dir.mkdir(mode=0o700)

            created_stores = {}

            class InertStore:
                def __init__(self, sroot: Path):
                    self.root = sroot
                    self.runtime = sroot / 'runtime'
                    self.root.mkdir(mode=0o700)
                    self.runtime.mkdir(mode=0o700)
                    (self.runtime / 'xdg').mkdir(mode=0o700)
                    conf = self.root / 'containers.conf'
                    conf.write_text('[engine]\nlock_type="file"\ncgroup_manager="systemd"\n', encoding='ascii')
                    stor = self.root / 'storage.conf'
                    stor.write_text('[storage]\ndriver="vfs"\n', encoding='ascii')
                    self.flags = ['/usr/bin/podman', '--storage-driver=vfs']
                    self.env = {
                        'PATH': '/usr/bin:/bin', 'LANG': 'C',
                        'CONTAINERS_CONF': str(conf), 'CONTAINERS_STORAGE_CONF': str(stor),
                        'XDG_RUNTIME_DIR': str(self.runtime / 'xdg'),
                        'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/run/user/1000/bus',
                    }
                    self.retired = False
                    self.cleaned = False
                    created_stores[sroot.parent.name if sroot.name == 'store' else sroot.name] = self

                def verify(self):
                    pass

                def invoke(self, *args, **kwargs):
                    return 0, b'', b''

                def require(self, *args, **kwargs):
                    if args[:2] == ('image', 'inspect'):
                        role = 'root' if args[4] == pcg.SNAPSHOT_ROOT_IMAGE_REF else 'dashboard'
                        leaf, cfg = measure.IMAGE_PROOF[role]
                        return f'sha256:{cfg}|sha256:{leaf}|linux|amd64|7|x'.encode('ascii')
                    if args[:2] == ('images', '--all'):
                        return f'sha256:{pcg.SNAPSHOT_ROOT_IMAGE_CONFIG}\nsha256:{pcg.SNAPSHOT_OWN_IMAGE_CONFIG}\n'.encode('ascii')
                    return b''

                def remove_container(self):
                    pass

                def run(self, *args, **kwargs):
                    self.remove_container()
                    return 0, b'OC-COVERAGE-XML\n<coverage/>', b''

                def cleanup(self):
                    self.cleaned = True
                    shutil.rmtree(self.runtime)
                    shutil.rmtree(self.root)
                    self.retired = True

            @contextmanager
            def store_ctx(sroot):
                st = InertStore(sroot)
                try:
                    yield st
                finally:
                    try:
                        st.cleanup()
                    except RuntimeError:
                        pass  # blocked by teardown_gate!

            class FakeObs:
                def __init__(self, profile):
                    self.profile = profile
                    self._custody = pcg.new_custody_record()
                    self._thread = None
                    self._started = True
                    self._start_pending = False
                    self.dispatch_never_occurred = False
                    if profile.name == 'control_c1':
                        self._custody['unsettled'] = True
                        self.error = sentinel
                        self.result = None
                    else:
                        self.error = None
                        self.result = _valid_observer_record(profile)

                def start(self):
                    pass

                def is_alive(self):
                    return False

                def is_settled(self):
                    return self.profile.name != 'control_c1'

                def stop_and_join(self, timeout=5.0):
                    pass

            with self.assertRaises(_TrulyUnmarkableInterrupt) as ctx:
                measure.run_arm(
                    'candidate',
                    git_dir=clean_src, scratch_dir=scratch, out_dir=out_dir,
                    workflow_sha256=wf_sha,
                    candidate_sandbox_path=CANDIDATE_SANDBOX_PATH,
                    hosted_override=_make_hosted(wf_sha),
                    store_ctx_factory=store_ctx,
                    observer_factory=lambda prof, st, **kw: FakeObs(prof),
                    tooling_builder=lambda sd, sb: sd / 'tooling',
                    jobs_provider=lambda gd: ([('tests', 'tests', 't_a.py')], [('tools/dashboard/tests', '.', 'test_d.py')]),
                    report_merger=lambda r, o: b'<?xml version="1.0"?><coverage/>',
                    checkout_verifier=lambda gd: None,
                    source_copy_slot_factory=None,
                    cgroup_retire_fn=lambda p: True,
                )

            self.assertIs(ctx.exception, sentinel)
            self.assertFalse(pcg.has_unsettled_child_reap(ctx.exception))
            rec = json.loads((out_dir / 'receipt.json').read_text(encoding='ascii'))
            self.assertFalse(rec['passed'])
            self.assertEqual(rec['refusal_reason'], 'custody_unsettled')
            self.assertEqual(rec['cleanup_state'], 'unretired_uncertain')
            self.assertEqual(rec['controls']['c1']['cleanup_state'], 'unretired_uncertain')
            self.assertFalse(rec['controls']['c1']['store_retired_enoent'])
            self.assertTrue(created_stores['main-store'].retired)
            self.assertFalse(created_stores['c1-scratch'].cleaned, 'Unsettled C1 Store.cleanup MUST NOT run')
            self.assertTrue((scratch / 'c1-scratch' / 'store').exists(), 'Unsettled C1 Store MUST be retained')
            self.assertTrue((scratch / 'c1-scratch' / 'c1-synthetic-tree').exists(), 'Unsettled C1 synth tree MUST be retained')
            sv_labels = [p['label'] for p in rec['statvfs_checkpoints']]
            self.assertIn('pre_c1_store', sv_labels)
            self.assertNotIn('post_c1_cleanup', sv_labels, 'MUST NOT fabricate post_c1_cleanup when C1 retained')


class TestV3PeakValidityAndExhaustionGuards(unittest.TestCase):
    def _build_serial_observer(self, td: Path, *, poller_events, clock_values=None):
        init_pid, init_start = 4400, 99999
        cid = 'b' * 64
        cg_rel = f'/user.slice/libpod-{cid}.scope'
        proc, cg_root, cg_dir = _make_fake_proc_and_cg(td, init_pid, init_start, cg_rel, profile=pcg.SERIAL_ROOT_PROFILE)
        script = 'echo peak-test'
        jobs = [('tests', 'tests', 'test_a.py')]
        full_cmd = pcg.build_expected_shell_full_cmdline(script, jobs)
        shell_pref = pcg.build_expected_shell_prefix(script)
        (proc / str(init_pid) / 'cmdline').write_bytes(full_cmd)
        ticks = iter(clock_values or [1_000_000 + i * 100_000 for i in range(50)])
        obs = pcg.PhaseBObserver(
            pcg.SERIAL_ROOT_PROFILE,
            podman_flags=['/usr/bin/podman'], podman_env={}, cwd=td,
            expected_shell_prefix=shell_pref, expected_full_cmdline=full_cmd,
            proc_root=proc, cgroup_root=cg_root,
            clock_ns=lambda: next(ticks, 9_999_999_999),
            inspect_runner=lambda *a, **kw: (0, f'{cid}|true|{init_pid}\n'.encode('ascii'), b''),
            pidfd_opener=lambda pid: 99,
            poller_factory=lambda: _FakePoller(poller_events),
            close_fn=lambda fd: None,
        )
        return obs, proc, cg_dir, init_pid

    def test_prior_valid_to_invalid_live_then_disappearance_refused_for_each_peak(self):
        """v2-red / v3-green (Fix #4): valid tick -> invalid live peak -> dir disappearance MUST refuse cgroup_metrics_invalid."""
        invalid_cases = (
            ('memory.peak', '0\n'),
            ('pids.peak', '0\n'),
            ('cpu.stat', 'user_usec 10\nsystem_usec 5\n'),  # missing usage_usec!
        )
        for fname, bad_val in invalid_cases:
            with tempfile.TemporaryDirectory() as td:
                # Tick 1 valid -> poll None -> mutate metric -> Tick 2 invalid -> poll POLLIN & dir gone!
                obs, _, cg_dir, _ = self._build_serial_observer(Path(td), poller_events=[None, select.POLLIN])
                poll_n = {'n': 0}
                orig_poll = _FakePoller.poll

                def scripted_poll(self_p, timeout_ms=None):
                    poll_n['n'] += 1
                    if poll_n['n'] == 1:
                        (cg_dir / fname).write_text(bad_val, encoding='ascii')
                    else:
                        shutil.rmtree(cg_dir, ignore_errors=True)
                    return orig_poll(self_p, timeout_ms)

                with mock.patch.object(_FakePoller, 'poll', scripted_poll):
                    obs._run_loop()
                self.assertFalse(obs.result['passed'], f'Expected refusal for live invalid {fname}')
                self.assertEqual(obs.result['reason'], 'cgroup_metrics_invalid')

    def test_prior_valid_to_invalid_final_refused_and_zero_current_with_valid_peaks_passes(self):
        """v2-red / v3-green (Fix #4): invalid final peak refuses; zero memory.current & pids.current with valid peaks passes."""
        invalid_cases = (
            ('memory.peak', '0\n'),
            ('pids.peak', '0\n'),
            ('cpu.stat', 'user_usec 10\n'),
        )
        for fname, bad_val in invalid_cases:
            with tempfile.TemporaryDirectory() as td:
                obs, _, cg_dir, _ = self._build_serial_observer(Path(td), poller_events=[select.POLLIN])
                orig_poll = _FakePoller.poll

                def poison_final(self_p, timeout_ms=None):
                    (cg_dir / 'cgroup.procs').write_text('', encoding='ascii')
                    (cg_dir / fname).write_text(bad_val, encoding='ascii')
                    return orig_poll(self_p, timeout_ms)

                with mock.patch.object(_FakePoller, 'poll', poison_final):
                    obs._run_loop()
                self.assertFalse(obs.result['passed'], f'Expected refusal for final invalid {fname}')
                self.assertEqual(obs.result['reason'], 'cgroup_metrics_invalid')
                self.assertEqual(obs.result['exit_tail_scope'], 'unobserved')
                # Must NOT overwrite prior valid peaks with invalid zero!
                self.assertTrue(pcg._validate_peaks(obs.result['observed_peaks']))

        # Positive boundary: empty final cgroup with memory.current=0 and pids.current=0 + valid peaks PASSES!
        with tempfile.TemporaryDirectory() as td:
            obs, _, cg_dir, _ = self._build_serial_observer(Path(td), poller_events=[select.POLLIN])
            orig_poll = _FakePoller.poll

            def empty_zero_current(self_p, timeout_ms=None):
                (cg_dir / 'cgroup.procs').write_text('', encoding='ascii')
                (cg_dir / 'memory.current').write_text('0\n', encoding='ascii')
                (cg_dir / 'pids.current').write_text('0\n', encoding='ascii')
                return orig_poll(self_p, timeout_ms)

            with mock.patch.object(_FakePoller, 'poll', empty_zero_current):
                obs._run_loop()
            self.assertTrue(obs.result['passed'], obs.result)
            self.assertEqual(obs.result['exit_tail_scope'], 'post_exit_before_cgroup_teardown')

    def test_external_readback_refuses_missing_malformed_zero_peaks_and_missing_usage_usec(self):
        """v2-red / v3-green (Fix #4): verify_phase_b_external_readback rejects invalid observed_peaks."""
        helper = TestGroupEExternalReadbackBindings()
        bad_peaks_cases = [
            None,
            {'memory.peak': '761856', 'pids.peak': '4'},  # missing cpu.stat
            {'memory.peak': '761856', 'pids.peak': '4', 'cpu.stat': 'usage_usec 1', 'extra': '1'},  # extra key
            {'memory.peak': '0', 'pids.peak': '4', 'cpu.stat': 'usage_usec 1'},  # zero memory.peak
            {'memory.peak': '761856', 'pids.peak': '0', 'cpu.stat': 'usage_usec 1'},  # zero pids.peak
            {'memory.peak': '761856', 'pids.peak': '4', 'cpu.stat': 'user_usec 10\nsystem_usec 5'},  # missing usage_usec
        ]
        for bad_peaks in bad_peaks_cases:
            wf_b, wf_s, rx, dx, repx, sr, cr, mr = helper._build_valid_packet()
            sr['launches']['root']['observed_peaks'] = bad_peaks
            with self.assertRaises(ValueError, msg=f'Expected external readback refusal for peaks={bad_peaks!r}'):
                helper._verify(wf_b, wf_s, rx, dx, repx, sr, cr, mr)

    def test_actual_sampler_lifetime_budget_exhaustion_without_replenishment_preserves_final_reserve(self):
        """v2-red / v3-green (Fix #6): real sample_live_tick exhausts live_remaining without replenishment; final reserve untouched."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            init_pid, init_start = 7100, 12345
            proc, cg_root, cg_dir = _make_fake_proc_and_cg(root, init_pid, init_start, '/user.slice/libpod-life.scope', pcg.SERIAL_ROOT_PROFILE)
            script = 'echo lifetime-budget-test'
            jobs = [('tests', 'tests', 'test_a.py')]
            full_cmd = pcg.build_expected_shell_full_cmdline(script, jobs)
            shell_pref = pcg.build_expected_shell_prefix(script)
            (proc / str(init_pid) / 'cmdline').write_bytes(full_cmd)

            obs = pcg.PhaseBObserver(
                pcg.SERIAL_ROOT_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=root,
                expected_shell_prefix=shell_pref, expected_full_cmdline=full_cmd,
                proc_root=proc, cgroup_root=cg_root, clock_ns=lambda: 5_000_000,
            )
            state = {
                'live_ticks': 0, 'accepted_live_ticks': 0, 'max_pids_seen': 0, 'recensus_count': 0,
                'observed_peaks': None, 'memory_current_max': 0, 'pids_current_max': 0, 'last_live_ns': None,
                'reason': 'ok', 'container_exit_ns': None, 'exit_tail_scope': 'unobserved',
                'exit_tail_gap_ms': None, 'final_procs_empty': None,
            }
            ns_id = pcg._pid_ns_id(proc, init_pid)

            # Tick 1 measures exact per-tick live cost, then cap live_remaining strictly below 1 full tick (NO replenishment!)
            ok1, _ = obs.sample_live_tick(cg_dir, init_pid, init_start, ns_id, state, 'a' * 64)
            self.assertTrue(ok1)
            one_tick_bytes = obs.budget.tick_bytes
            self.assertGreater(one_tick_bytes, 40)
            obs.budget.live_remaining = one_tick_bytes // 2  # enough to read partial bytes, NOT enough for tick 2
            bytes_before_tick2 = obs.budget.bytes_read

            ok2, tag2 = obs.sample_live_tick(cg_dir, init_pid, init_start, ns_id, state, 'a' * 64)
            self.assertFalse(ok2)
            self.assertEqual(tag2, 'fail')
            self.assertEqual(state['reason'], 'observer_budget_exceeded')
            self.assertTrue(obs.budget.budget_exceeded)
            # Partial / all-attempt bytes were charged before refusal!
            self.assertGreater(obs.budget.bytes_read, bytes_before_tick2)
            # Final reservation pool MUST remain 100% untouched and still usable for record_final_exit!
            self.assertEqual(obs.budget.final_remaining, pcg.FINAL_RESERVE_256_B)
            (cg_dir / 'cgroup.procs').write_text('', encoding='ascii')
            self.assertTrue(obs.record_final_exit(cg_dir, state))
            self.assertEqual(state['exit_tail_scope'], 'post_exit_before_cgroup_teardown')
            self.assertLess(obs.budget.final_remaining, pcg.FINAL_RESERVE_256_B)
            self.assertTrue(pcg.observer_settled(obs, require_result=False))

    def test_combined_pass1_pass2_max_stat_reads_exhaustion_refuses_without_pass1_leak(self):
        """v2-red / v3-green (Fix #6): combined Pass-1 + Pass-2 stat attempts > MAX_STAT_READS (640) fails closed without Pass-1 leak."""
        init_pid, init_start = 100, 12345
        proc_root = Path('/virt2/proc')
        cg_dir = Path('/virt2/cg/libpod-exhaust.scope')
        all_pids = list(range(100, 612))  # 512 PIDs
        # Vanish PID 300 (after ~200 Pass-1 stat reads) -> Pass 2 needs 511 reads -> 200 + 511 = 711 > 640!
        pids_pass2 = [p for p in all_pids if p != 300]
        procs_p1 = ('\n'.join(str(p) for p in all_pids) + '\n').encode('ascii')
        procs_p2 = ('\n'.join(str(p) for p in pids_pass2) + '\n').encode('ascii')

        jobs = [('tests', 'tests', 'test_w1.py'), ('tests', 'tests', pcg.GOOGLE_SERIAL_BASENAME)]
        boot = 'trap "exit 143" TERM\nexec /measure/venv/bin/python -IB /inputs/root-controller.py controller "$@"\n'
        shell_pref = pcg.build_expected_shell_prefix(boot)
        ctrl_full = pcg.build_expected_controller_full_cmdline(jobs)
        static_files = {
            str(cg_dir / 'memory.peak'): b'209715200\n',
            str(cg_dir / 'pids.peak'): b'512\n',
            str(cg_dir / 'memory.current'): b'104857600\n',
            str(cg_dir / 'pids.current'): b'512\n',
            str(cg_dir / 'cpu.stat'): b'usage_usec 999999\n',
            str(proc_root / str(init_pid) / 'stat'): _make_proc_stat(init_pid, 'S', 1, init_pid, init_start).encode('ascii'),
            str(proc_root / str(init_pid) / 'cmdline'): ctrl_full,
            str(proc_root / '101' / 'cmdline'): _worker_cmd('test_w1.py'),
        }
        for p in range(101, 612):
            static_files[str(proc_root / str(p) / 'stat')] = _make_proc_stat(p, 'S', init_pid, p, init_start + p).encode('ascii')

        reg_st = os.stat_result((stat.S_IFREG | 0o444, 1, 1, 1, 0, 0, 64, 0, 0, 0))
        ns_st = os.stat_result((stat.S_IFREG | 0o444, 515151, 88, 1, 0, 0, 0, 0, 0, 0))
        sim = {'phase': 1, 'fd': 2000, 'open': {}}
        cg_procs_s = str(cg_dir / 'cgroup.procs')
        stat_300_s = str(proc_root / '300' / 'stat')

        def f_open(path, flags, *a, **kw):
            ps = str(path)
            if ps == cg_procs_s:
                data = procs_p2 if sim['phase'] == 2 else procs_p1
            elif ps == stat_300_s and sim['phase'] == 1:
                sim['phase'] = 2
                raise FileNotFoundError('vanished prev verified pid 300')
            else:
                data = static_files[ps]
            fd = sim['fd']; sim['fd'] += 1; sim['open'][fd] = (data, 0); return fd

        def f_read(fd, n):
            data, pos = sim['open'][fd]
            if pos >= len(data):
                return b''
            chunk = data[pos:pos + n]; sim['open'][fd] = (data, pos + len(chunk)); return chunk

        obs = pcg.PhaseBObserver(
            pcg.CANDIDATE_ROOT_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=Path('/tmp'),
            expected_worker_basenames=frozenset({'test_w1.py', pcg.GOOGLE_SERIAL_BASENAME}),
            expected_shell_prefix=shell_pref, expected_full_cmdline=ctrl_full,
            proc_root=proc_root, cgroup_root=Path('/virt2/cg'), clock_ns=lambda: 9_000_000,
        )
        # Pre-seed verified set from a prior tick so PID 300 triggers Pass-2 re-census!
        obs._prev_verified_pids = set(all_pids)
        obs._pid1_state = 'controller'
        obs._full_cmdline_verified = True
        state = {
            'live_ticks': 0, 'accepted_live_ticks': 0, 'max_pids_seen': 0, 'recensus_count': 0,
            'observed_peaks': None, 'memory_current_max': 0, 'pids_current_max': 0, 'last_live_ns': None,
            'active_parallel_peak': 0, 'four_workers_first_seen_ns': None, 'last_parallel_worker_seen_ns': None,
            'google_serial_first_seen_ns': None, 'unknown_worker_count': 0, 'c1_signal_sent': False,
            'orphan_reparented_seen': False, 'orphan_last_seen_ns': None, 'reason': 'ok',
        }
        with mock.patch('preflight_cgroup.os.open', new=f_open), \
             mock.patch('preflight_cgroup.os.fstat', new=lambda fd: reg_st), \
             mock.patch('preflight_cgroup.os.read', new=f_read), \
             mock.patch('preflight_cgroup.os.close', new=lambda fd: sim['open'].pop(fd, None)), \
             mock.patch('preflight_cgroup.os.stat', new=lambda p, *a, **kw: ns_st):
            ok, tag = obs.sample_live_tick(cg_dir, init_pid, init_start, (ns_st.st_dev, ns_st.st_ino), state, 'c' * 64)

        self.assertFalse(ok)
        self.assertEqual(tag, 'fail')
        self.assertEqual(sim['phase'], 2, 'Pass-2 re-census MUST have been triggered before exhaustion')
        self.assertEqual(state['reason'], 'cgroup_ancestry_reads_bound_exceeded')
        self.assertEqual(state['accepted_live_ticks'], 0, 'Exhausted two-pass tick MUST NOT be accepted')
        self.assertEqual(state['recensus_count'], 0)
        self.assertEqual(obs._prev_verified_pids, set(all_pids), 'Prior verified PID set MUST remain unmodified')
        self.assertEqual(obs._seen_worker_basenames, set(), 'ZERO Pass-1 worker basenames may leak on failed Pass-2')


# ==============================================================================
# Gate 2 v4 Control Lifecycle Barriers (Residuals 1 & 2: Pre-Acquisition Registration
# and Mandatory C1 Affirmative ENOENT Retirement Barrier Before C2)
# ==============================================================================


class TestV4ControlLifecycleBarriers(unittest.TestCase):
    def _export_clean_9faf_source(self, dst: Path):
        clean_src = _export_exact_9faf_source(dst)
        _bind_exact_9faf_modules(clean_src, ('core_coverage', 'sonar_coverage', 'sonar_sandbox'))
        return clean_src

    def _run_candidate_arm(self, *, clean_src: Path, scratch: Path, out_dir: Path, wf_sha: str, tracker: dict):
        class InertStore:
            def __init__(self, sroot: Path):
                self.root = sroot
                self.runtime = sroot / 'runtime'
                self.root.mkdir(mode=0o700)
                self.runtime.mkdir(mode=0o700)
                (self.runtime / 'xdg').mkdir(mode=0o700)
                conf = self.root / 'containers.conf'
                conf.write_text('[engine]\nlock_type="file"\ncgroup_manager="systemd"\n', encoding='ascii')
                stor = self.root / 'storage.conf'
                stor.write_text('[storage]\ndriver="vfs"\n', encoding='ascii')
                self.flags = ['/usr/bin/podman', '--storage-driver=vfs']
                self.env = {
                    'PATH': '/usr/bin:/bin', 'LANG': 'C',
                    'CONTAINERS_CONF': str(conf), 'CONTAINERS_STORAGE_CONF': str(stor),
                    'XDG_RUNTIME_DIR': str(self.runtime / 'xdg'),
                    'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/run/user/1000/bus',
                }
                self.retired = False
                label = sroot.parent.name if sroot.name == 'store' else sroot.name
                tracker['stores_created'].append(label)

            def verify(self):
                pass

            def invoke(self, *args, **kwargs):
                return 0, b'', b''

            def require(self, *args, **kwargs):
                if args[:2] == ('pull', '--quiet'):
                    tracker['pulls'].append(str(self.root))
                if args[:2] == ('image', 'inspect'):
                    role = 'root' if args[4] == pcg.SNAPSHOT_ROOT_IMAGE_REF else 'dashboard'
                    leaf, cfg = measure.IMAGE_PROOF[role]
                    return f'sha256:{cfg}|sha256:{leaf}|linux|amd64|7|x'.encode('ascii')
                if args[:2] == ('images', '--all'):
                    return f'sha256:{pcg.SNAPSHOT_ROOT_IMAGE_CONFIG}\nsha256:{pcg.SNAPSHOT_OWN_IMAGE_CONFIG}\n'.encode('ascii')
                return b''

            def remove_container(self):
                pass

            def run(self, *args, **kwargs):
                self.remove_container()
                if 'c1-scratch' in str(self.root):
                    return 1, b'', b''
                return 0, b'OC-COVERAGE-XML\n<coverage/>', b''

            def cleanup(self):
                shutil.rmtree(self.runtime)
                shutil.rmtree(self.root)
                self.retired = True

        @contextmanager
        def store_ctx(sroot):
            st = InertStore(sroot)
            try:
                yield st
            finally:
                st.cleanup()

        class PassingObs:
            def __init__(self, profile):
                self.profile = profile
                self._custody = pcg.new_custody_record()
                self._thread = None
                self._started = True
                self._start_pending = False
                self.dispatch_never_occurred = False
                self.error = None
                self.result = _valid_observer_record(profile)
                tracker['observers'].append(profile.name)

            def start(self):
                pass

            def is_alive(self):
                return False

            def is_settled(self):
                return True

            def stop_and_join(self, timeout=5.0):
                pass

        return measure.run_arm(
            'candidate',
            git_dir=clean_src, scratch_dir=scratch, out_dir=out_dir,
            workflow_sha256=wf_sha,
            candidate_sandbox_path=CANDIDATE_SANDBOX_PATH,
            hosted_override=_make_hosted(wf_sha),
            store_ctx_factory=store_ctx,
            observer_factory=lambda prof, st, **kw: PassingObs(prof),
            tooling_builder=lambda sd, sb: sd / 'tooling',
            jobs_provider=lambda gd: ([('tests', 'tests', 't_a.py')], [('tools/dashboard/tests', '.', 'test_d.py')]),
            report_merger=lambda r, o: b'<?xml version="1.0"?><coverage/>',
            checkout_verifier=lambda gd: None,
            source_copy_slot_factory=None,  # REAL production PythonCopy!
            cgroup_retire_fn=lambda p: True,
        )

    def test_c1_and_c2_partial_synthetic_setup_failure_retains_truthful_uncertainty(self):
        """v3-red / v4-green (Residual #1): partial C1/C2 synthetic setup raising ENOSPC or interruption marks unretired_uncertain."""
        wf_sha = '6' * 64
        with tempfile.TemporaryDirectory() as td:
            td_phys = Path(td).resolve(strict=True)
            clean_src = self._export_clean_9faf_source(td_phys / 'clean-src')

            scenarios = [
                ('c1', 'build_c1_synthetic_tree', OSError(errno.ENOSPC, 'enospc mid c1 synthetic write'), 'disk_space_enospc'),
                ('c1', 'build_c1_synthetic_tree', _TrulyUnmarkableInterrupt('sigterm mid c1 synthetic write'), 'custody_unsettled'),
                ('c2', 'build_c2_synthetic_tree', OSError(errno.ENOSPC, 'enospc mid c2 synthetic write'), 'disk_space_enospc'),
                ('c2', 'build_c2_synthetic_tree', _TrulyUnmarkableInterrupt('sigterm mid c2 synthetic write'), 'custody_unsettled'),
            ]
            for idx, (ctrl_name, builder_attr, fault_exc, expected_code) in enumerate(scenarios):
                scratch = td_phys / f'scratch-{idx}'
                out_dir = td_phys / f'out-{idx}'
                scratch.mkdir(mode=0o700)
                out_dir.mkdir(mode=0o700)
                tracker = {'stores_created': [], 'pulls': [], 'observers': []}

                def partial_builder(c_scratch, *, _ctrl=ctrl_name, _exc=fault_exc):
                    partial_dir = c_scratch / f'{_ctrl}-synthetic-tree' / 'tests'
                    partial_dir.mkdir(parents=True, mode=0o700)
                    (partial_dir / 'test_partial.py').write_text('# partial\n', encoding='ascii')
                    raise _exc

                with mock.patch.object(measure, builder_attr, side_effect=partial_builder):
                    with self.assertRaises(type(fault_exc)) as ctx:
                        self._run_candidate_arm(
                            clean_src=clean_src, scratch=scratch, out_dir=out_dir, wf_sha=wf_sha, tracker=tracker
                        )

                self.assertIs(ctx.exception, fault_exc, f'{ctrl_name} must preserve exact primary exception identity')
                rec = json.loads((out_dir / 'receipt.json').read_text(encoding='ascii'))
                self.assertFalse(rec['passed'])
                self.assertEqual(rec['refusal_reason'], expected_code)
                self.assertEqual(rec['cleanup_state'], 'unretired_uncertain',
                                 f'{ctrl_name} partial setup failure MUST mark overall cleanup_state=unretired_uncertain')
                self.assertIn(ctrl_name, rec['controls'], f'{ctrl_name} partial control entry MUST be visible in receipt')
                self.assertEqual(rec['controls'][ctrl_name]['cleanup_state'], 'unretired_uncertain')
                self.assertFalse(rec['controls'][ctrl_name]['store_retired_enoent'])
                # Partial synthetic file MUST remain retained (not blindly deleted!)
                partial_file = scratch / f'{ctrl_name}-scratch' / f'{ctrl_name}-synthetic-tree' / 'tests' / 'test_partial.py'
                self.assertTrue(partial_file.is_file(), f'Partial {ctrl_name} synthetic tree MUST remain retained')
                sv_labels = [p['label'] for p in rec['statvfs_checkpoints']]
                self.assertIn(f'pre_{ctrl_name}_store', sv_labels)
                self.assertNotIn(f'post_{ctrl_name}_cleanup', sv_labels, f'MUST NOT fabricate post_{ctrl_name}_cleanup')
                if ctrl_name == 'c1':
                    self.assertNotIn('c2-scratch', tracker['stores_created'])
                    self.assertNotIn('control_c2', tracker['observers'])

    def test_c1_cleanup_failure_blocks_c2_progression_and_records_uncertainty(self):
        """v3-red / v4-green (Residual #2): C1 scratch/source cleanup failure blocks C2 start completely."""
        wf_sha = '7' * 64
        with tempfile.TemporaryDirectory() as td:
            td_phys = Path(td).resolve(strict=True)
            clean_src = self._export_clean_9faf_source(td_phys / 'clean-src')
            scratch = td_phys / 'scratch-c1-busy'
            out_dir = td_phys / 'out-c1-busy'
            scratch.mkdir(mode=0o700)
            out_dir.mkdir(mode=0o700)
            tracker = {'stores_created': [], 'pulls': [], 'observers': []}

            orig_rmtree = shutil.rmtree

            def block_c1_scratch_rmtree(path, *args, **kwargs):
                ps = str(path)
                if ('c1-synthetic-tree' in ps or ps.endswith('c1-scratch')):
                    raise OSError(errno.EBUSY, 'simulated C1 synthetic scratch cleanup failure')
                return orig_rmtree(path, *args, **kwargs)

            with mock.patch.object(measure.shutil, 'rmtree', side_effect=block_c1_scratch_rmtree):
                with self.assertRaises(measure.RefusalError) as ctx:
                    self._run_candidate_arm(
                        clean_src=clean_src, scratch=scratch, out_dir=out_dir, wf_sha=wf_sha, tracker=tracker
                    )

            self.assertEqual(ctx.exception.code, 'control_c1_failed')
            rec = json.loads((out_dir / 'receipt.json').read_text(encoding='ascii'))
            # C2 MUST NEVER start while C1 scratch/source remains!
            self.assertNotIn('c2-scratch', tracker['stores_created'], 'C2 Store MUST NOT be created while C1 scratch remains')
            self.assertNotIn('control_c2', tracker['observers'], 'C2 observer MUST NOT launch while C1 scratch remains')
            self.assertNotIn('c2', rec['controls'])
            self.assertFalse((scratch / 'c2-scratch').exists())
            self.assertFalse(rec['passed'])
            self.assertEqual(rec['refusal_reason'], 'control_c1_failed')
            self.assertEqual(rec['cleanup_state'], 'unretired_uncertain')
            self.assertIn('c1', rec['controls'])
            self.assertFalse(rec['controls']['c1']['passed'])
            self.assertEqual(rec['controls']['c1']['cleanup_state'], 'unretired_uncertain')
            self.assertFalse(rec['controls']['c1']['store_retired_enoent'])
            self.assertTrue((scratch / 'c1-scratch' / 'c1-synthetic-tree').exists())
            sv_labels = [p['label'] for p in rec['statvfs_checkpoints']]
            self.assertNotIn('post_c1_cleanup', sv_labels, 'MUST NOT fabricate post_c1_cleanup when C1 scratch remains')
            self.assertNotIn('pre_c2_store', sv_labels, 'C2 MUST NOT begin before C1 affirmative ENOENT retirement')


# ==============================================================================
# v6 Regressions: G-P1-1 (CgroupsVersion), S-P2-2 (D-Bus Guards & Serial Verify)
# ==============================================================================


class TestV6StoreVerifyAndDBusGuards(unittest.TestCase):
    def _eval_podman_info_template(self, template: str, store_root: Path, runtime: Path, *,
                                   manager='systemd', version='v2', controllers='cpu,memory,pids'):
        """Inert Podman define.HostInfo template evaluator (exposes plural .Host.CgroupsVersion, NOT .Host.CgroupVersion)."""
        mapping = {
            '{{.Store.GraphRoot}}': f'{store_root}/graph',
            '{{.Store.RunRoot}}': f'{runtime}/run',
            '{{.Store.GraphDriverName}}': 'vfs',
            '{{.Host.Security.Rootless}}': 'true',
            '{{.Host.CgroupManager}}': manager,
            '{{.Host.CgroupsVersion}}': version,
            '{{join .Host.CgroupControllers ","}}': controllers,
        }
        tokens = template.split('|')
        out = []
        for tok in tokens:
            if tok not in mapping:
                return 125, b'', f'Error: template: info:1: unknown field in {tok}\n'.encode('ascii')
            out.append(mapping[tok])
        return 0, ('|'.join(out) + '\n').encode('ascii'), b''

    def test_candidate_store_verify_template_and_fail_closed_metadata_seam(self):
        """v5-red / v6-green (G-P1-1): candidate Store.verify queries .Host.CgroupsVersion and refuses invalid fields BEFORE pull."""
        with tempfile.TemporaryDirectory() as td:
            td_phys = Path(td).resolve(strict=True)
            clean_src = _export_exact_9faf_source(td_phys / 'exact-9faf')
            _bind_exact_9faf_modules(clean_src, ('core_coverage', 'sonar_coverage', 'sonar_exec', 'sonar_state', 'sonar_cloud'))
            cand_mod = measure.load_module_from_path('v6_cand_verify_seam', CANDIDATE_SANDBOX_PATH)

            # 1. Healthy systemd/v2/cpu-memory-pids passes and inspects exact 7-field template with .Host.CgroupsVersion
            observed_templates = []
            pulls = []

            def make_capture(sroot: Path, rdir: Path, *, manager='systemd', version='v2', controllers='cpu,memory,pids', extra_field=False):
                def _cap(cmd, **kw):
                    if 'pull' in cmd:
                        pulls.append(cmd)
                        return 0, b'', b''
                    if 'info' in cmd and '--format' in cmd:
                        fmt = cmd[cmd.index('--format') + 1]
                        observed_templates.append(fmt)
                        rc, out, err = self._eval_podman_info_template(
                            fmt, sroot, rdir, manager=manager, version=version, controllers=controllers,
                        )
                        if rc == 0 and extra_field:
                            out = out.strip() + b'|extra\n'
                        return rc, out, err
                    return 0, b'', b''
                return _cap

            sroot = td_phys / 'store-ok'
            rdir = td_phys / 'rt-ok'
            sroot.mkdir(mode=0o700)
            rdir.mkdir(mode=0o700)
            with mock.patch.object(cand_mod, 'verified_host_dbus_address', return_value='unix:path=/run/user/1000/bus'), \
                 mock.patch.object(cand_mod, 'owner_directory', return_value=None), \
                 mock.patch.object(cand_mod, 'capture', side_effect=make_capture(sroot, rdir)):
                st = cand_mod.Store(sroot, rdir)
                try:
                    st.verify()
                finally:
                    st.release()
            self.assertEqual(len(observed_templates), 1)
            self.assertIn('{{.Host.CgroupsVersion}}', observed_templates[0])
            self.assertNotIn('{{.Host.CgroupVersion}}', observed_templates[0])
            self.assertEqual(pulls, [])

            # 2. Wrong manager / wrong version / missing controller / malformed field count ALL refuse BEFORE any pull
            for label, kw in (
                ('wrong_manager', {'manager': 'cgroupfs'}),
                ('wrong_version', {'version': 'v1'}),
                ('missing_pids', {'controllers': 'cpu,memory'}),
                ('malformed_shape', {'extra_field': True}),
            ):
                sbad = td_phys / f'store-{label}'
                rbad = td_phys / f'rt-{label}'
                sbad.mkdir(mode=0o700)
                rbad.mkdir(mode=0o700)
                with mock.patch.object(cand_mod, 'verified_host_dbus_address', return_value='unix:path=/run/user/1000/bus'), \
                     mock.patch.object(cand_mod, 'owner_directory', return_value=None), \
                     mock.patch.object(cand_mod, 'capture', side_effect=make_capture(sbad, rbad, **kw)):
                    st = cand_mod.Store(sbad, rbad)
                    try:
                        with self.assertRaises(cand_mod.PublishError, msg=f'{label} must refuse'):
                            st.verify()
                    finally:
                        st.release()
            self.assertEqual(pulls, [])

            # 3. Static AST mutation of .Host.CgroupsVersion -> .Host.CgroupVersion MUST be refused by fanin AST check
            orig_bytes = CANDIDATE_SANDBOX_PATH.read_bytes()
            mutated = orig_bytes.replace(b'{{.Host.CgroupsVersion}}', b'{{.Host.CgroupVersion}}')
            self.assertNotEqual(orig_bytes, mutated)
            mut_path = td_phys / 'mut_cgroups_typo.py'
            mut_path.write_bytes(mutated)
            with self.assertRaises(fanin.Refused):
                fanin.verify_candidate_sandbox_ast_only(
                    mut_path,
                    serial_sandbox_sha256=SERIAL_SANDBOX_SHA256,
                    expected_candidate_sandbox_sha256=hashlib.sha256(mutated).hexdigest(),
                )

    def test_independent_dbus_guards_block_broad_option_classes_with_zero_invoke_and_ast_proof(self):
        """v5-red / v6-green (S-P2-2): both guards reject --env-host/--env-file/ancestor mounts; Store.run has zero invoke."""
        with tempfile.TemporaryDirectory() as td:
            td_phys = Path(td).resolve(strict=True)
            clean_src = _export_exact_9faf_source(td_phys / 'exact-9faf')
            _bind_exact_9faf_modules(clean_src, ('core_coverage', 'sonar_coverage', 'sonar_exec', 'sonar_state', 'sonar_cloud'))
            cand_mod = measure.load_module_from_path('v6_cand_dbus_guard', CANDIDATE_SANDBOX_PATH)

            bad_cases = [
                ('--env-host',),
                ('--env-host=true',),
                ('--env-file', '/tmp/env'),
                ('--env-file=/tmp/env',),
                ('--env-file-host', '/tmp/env'),
                ('--env-file-host=/tmp/env',),
                ('-v', '/:/mnt:ro'),
                ('-v', '/run:/mnt:ro'),
                ('-v', '/run/:/mnt:ro'),
                ('-v', '//run:/mnt:ro'),
                ('-v', '/var:/mnt:ro'),
                ('-v', '/var/run:/mnt:ro'),
                ('-v', '/run/user:/mnt:ro'),
                ('-v', '/tmp/a/../../run:/mnt:ro'),
                ('--volume=/run:/mnt:ro',),
                ('-v/run:/mnt:ro',),
                ('--mount', 'type=bind,source=/run,target=/mnt'),
                ('--mount=type=bind,src=/,dst=/mnt',),
                ('--mount', 'type=bind,source=/var/run/user/1000,target=/mnt'),
            ]
            for bad_opts in bad_cases:
                with self.assertRaises(cand_mod.PublishError, msg=f'candidate guard must reject {bad_opts}'):
                    cand_mod.verify_no_container_dbus(bad_opts)
                with self.assertRaises(ValueError, msg=f'preflight guard must reject {bad_opts}'):
                    pcg.verify_no_dbus_in_container_options(bad_opts)

            # Direct Store.run MUST refuse BEFORE calling invoke/capture (zero calls!)
            sroot = td_phys / 'store-run-guard'
            rdir = td_phys / 'rt-run-guard'
            sroot.mkdir(mode=0o700)
            rdir.mkdir(mode=0o700)
            cap_calls = []
            with mock.patch.object(cand_mod, 'verified_host_dbus_address', return_value='unix:path=/run/user/1000/bus'), \
                 mock.patch.object(cand_mod, 'owner_directory', return_value=None), \
                 mock.patch.object(cand_mod, 'capture', side_effect=lambda *a, **k: (cap_calls.append(a), (0, b'', b''))[1]):
                st = cand_mod.Store(sroot, rdir)
                try:
                    for bad_opts in (('--env-host',), ('--env-file=/tmp/e',), ('-v', '/run:/mnt'), ('--mount=type=bind,src=/run,dst=/mnt',)):
                        with self.assertRaises(cand_mod.PublishError):
                            st.run('img', list(bad_opts), ['-ec', 'true'], limit=1024, timeout=5)
                finally:
                    st.release()
            self.assertEqual(cap_calls, [], 'Refused Store.run MUST execute zero invoke/capture calls')

            # Known-good closed root/dashboard/control tuples remain accepted
            for role, cpus, pids, mem in (
                ('root', 2, 256, '2g'),
                ('root', 4, 512, '4g'),
                ('dashboard', 2, 256, '2g'),
            ):
                good = pcg.expected_closed_options(role, td_phys / 'mounted', td_phys / 'tooling', cpus=cpus, pids=pids, memory=mem)
                cand_mod.verify_no_container_dbus(good)
                pcg.verify_no_dbus_in_container_options(good)

            # Static AST mutation removing --env-host guard MUST fail fanin AST check
            orig_bytes = CANDIDATE_SANDBOX_PATH.read_bytes()
            mut_env = orig_bytes.replace(b"'--env-host'", b"'--noop-flag'")
            mut_path = td_phys / 'mut_no_env_host.py'
            mut_path.write_bytes(mut_env)
            with self.assertRaises(fanin.Refused):
                fanin.verify_candidate_sandbox_ast_only(
                    mut_path,
                    serial_sandbox_sha256=SERIAL_SANDBOX_SHA256,
                    expected_candidate_sandbox_sha256=hashlib.sha256(mut_env).hexdigest(),
                )

    def test_serial_open_guarded_private_store_enforces_symmetric_effective_metadata(self):
        """v5-red / v6-green (S-P2-2): real open_guarded_private_store(configure_systemd=True) verifies systemd/v2/controllers BEFORE yield."""
        with tempfile.TemporaryDirectory() as td:
            td_phys = Path(td).resolve(strict=True)
            clean_src = _export_exact_9faf_source(td_phys / 'exact-9faf')
            serial_sb = _bind_exact_9faf_modules(clean_src, ('sonar_sandbox',))['sonar_sandbox']

            def run_open_case(case_name: str, *, manager='systemd', version='v2', controllers='cpu,memory,pids'):
                sroot = td_phys / f'serial-{case_name}'
                rt_parent = td_phys / f'session-{case_name}'
                rt_parent.mkdir(mode=0o700)
                commands = []
                yielded = []
                gate = {'blocked': False, 'reason': None, 'client_blocked': False, 'client_reason': None}
                rt_box = []

                def fake_mkdtemp(prefix='', dir=None):
                    d = rt_parent / 'oc-sonar-runtime-inert'
                    d.mkdir(mode=0o700)
                    rt_box.append(d)
                    return str(d)

                def fake_capture(cmd, **kw):
                    commands.append(tuple(cmd))
                    if 'info' in cmd and '--format' in cmd:
                        fmt = cmd[cmd.index('--format') + 1]
                        return self._eval_podman_info_template(
                            fmt, sroot, rt_box[0], manager=manager, version=version, controllers=controllers,
                        )
                    return 0, b'', b''

                with mock.patch.object(serial_sb, 'owner_directory', return_value=None), \
                     mock.patch.object(serial_sb.tempfile, 'mkdtemp', side_effect=fake_mkdtemp), \
                     mock.patch.object(serial_sb, 'measurement_mounts', return_value=None), \
                     mock.patch.object(serial_sb, 'capture', side_effect=fake_capture), \
                     mock.patch.object(pcg, 'verify_host_dbus_socket', return_value='unix:path=/run/user/1000/bus'):
                    with pcg.open_guarded_private_store(
                        serial_sb, sroot, gate, generic_measurement=True, configure_systemd=True,
                    ) as st:
                        yielded.append(st)
                return commands, yielded, sroot

            # Healthy systemd/v2/cpu,memory,pids executes 4-field stock verify + 7-field symmetric verify BEFORE yield
            cmds_ok, y_ok, sroot_ok = run_open_case('healthy')
            self.assertEqual(len(y_ok), 1)
            info_fmts = [c[c.index('--format') + 1] for c in cmds_ok if 'info' in c and '--format' in c]
            self.assertEqual(len(info_fmts), 2)
            self.assertIn('{{.Host.CgroupsVersion}}', info_fmts[1])
            self.assertIn('{{.Host.CgroupManager}}', info_fmts[1])
            self.assertFalse(sroot_ok.exists())

            # Wrong manager / wrong version / missing controller MUST fail BEFORE yielding store (zero pull/launch!)
            for name, kw in (
                ('cgroupfs', {'manager': 'cgroupfs'}),
                ('cgroup_v1', {'version': 'v1'}),
                ('missing_pids', {'controllers': 'cpu,memory'}),
            ):
                with self.assertRaises(ValueError, msg=f'serial open_guarded_private_store must refuse {name}'):
                    run_open_case(name, **kw)
                self.assertFalse((td_phys / f'serial-{name}').exists(), f'Failed init store {name} must be cleaned up')


# ==============================================================================
# v6 Regressions: G-P2-1 (Settled Pull ENOSPC) & G-P2-2 (C2 Dwell & Actual Sampler)
# ==============================================================================


class TestV6SettledPullEnospcAndC2Sampler(unittest.TestCase):
    def _run_real_shaped_pull_scenario(self, *, arm: str, pull_fault_target: str, invoke_outcome):
        """Drive real Store.require-shaped double (require discards stderr) through measure.run_arm."""
        wf_sha = '8' * 64
        sentinel = '/var/tmp/secret-enospc-host-path'
        with tempfile.TemporaryDirectory() as td:
            td_phys = Path(td).resolve(strict=True)
            clean_src = _export_exact_9faf_source(td_phys / 'exact-9faf')
            _bind_exact_9faf_modules(clean_src, ('core_coverage', 'sonar_coverage', 'sonar_sandbox'))
            scratch = td_phys / 'scratch'
            out_dir = td_phys / 'out'
            scratch.mkdir(mode=0o700)
            out_dir.mkdir(mode=0o700)
            cleanup_calls = []

            class FakeSlot:
                def __init__(self, sdir: Path):
                    self._dir = sdir / 'copy'

                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

                def stage(self):
                    self._dir.mkdir(mode=0o700)
                    (self._dir / 'stub.py').write_text('x = 1\n', encoding='ascii')
                    return self._dir

                def recheck(self):
                    pass

                def present(self):
                    return self._dir.exists()

                def retire(self):
                    shutil.rmtree(self._dir)

            class RealShapedStore:
                def __init__(self, sroot: Path, label: str):
                    self.root = sroot
                    self.runtime = sroot / 'runtime'
                    self.label = label
                    self.root.mkdir(mode=0o700)
                    self.runtime.mkdir(mode=0o700)
                    (self.runtime / 'xdg').mkdir(mode=0o700)
                    conf = self.root / 'containers.conf'
                    conf.write_text(pcg.EXPECTED_CONTAINERS_CONF, encoding='ascii')
                    stor = self.root / 'storage.conf'
                    stor.write_text('[storage]\ndriver="vfs"\n', encoding='ascii')
                    self.flags = [pcg.PODMAN, '--root', str(self.root / 'graph'), '--runroot', str(self.runtime / 'run'),
                                  '--tmpdir', str(self.runtime / 'tmp'), '--storage-driver=vfs', '--events-backend=file']
                    self.env = {
                        'PATH': '/usr/bin:/bin', 'LANG': 'C', 'HOME': str(self.root / 'home'),
                        'XDG_CONFIG_HOME': str(self.root / 'home'), 'XDG_RUNTIME_DIR': str(self.runtime / 'xdg'),
                        'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/run/user/1000/bus', 'TMPDIR': str(self.runtime / 'tmp'),
                        'CONTAINERS_CONF': str(conf), 'CONTAINERS_STORAGE_CONF': str(stor),
                        'REGISTRY_AUTH_FILE': str(self.root / 'auth.json'),
                    }
                    self.retired = False

                def verify(self):
                    pass

                def invoke(self, *args, **kwargs):
                    if args[:2] == ('pull', '--quiet'):
                        img = args[2]
                        match_root = pull_fault_target == 'root' and self.label == 'main-store' and img == pcg.SNAPSHOT_ROOT_IMAGE_REF
                        match_own = pull_fault_target == 'own' and self.label == 'main-store' and img == pcg.SNAPSHOT_OWN_IMAGE_REF
                        match_ctrl = pull_fault_target == 'control' and self.label == 'c1-scratch'
                        if match_root or match_own or match_ctrl:
                            if isinstance(invoke_outcome, BaseException):
                                raise invoke_outcome
                            return invoke_outcome
                    if args[:2] == ('image', 'inspect'):
                        role = 'root' if args[4] == pcg.SNAPSHOT_ROOT_IMAGE_REF else 'dashboard'
                        leaf, cfg = measure.IMAGE_PROOF[role]
                        return 0, f'sha256:{cfg}|sha256:{leaf}|linux|amd64|7|x'.encode('ascii'), b''
                    if args[:2] == ('images', '--all'):
                        return 0, f'sha256:{pcg.SNAPSHOT_ROOT_IMAGE_CONFIG}\nsha256:{pcg.SNAPSHOT_OWN_IMAGE_CONFIG}\n'.encode('ascii'), b''
                    return 0, b'', b''

                def require(self, *args, **kwargs):
                    # Exact real Store.require semantics: discards stderr!
                    status, out, _ = self.invoke(*args, **kwargs)
                    if status:
                        raise RuntimeError(f'Private Podman {args[0]} failed (exit {status})')
                    return out

                def remove_container(self):
                    pass

                def run(self, *args, **kwargs):
                    self.remove_container()
                    return 0, b'OC-COVERAGE-XML\n<coverage/>', b''

                def cleanup(self):
                    cleanup_calls.append(self.label)
                    shutil.rmtree(self.runtime)
                    shutil.rmtree(self.root)
                    self.retired = True

            @contextmanager
            def store_ctx(sroot: Path):
                label = 'main-store' if sroot.name == 'main-store' else sroot.parent.name
                st = RealShapedStore(sroot, label)
                try:
                    yield st
                finally:
                    try:
                        st.cleanup()
                    except RuntimeError:
                        pass

            class PassingObs:
                def __init__(self, profile, *a, **kw):
                    self._custody = pcg.new_custody_record()
                    self._thread = None
                    self._started = True
                    self._start_pending = False
                    self.dispatch_never_occurred = False
                    self.error = None
                    self.result = _valid_observer_record(profile)

                def start(self):
                    pass

                def is_alive(self):
                    return False

                def is_settled(self):
                    return True

                def stop_and_join(self, timeout=5.0):
                    pass

            with mock.patch.object(pcg, 'configure_systemd_cgroup_store', return_value={'cgroup_manager': 'systemd'}):
                with self.assertRaises(BaseException) as ctx:
                    measure.run_arm(
                        arm,
                        git_dir=clean_src, scratch_dir=scratch, out_dir=out_dir,
                        workflow_sha256=wf_sha,
                        candidate_sandbox_path=CANDIDATE_SANDBOX_PATH if arm == 'candidate' else None,
                        hosted_override=_make_hosted(wf_sha),
                        store_ctx_factory=store_ctx,
                        observer_factory=lambda prof, st, **kw: PassingObs(prof),
                        tooling_builder=lambda sd, sb: sd / 'tooling',
                        jobs_provider=lambda gd: ([('tests', 'tests', 't_a.py')], [('tools/dashboard/tests', '.', 'test_d.py')]),
                        report_merger=lambda r, o: b'<?xml version="1.0"?><coverage/>',
                        checkout_verifier=lambda gd: None,
                        source_copy_slot_factory=lambda gd, sd: FakeSlot(sd),
                        cgroup_retire_fn=lambda p: True,
                    )
            raw_text = (out_dir / 'receipt.json').read_text(encoding='ascii')
            self.assertNotIn(sentinel, raw_text, 'Raw stderr path must never leak into public receipt')
            return json.loads(raw_text), ctx.exception, cleanup_calls

    def test_settled_pull_enospc_classified_truthfully_across_root_own_control_and_non_disk_and_uncertain(self):
        """v5-red / v6-green (G-P2-1): settled nonzero pull+ENOSPC stderr classifies as disk_space_enospc; custody/non-disk preserved."""
        enospc_ret = (125, b'', b'Error: writing blob to /var/tmp/secret-enospc-host-path: No space left on device\n')
        for arm, target in (('serial', 'root'), ('serial', 'own'), ('candidate', 'control')):
            rec, _, cleanups = self._run_real_shaped_pull_scenario(arm=arm, pull_fault_target=target, invoke_outcome=enospc_ret)
            self.assertFalse(rec['passed'])
            self.assertEqual(rec['refusal_reason'], 'disk_space_enospc', f'{arm}/{target} must classify disk_space_enospc')
            self.assertEqual(rec['stderr_category'], 'disk_space')
            self.assertEqual(rec['two_image_vfs_fit_verdict'], {'passed': False, 'reason': 'disk_space_enospc'})
            self.assertEqual(rec['cleanup_state'], 'retired_clean')
            self.assertIn('main-store', cleanups)

        # Non-disk settled error remains own_pull_failed / image / incomplete
        non_disk_ret = (125, b'', b'Error: manifest unknown\n')
        rec_img, _, _ = self._run_real_shaped_pull_scenario(arm='serial', pull_fault_target='own', invoke_outcome=non_disk_ret)
        self.assertEqual(rec_img['refusal_reason'], 'own_pull_failed')
        self.assertEqual(rec_img['stderr_category'], 'image')
        self.assertEqual(rec_img['two_image_vfs_fit_verdict'], {'passed': False, 'reason': 'incomplete'})
        self.assertEqual(rec_img['cleanup_state'], 'retired_clean')

        # Unsettled / thrown client during invoke MUST retain custody_unsettled & block cleanup (never relabel as completed ENOSPC!)
        primary_intr = _TrulyUnmarkableInterrupt('interrupted pull client')
        rec_unc, exc_unc, cleanups_unc = self._run_real_shaped_pull_scenario(
            arm='serial', pull_fault_target='own', invoke_outcome=primary_intr,
        )
        self.assertIs(exc_unc, primary_intr)
        self.assertEqual(rec_unc['refusal_reason'], 'custody_unsettled')
        self.assertEqual(rec_unc['cleanup_state'], 'unretired_uncertain')
        self.assertEqual(cleanups_unc, [], 'Blocked client custody MUST prevent store.cleanup')

        # Broader all-custody gate: blocked observer channel (client_blocked=False) MUST refuse before invoke dispatch
        called = []

        class SpyStore:
            def invoke(self, *a, **k):
                called.append(a)
                return 0, b'', b''

        blocked_gate = {'blocked': True, 'reason': 'observer unsettled', 'client_blocked': False, 'client_reason': None}
        with self.assertRaises(RuntimeError):
            measure._pull_image_bounded(
                SpyStore(), pcg.SNAPSHOT_ROOT_IMAGE_REF,
                phase_code='root_pull_failed', teardown_gate=blocked_gate, timeout=30,
            )
        self.assertEqual(called, [], 'Broad teardown_gate[blocked] must prevent store.invoke dispatch')

    def test_c2_producer_dwell_preserves_b_contract_and_actual_c1_c2_sampler_controls(self):
        """v5-red / v6-green (G-P2-2): finite Worker-A dwell after readiness (preserving B=1.5s) + actual C1/C2 sampler controls."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve(strict=True)
            c2_tree = measure.build_c2_synthetic_tree(root)
            wa_src = (c2_tree / 'tests' / 'test_c2_worker_a.py').read_text(encoding='ascii')
            wb_src = (c2_tree / 'tests' / 'test_c2_worker_b.py').read_text(encoding='ascii')
            # Readiness stays strictly after setsid+getsid check; finite dwell follows readiness; Worker B preserves A1 1.5s
            self.assertIn('os.setsid()', wa_src)
            self.assertIn('assert os.getsid(0) == os.getpid()', wa_src)
            ready_idx = wa_src.index('self.assertEqual(ready, b"R")')
            sleep_idx = wa_src.index('time.sleep(0.5)')
            self.assertLess(ready_idx, sleep_idx, 'Finite A dwell MUST occur strictly after readiness byte')
            self.assertIn('time.sleep(1.5)', wb_src, 'Worker B MUST preserve unchanged A1 1.5s contract')

            def _make_state():
                return {
                    'live_ticks': 0, 'accepted_live_ticks': 0, 'max_pids_seen': 0, 'recensus_count': 0,
                    'observed_peaks': None, 'memory_current_max': 0, 'pids_current_max': 0, 'last_live_ns': None,
                    'active_parallel_peak': 0, 'four_workers_first_seen_ns': None, 'last_parallel_worker_seen_ns': None,
                    'google_serial_first_seen_ns': None, 'unknown_worker_count': 0, 'c1_signal_sent': False,
                    'orphan_reparented_seen': False, 'orphan_last_seen_ns': None, 'reason': 'ok',
                }

            c2_jobs = [
                ('tests', 'tests', 'test_c2_worker_a.py'),
                ('tests', 'tests', 'test_c2_worker_b.py'),
                ('tests', 'tests', pcg.GOOGLE_SERIAL_BASENAME),
            ]
            c2_roster = frozenset(j[2] for j in c2_jobs)
            boot = 'trap "exit 143" TERM\nexec /measure/venv/bin/python -IB /inputs/root-controller.py controller "$@"\n'
            c2_pref = pcg.build_expected_shell_prefix(boot)
            c2_full = pcg.build_expected_controller_full_cmdline(c2_jobs)
            orphan_cmd = b'/usr/bin/python3\x00-c\x00sleep\x003\x00--c2-setsid-orphan\x00'

            # (1) Positive C2 flow: observed A -> A exits -> reparented orphan accepted -> swept -> Google alone passes
            init_pid, init_start = 7100, 1000
            proc, cg_root, cg_dir = _make_fake_proc_and_cg(root / 'c2_ok', init_pid, init_start, '/user.slice/libpod-c2ok.scope', pcg.CONTROL_C2_PROFILE)
            (proc / str(init_pid) / 'cmdline').write_bytes(c2_full)
            clk = [1_000_000]
            obs = pcg.PhaseBObserver(
                pcg.CONTROL_C2_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=root,
                expected_worker_basenames=c2_roster, expected_shell_prefix=c2_pref, expected_full_cmdline=c2_full,
                c2_orphan_check=True, proc_root=proc, cgroup_root=cg_root, clock_ns=lambda: clk[0],
            )
            st = _make_state()
            init_ns = pcg._pid_ns_id(proc, init_pid)

            # Tick 1: Worker A (7101) + Worker B (7102) alive
            _add_fake_proc(proc, init_pid, 7101, init_pid, 7101, 1001, _worker_cmd('test_c2_worker_a.py'))
            _add_fake_proc(proc, init_pid, 7102, init_pid, 7102, 1002, _worker_cmd('test_c2_worker_b.py'))
            (cg_dir / 'cgroup.procs').write_text(f'{init_pid}\n7101\n7102\n', encoding='ascii')
            ok1, _ = obs.sample_live_tick(cg_dir, init_pid, init_start, init_ns, st, 'a' * 64)
            self.assertTrue(ok1, st)
            self.assertEqual(obs._c2_worker_a_pid, 7101)
            self.assertFalse(st['orphan_reparented_seen'])

            # Tick 2: Worker A exited; reparented orphan (7103, ppid=init_pid, sid=7103) observed while Worker B runs
            clk[0] = 2_000_000
            shutil.rmtree(proc / '7101')
            _add_fake_proc(proc, init_pid, 7103, init_pid, 7103, 1003, orphan_cmd)
            (cg_dir / 'cgroup.procs').write_text(f'{init_pid}\n7102\n7103\n', encoding='ascii')
            ok2, _ = obs.sample_live_tick(cg_dir, init_pid, init_start, init_ns, st, 'a' * 64)
            self.assertTrue(ok2, st)
            self.assertTrue(st['orphan_reparented_seen'])
            self.assertEqual(st['orphan_last_seen_ns'], 2_000_000)

            # Tick 3: Orphan swept & Worker B exited; Google runs alone
            clk[0] = 3_000_000
            shutil.rmtree(proc / '7102')
            shutil.rmtree(proc / '7103')
            _add_fake_proc(proc, init_pid, 7104, init_pid, 7104, 1004, _worker_cmd(pcg.GOOGLE_SERIAL_BASENAME))
            (cg_dir / 'cgroup.procs').write_text(f'{init_pid}\n7104\n', encoding='ascii')
            ok3, _ = obs.sample_live_tick(cg_dir, init_pid, init_start, init_ns, st, 'a' * 64)
            self.assertTrue(ok3, st)
            self.assertEqual(st['google_serial_first_seen_ns'], 3_000_000)
            self.assertLess(st['orphan_last_seen_ns'], st['google_serial_first_seen_ns'])

            # (2) Never-observed Worker A MUST NOT qualify reparented orphan (no origin fallback!) AND still catches Google survival!
            proc2, cg_root2, cg_dir2 = _make_fake_proc_and_cg(root / 'c2_noa', init_pid, init_start, '/user.slice/libpod-c2noa.scope', pcg.CONTROL_C2_PROFILE)
            (proc2 / str(init_pid) / 'cmdline').write_bytes(c2_full)
            obs2 = pcg.PhaseBObserver(
                pcg.CONTROL_C2_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=root,
                expected_worker_basenames=c2_roster, expected_shell_prefix=c2_pref, expected_full_cmdline=c2_full,
                c2_orphan_check=True, proc_root=proc2, cgroup_root=cg_root2, clock_ns=lambda: 2_000_000,
            )
            st2 = _make_state()
            init_ns2 = pcg._pid_ns_id(proc2, init_pid)
            _add_fake_proc(proc2, init_pid, 7203, init_pid, 7203, 1003, orphan_cmd)
            (cg_dir2 / 'cgroup.procs').write_text(f'{init_pid}\n7203\n', encoding='ascii')
            ok_noa, _ = obs2.sample_live_tick(cg_dir2, init_pid, init_start, init_ns2, st2, 'a' * 64)
            self.assertTrue(ok_noa)
            self.assertFalse(st2['orphan_reparented_seen'], 'Unobserved Worker A MUST NEVER qualify positive orphan proof')
            # Now Google starts while that marker child STILL survives -> immediate c2_orphan_survived_into_google refusal!
            _add_fake_proc(proc2, init_pid, 7204, init_pid, 7204, 1004, _worker_cmd(pcg.GOOGLE_SERIAL_BASENAME))
            (cg_dir2 / 'cgroup.procs').write_text(f'{init_pid}\n7203\n7204\n', encoding='ascii')
            ok_surv, _ = obs2.sample_live_tick(cg_dir2, init_pid, init_start, init_ns2, st2, 'a' * 64)
            self.assertFalse(ok_surv)
            self.assertEqual(st2['reason'], 'c2_orphan_survived_into_google')

            # (3) Wrong SID (sid != child_pid) & foreign namespace cannot qualify
            proc3, cg_root3, cg_dir3 = _make_fake_proc_and_cg(root / 'c2_bad', init_pid, init_start, '/user.slice/libpod-c2bad.scope', pcg.CONTROL_C2_PROFILE)
            (proc3 / str(init_pid) / 'cmdline').write_bytes(c2_full)
            obs3 = pcg.PhaseBObserver(
                pcg.CONTROL_C2_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=root,
                expected_worker_basenames=c2_roster, expected_shell_prefix=c2_pref, expected_full_cmdline=c2_full,
                c2_orphan_check=True, proc_root=proc3, cgroup_root=cg_root3, clock_ns=lambda: 2_000_000,
            )
            st3 = _make_state()
            init_ns3 = pcg._pid_ns_id(proc3, init_pid)
            obs3._c2_worker_a_pid = 7301
            _add_fake_proc(proc3, init_pid, 7303, init_pid, 7301, 1003, orphan_cmd)  # wrong SID!
            (cg_dir3 / 'cgroup.procs').write_text(f'{init_pid}\n7303\n', encoding='ascii')
            obs3.sample_live_tick(cg_dir3, init_pid, init_start, init_ns3, st3, 'a' * 64)
            self.assertFalse(st3['orphan_reparented_seen'], 'Wrong SID must not qualify C2')

            # Foreign namespace fails ancestry check closed
            _add_fake_proc(proc3, init_pid, 7304, init_pid, 7304, 1004, orphan_cmd, foreign_ns=True)
            (cg_dir3 / 'cgroup.procs').write_text(f'{init_pid}\n7304\n', encoding='ascii')
            ok_fns, _ = obs3.sample_live_tick(cg_dir3, init_pid, init_start, init_ns3, st3, 'a' * 64)
            self.assertFalse(ok_fns)
            self.assertEqual(st3['reason'], 'cgroup_foreign_pid_ns')

            # Orphan appearing AFTER Google already started (even when Google is no longer on-tick) refuses c2_orphan_survived_into_google
            clk[0] = 4_000_000
            shutil.rmtree(proc / '7104')
            _add_fake_proc(proc, init_pid, 7105, init_pid, 7105, 1005, orphan_cmd)
            (cg_dir / 'cgroup.procs').write_text(f'{init_pid}\n7105\n', encoding='ascii')
            ok_after, _ = obs.sample_live_tick(cg_dir, init_pid, init_start, init_ns, st, 'a' * 64)
            self.assertFalse(ok_after)
            self.assertEqual(st['reason'], 'c2_orphan_survived_into_google')

            # Mid-census disappearance of Worker A remains fail-closed (cgroup_pid_observation_incomplete)
            proc_mid, cg_root_mid, cg_dir_mid = _make_fake_proc_and_cg(root / 'c2_mid', init_pid, init_start, '/user.slice/libpod-c2mid.scope', pcg.CONTROL_C2_PROFILE)
            (proc_mid / str(init_pid) / 'cmdline').write_bytes(c2_full)
            obs_mid = pcg.PhaseBObserver(
                pcg.CONTROL_C2_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=root,
                expected_worker_basenames=c2_roster, expected_shell_prefix=c2_pref, expected_full_cmdline=c2_full,
                c2_orphan_check=True, proc_root=proc_mid, cgroup_root=cg_root_mid, clock_ns=lambda: 1_500_000,
            )
            (cg_dir_mid / 'cgroup.procs').write_text(f'{init_pid}\n7501\n', encoding='ascii')  # 7501 missing in /proc!
            st_mid = _make_state()
            ok_mid, _ = obs_mid.sample_live_tick(cg_dir_mid, init_pid, init_start, pcg._pid_ns_id(proc_mid, init_pid), st_mid, 'a' * 64)
            self.assertFalse(ok_mid)
            self.assertEqual(st_mid['reason'], 'cgroup_pid_observation_incomplete')

            # (4) Actual C1 4-worker signaling path via sample_live_tick
            c1_jobs = [('tests', 'tests', f'test_c1_worker_{i}.py') for i in range(1, 5)]
            c1_roster = frozenset(j[2] for j in c1_jobs)
            c1_full = pcg.build_expected_controller_full_cmdline(c1_jobs)
            proc4, cg_root4, cg_dir4 = _make_fake_proc_and_cg(root / 'c1_sig', init_pid, init_start, '/user.slice/libpod-c1sig.scope', pcg.CONTROL_C1_PROFILE)
            (proc4 / str(init_pid) / 'cmdline').write_bytes(c1_full)
            obs4 = pcg.PhaseBObserver(
                pcg.CONTROL_C1_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=root,
                expected_worker_basenames=c1_roster, expected_shell_prefix=c2_pref, expected_full_cmdline=c1_full,
                c1_signal_enabled=True, proc_root=proc4, cgroup_root=cg_root4, clock_ns=lambda: 5_000_000,
            )
            for i in range(1, 5):
                _add_fake_proc(proc4, init_pid, 7400 + i, init_pid, 7400 + i, 1000 + i, _worker_cmd(f'test_c1_worker_{i}.py'))
            (cg_dir4 / 'cgroup.procs').write_text('\n'.join(str(p) for p in [init_pid, 7401, 7402, 7403, 7404]) + '\n', encoding='ascii')
            st4 = _make_state()
            sig_calls = []
            with mock.patch.object(obs4, '_send_c1_sigterm', side_effect=lambda cid: (sig_calls.append(cid), True)[1]):
                ok_c1, _ = obs4.sample_live_tick(cg_dir4, init_pid, init_start, pcg._pid_ns_id(proc4, init_pid), st4, 'c' * 64)
            self.assertTrue(ok_c1, st4)
            self.assertTrue(st4['c1_signal_sent'])
            self.assertEqual(st4['active_parallel_peak'], 4)
            self.assertEqual(st4['four_workers_first_seen_ns'], 5_000_000)
            self.assertEqual(sig_calls, ['c' * 64])


# ==============================================================================
# v6 Regressions: S-P2-1 (Shared Acceptance Mutation Table & Pre-Import Source Binding)
# ==============================================================================


class TestV6AcceptanceMutationTableAndSourceBinding(unittest.TestCase):
    def _verify_both_consumers(self, root: Path, s_rec: dict, c_rec: dict, *, wf_bytes: bytes, wf_sha: str, expect_pass: bool, label: str):
        """Run BOTH fanin.compare_arms() AND preflight_cgroup.verify_phase_b_external_readback() on the same receipts."""
        fix = _get_real_9faf_xml_fixture()
        r_xml = fix['root.xml']
        d_xml = fix['dashboard.xml']
        rep_xml = fix['report.xml']
        sub = root / label
        s_dir = sub / 'serial'
        c_dir = sub / 'candidate'
        s_dir.mkdir(parents=True, mode=0o700)
        c_dir.mkdir(parents=True, mode=0o700)
        for d, rec in ((s_dir, s_rec), (c_dir, c_rec)):
            (d / 'receipt.json').write_bytes(measure.json_bytes(rec) + b'\n')
            (d / 'root.xml').write_bytes(r_xml)
            (d / 'dashboard.xml').write_bytes(d_xml)
            (d / 'report.xml').write_bytes(rep_xml)
        expected_run = {k: v for k, v in _make_hosted(wf_sha).items() if k not in ('image_os', 'image_version', 'cpu_count', 'sched_affinity_count')}

        s_comp = s_rec['timings']['arm_comparable_ns']
        c_comp = c_rec['timings']['arm_comparable_ns']
        m_rec = {
            'schema_version': 'phase-b-compare-v1',
            'hosted': _make_hosted(wf_sha),
            'serial_sandbox_sha256': SERIAL_SANDBOX_SHA256,
            'candidate_sandbox_sha256': EXPECTED_CAND_SHA,
            'root_controller_sha256': EXPECTED_RC_SHA,
            'root_bootstrap_sha256': EXPECTED_RB_SHA,
            'ast_systemd_dbus_verified': True,
            'canonical_report_sha256': hashlib.sha256(rep_xml).hexdigest(),
            'benchmark_parity_and_timing_verdict': {
                'passed': True,
                'canonical_xml_byte_identical': True,
                'serial_arm_comparable_ns': s_comp,
                'candidate_arm_comparable_ns': c_comp,
                'serial_timings': dict(s_rec['timings']),
                'candidate_timings': dict(c_rec['timings']),
                'signed_deltas_ns': {
                    'arm_comparable_ns': c_comp - s_comp,
                    'root_only_ns': c_rec['timings']['root_only_ns'] - s_rec['timings']['root_only_ns'],
                    'dashboard_only_ns': c_rec['timings']['dashboard_only_ns'] - s_rec['timings']['dashboard_only_ns'],
                },
            },
            'two_image_vfs_fit_verdict': {'passed': True, 'serial_checkpoints': 5, 'candidate_checkpoints': 9},
            'production_transfer_verdict': {
                'status': 'open_pending_root_transfer_disposition',
                'material_differences_carried': list(pcg.REQUIRED_TRANSFER_DIFFERENCES),
                'production_saving_attributed': False,
            },
            'current_qualified_production_saving_seconds': None,
        }
        sz = _zip_bytes([('receipt.json', measure.json_bytes(s_rec), 0o100644), ('root.xml', r_xml, 0o100644), ('dashboard.xml', d_xml, 0o100644), ('report.xml', rep_xml, 0o100644)])
        cz = _zip_bytes([('receipt.json', measure.json_bytes(c_rec), 0o100644), ('root.xml', r_xml, 0o100644), ('dashboard.xml', d_xml, 0o100644), ('report.xml', rep_xml, 0o100644)])
        mz = _zip_bytes([('compare-receipt.json', measure.json_bytes(m_rec), 0o100644)])

        if expect_pass:
            cmp_res = fanin.compare_arms(
                serial_dir=s_dir, candidate_dir=c_dir,
                candidate_sandbox_path=CANDIDATE_SANDBOX_PATH,
                serial_sandbox_sha256=SERIAL_SANDBOX_SHA256,
                expected_run=expected_run,
                canonicalizer=fix['canonicalizer'],
            )
            self.assertTrue(cmp_res['benchmark_parity_and_timing_verdict']['passed'])
            ext_res = pcg.verify_phase_b_external_readback(
                serial_zip_bytes=sz, candidate_zip_bytes=cz, compare_zip_bytes=mz,
                serial_zip_sha256=hashlib.sha256(sz).hexdigest(),
                candidate_zip_sha256=hashlib.sha256(cz).hexdigest(),
                compare_zip_sha256=hashlib.sha256(mz).hexdigest(),
                run_id='50001', run_attempt='1', head_sha='f' * 40,
                workflow_path=pcg.PUBLIC_WORKFLOW_PATH,
                workflow_bytes_at_head=wf_bytes, expected_workflow_sha256=wf_sha,
                git_dir=fix['git_dir'] if expect_pass else None,
                canonicalizer=None if expect_pass else fix['canonicalizer'],
            )
            self.assertTrue(ext_res['verified'])
        else:
            with self.assertRaises(fanin.Refused, msg=f'compare_arms must refuse mutation {label}'):
                fanin.compare_arms(
                    serial_dir=s_dir, candidate_dir=c_dir,
                    candidate_sandbox_path=CANDIDATE_SANDBOX_PATH,
                    serial_sandbox_sha256=SERIAL_SANDBOX_SHA256,
                    expected_run=expected_run,
                    canonicalizer=fix['canonicalizer'],
                )
            with self.assertRaises(ValueError, msg=f'external_readback must refuse mutation {label}'):
                pcg.verify_phase_b_external_readback(
                    serial_zip_bytes=sz, candidate_zip_bytes=cz, compare_zip_bytes=mz,
                    serial_zip_sha256=hashlib.sha256(sz).hexdigest(),
                    candidate_zip_sha256=hashlib.sha256(cz).hexdigest(),
                    compare_zip_sha256=hashlib.sha256(mz).hexdigest(),
                    run_id='50001', run_attempt='1', head_sha='f' * 40,
                    workflow_path=pcg.PUBLIC_WORKFLOW_PATH,
                    workflow_bytes_at_head=wf_bytes, expected_workflow_sha256=wf_sha,
                    canonicalizer=fix['canonicalizer'],
                )

    def test_acceptance_mutation_table_and_exact_cap_positives_across_compare_and_external(self):
        """v5-red / v6-green (S-P2-1): both compare_arms and verify_phase_b_external_readback refuse every single-field mutation."""
        import copy
        wf_bytes = OFFLINE_WORKFLOW_PATH.read_bytes()
        wf_sha = hashlib.sha256(wf_bytes).hexdigest()
        fix = _get_real_9faf_xml_fixture()
        r_xml = fix['root.xml']
        d_xml = fix['dashboard.xml']
        rep_xml = fix['report.xml']
        base_s = _make_complete_arm_receipt('serial', wf_sha, r_xml, d_xml, rep_xml)
        base_c = _make_complete_arm_receipt('candidate', wf_sha, r_xml, d_xml, rep_xml)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve(strict=True)
            # 1. Baseline healthy positive passes BOTH
            self._verify_both_consumers(root, copy.deepcopy(base_s), copy.deepcopy(base_c), wf_bytes=wf_bytes, wf_sha=wf_sha, expect_pass=True, label='baseline_ok')

            # 2. Coherent strict-EOF all-accepted R=0 max-boundary positive passes BOTH (exact reachable fixed-live-pool - 1 ceiling for L=4422, single-pass strict-EOF tick ceiling 372,410 at K=512, 150+1 inspects under 15s wall, 4800 ticks spaced >= 250ms inside 1220s launch)
            cap_s = copy.deepcopy(base_s)
            cap_c = copy.deepcopy(base_c)
            cr_obs = cap_c['launches']['root']
            l_cand_cap = (fix['derived'].get('role_full_cmdline_bytes') or {}).get('candidate_root', 4422)
            v_cand_cap = pcg.CANDIDATE_ROOT_PROFILE.total_cap_b - pcg.STARTUP_TOTAL_B - pcg.CANDIDATE_ROOT_PROFILE.final_reserve_b
            tick_eof_512_r0 = getattr(pcg, 'TICK_SUCCESS_MAX_512_B', 380_601) - (pcg.PROCS_MAX_B_512 - 1)  # 372,410 B
            cr_obs['observer_bytes_read'] = (
                (l_cand_cap + getattr(pcg, 'STARTUP_OTHER_MAX_STRICT_EOF_B', 29_939))
                + (pcg.CANDIDATE_ROOT_PROFILE.final_reserve_b - getattr(pcg, 'FINAL_STRICT_EOF_SLOTS', 6))
                + (v_cand_cap - 1)
            )
            cr_obs['observer_max_tick_bytes'] = tick_eof_512_r0
            cr_obs['discovery_attempts'] = 150
            cr_obs['inspect_calls_total'] = 151
            cr_obs['discovery_ms'] = pcg.DISCOVERY_DEADLINE_S * 1000.0
            cr_obs['discovery_bytes_read'] = 151 * (pcg.INSPECT_LIMIT_B - 1)
            cr_obs['live_ticks'] = pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks
            cr_obs['accepted_live_ticks'] = pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks
            cr_obs['max_pids_seen'] = pcg.CANDIDATE_ROOT_PROFILE.pids
            cr_obs['pids_current_max'] = pcg.CANDIDATE_ROOT_PROFILE.pids
            cr_obs['observed_peaks']['pids.peak'] = str(pcg.CANDIDATE_ROOT_PROFILE.pids)
            cr_obs['exit_tail_scope'] = 'post_exit_before_cgroup_teardown'
            for tk in ('four_workers_first_seen_ns', 'last_parallel_worker_seen_ns', 'google_serial_first_seen_ns'):
                cr_obs[tk] += 15_000_000_000
            cr_obs['last_live_ns'] = 1_216_000_000_000
            cr_obs['container_exit_ns'] = 1_216_050_000_000
            cr_obs['exit_tail_gap_ms'] = 0.0
            cr_obs['final_procs_empty'] = True
            cap_c['timings']['root_measure_ns'] = 1_220_000_000_000
            _recompute_arm_timings(cap_c)
            self._verify_both_consumers(root, cap_s, cap_c, wf_bytes=wf_bytes, wf_sha=wf_sha, expect_pass=True, label='exact_cap_ok')

            # 3. Single-field mutation table: every mutation MUST be refused by BOTH compare_arms AND verify_phase_b_external_readback!
            mutations = [
                ('null_last_parallel_ns', lambda s, c: c['launches']['root'].__setitem__('last_parallel_worker_seen_ns', None)),
                ('c1_signal_false', lambda s, c: c['controls']['c1']['observer'].__setitem__('c1_signal_sent', False)),
                ('c1_exit_zero', lambda s, c: c['controls']['c1'].__setitem__('exit_code', 0)),
                ('c1_stdout_nonempty', lambda s, c: c['controls']['c1'].__setitem__('stdout_empty', False)),
                ('c1_over_90s', lambda s, c: c['controls']['c1'].__setitem__('container_ns', pcg.CONTROL_TIMEOUT_NS)),
                ('c2_orphan_false', lambda s, c: c['controls']['c2']['observer'].__setitem__('orphan_reparented_seen', False)),
                ('c2_orphan_after_google', lambda s, c: c['controls']['c2']['observer'].__setitem__('orphan_last_seen_ns', 2_200_000_000)),
                ('c2_exit_nonzero', lambda s, c: c['controls']['c2'].__setitem__('exit_code', 1)),
                ('c2_stdout_empty', lambda s, c: c['controls']['c2'].__setitem__('stdout_empty', True)),
                ('obs_bytes_cap_plus1', lambda s, c: c['launches']['root'].__setitem__('observer_bytes_read', pcg.CANDIDATE_ROOT_PROFILE.total_cap_b + 1)),
                ('obs_tick_cap_plus1', lambda s, c: c['launches']['root'].__setitem__('observer_max_tick_bytes', pcg.CANDIDATE_ROOT_PROFILE.tick_ceiling_b + 1)),
                ('inspect_601', lambda s, c: c['launches']['root'].__setitem__('inspect_calls_total', pcg.INSPECT_TOTAL_MAX_CALLS + 1)),
                ('discovery_cap_plus1', lambda s, c: c['launches']['root'].__setitem__('discovery_bytes_read', pcg.DISCOVERY_LAUNCH_MAX_B + 1)),
                ('live_ticks_cap_plus1', lambda s, c: c['launches']['root'].__setitem__('live_ticks', pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks + 1)),
                ('unknown_worker_1', lambda s, c: c['launches']['root'].__setitem__('unknown_worker_count', 1)),
                ('missing_pids_ctrl', lambda s, c: c['launches']['root'].__setitem__('controllers_present', ['cpu', 'memory'])),
                ('final_procs_nonempty', lambda s, c: c['launches']['root'].__setitem__('final_procs_empty', False)),
                ('tail_gap_over_1000', lambda s, c: c['launches']['root'].update({'exit_tail_scope': 'through_last_live_sample_before_exit', 'exit_tail_gap_ms': 1000.001})),
                ('cleanup_unretired', lambda s, c: s.__setitem__('cleanup_state', 'unretired_uncertain')),
                ('statvfs_negative', lambda s, c: s['statvfs_checkpoints'][0].__setitem__('available_bytes', -1)),
                ('statvfs_nonint', lambda s, c: s['statvfs_checkpoints'][0].__setitem__('available_bytes', '100')),
                ('equal_cgroupfs_cfg', lambda s, c: (
                    s['store_config_equivalence'].__setitem__('containers_conf', '[engine]\ncgroup_manager="cgroupfs"\n'),
                    c['store_config_equivalence'].__setitem__('containers_conf', '[engine]\ncgroup_manager="cgroupfs"\n'),
                )),
                ('wrong_inputs_common', lambda s, c: (
                    s['inputs_manifest'].__setitem__('own.ini', '9' * 64),
                    s.__setitem__('inputs_sha256', hashlib.sha256(measure.json_bytes(s['inputs_manifest'])).hexdigest()),
                )),
                ('wrong_cand_controller_input', lambda s, c: (
                    c['inputs_manifest'].__setitem__('root-controller.py', '9' * 64),
                    c.__setitem__('inputs_sha256', hashlib.sha256(measure.json_bytes(c['inputs_manifest'])).hexdigest()),
                )),
                ('wrong_serial_sandbox_sha', lambda s, c: s.__setitem__('serial_sandbox_sha256', '9' * 64)),
                ('wrong_source_commit', lambda s, c: s['source'].__setitem__('commit', '0' * 40)),
            ]
            for m_label, mutator in mutations:
                ms = copy.deepcopy(base_s)
                mc = copy.deepcopy(base_c)
                mutator(ms, mc)
                self._verify_both_consumers(root, ms, mc, wf_bytes=wf_bytes, wf_sha=wf_sha, expect_pass=False, label=m_label)

    def test_pre_import_source_authentication_refuses_working_tree_drift_and_foreign_sys_modules(self):
        """v5-red / v6-green (S-P2-1): mutated tools/ci file is refused BEFORE import even when HEAD/tree stays db932fce."""
        wf_sha = '9' * 64
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve(strict=True)
            clean_git = _checkout_exact_9faf_git(root / 'clean-git')
            dirty_git = _checkout_exact_9faf_git(root / 'dirty-git')

            # Inject a side-effect sentinel at top of dirty_git/tools/ci/sonar_coverage.py while HEAD/tree stays db932fce!
            import_marker = root / 'IMPORT_SIDE_EFFECT_EXECUTED'
            cov_file = dirty_git / 'tools' / 'ci' / 'sonar_coverage.py'
            cov_file.write_text(
                f'from pathlib import Path\nPath({str(import_marker)!r}).write_text("EXECUTED")\n'
                + cov_file.read_text(encoding='utf-8'),
                encoding='utf-8',
            )
            # Evict any cached sonar_coverage so an unauthenticated import would execute dirty_git's copy
            sys.modules.pop('sonar_coverage', None)

            # 1. fanin.build_production_canonicalizer refuses BEFORE importing dirty_git/tools/ci/sonar_coverage.py
            with self.assertRaises(fanin.Refused):
                fanin.build_production_canonicalizer(dirty_git)
            self.assertFalse(import_marker.exists(), 'fanin MUST authenticate on-disk bytes BEFORE importing tools/ci/*')

            # 2. measure.run_arm(checkout_verifier=None) refuses BEFORE importing dirty_git/tools/ci/sonar_coverage.py
            scratch = root / 'scratch-dirty'
            out_dir = root / 'out-dirty'
            scratch.mkdir(mode=0o700)
            out_dir.mkdir(mode=0o700)
            with self.assertRaises(measure.RefusalError) as ctx:
                measure.run_arm(
                    'serial',
                    git_dir=dirty_git, scratch_dir=scratch, out_dir=out_dir,
                    workflow_sha256=wf_sha,
                    hosted_override=_make_hosted(wf_sha),
                    checkout_verifier=None,
                )
            self.assertEqual(ctx.exception.code, 'source_pin_mismatch')
            self.assertFalse(import_marker.exists(), 'measure MUST authenticate on-disk bytes BEFORE importing tools/ci/*')

            # 3. Pre-seeded foreign sys.modules['sonar_coverage'] is evicted and replaced with clean_git's exact authenticated module
            import types
            foreign = types.ModuleType('sonar_coverage')
            foreign.__file__ = str(cov_file)
            sys.modules['sonar_coverage'] = foreign
            canon = fanin.build_production_canonicalizer(clean_git, serial_sandbox_sha256=SERIAL_SANDBOX_SHA256)
            self.assertTrue(callable(canon))
            self.assertIsNot(sys.modules['sonar_coverage'], foreign)
            self.assertEqual(
                Path(sys.modules['sonar_coverage'].__file__).resolve(strict=True),
                (clean_git / 'tools' / 'ci' / 'sonar_coverage.py').resolve(strict=True),
            )


# ==============================================================================
# v6 Named Additive Regressions: S1 (Scope/Pre-Yield), S2 (Direct-Child/Retry/Zombie),
# G1/G2/G3/G4/S4/S5/G5 (Stub XML, Inspect/Deadline, Output Boundaries, Timings, Bounds)
# ==============================================================================


class TestV6NamedS1ScopeRetirementAndPreYieldPaths(unittest.TestCase):
    def test_s1_scope_vs_leaf_and_late_deadline_refusal(self):
        """v5-red / v6-green (Named S1): missing /container leaf with surviving bound scope refuses; late ENOENT refuses."""
        cid = 'd' * 64
        scope_rel, leaf_rel, _ = pcg.extract_bound_cgroup_scope_and_leaf(
            f'/user.slice/libpod-{cid}.scope/container', cid,
        )
        self.assertEqual(scope_rel, f'/user.slice/libpod-{cid}.scope')
        self.assertEqual(leaf_rel, f'/user.slice/libpod-{cid}.scope/container')
        with self.assertRaises(ValueError):
            pcg.extract_bound_cgroup_scope_and_leaf(f'/user.slice/libpod-{"e" * 64}.scope/container', cid)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve(strict=True)
            scope_dir = root / f'libpod-{cid}.scope'
            leaf_dir = scope_dir / 'container'
            scope_dir.mkdir(mode=0o700)
            # Leaf missing, bound scope STILL EXISTS -> MUST refuse!
            now = [0.0]

            def adv_sleep(dt):
                now[0] += dt

            self.assertFalse(
                pcg.verify_cgroup_retired(
                    scope_dir, extra_paths=(leaf_dir,), timeout_s=0.1, clock=lambda: now[0], sleep=adv_sleep,
                ),
                'Surviving bound libpod scope MUST fail retirement even when /container leaf is absent',
            )
            # Remove bound scope cleanly within deadline -> passes!
            scope_dir.rmdir()
            now[0] = 0.0
            self.assertTrue(
                pcg.verify_cgroup_retired(
                    scope_dir, extra_paths=(leaf_dir,), timeout_s=0.1, clock=lambda: now[0], sleep=adv_sleep,
                )
            )
            # Late disappearance / oversleep past deadline -> MUST refuse!
            scope_dir.mkdir(mode=0o700)
            late_now = [0.0]

            def oversleep_and_delete(dt):
                late_now[0] += 5.0  # overslept past 0.1s deadline!
                scope_dir.rmdir()

            self.assertFalse(
                pcg.verify_cgroup_retired(
                    scope_dir, extra_paths=(leaf_dir,), timeout_s=0.1, clock=lambda: late_now[0], sleep=oversleep_and_delete,
                ),
                'Late ENOENT after deadline / oversleep MUST be refused',
            )

    def test_s1_remove_or_probe_failure_keeps_outer_store_copy_and_c2_blocked(self):
        """v5-red / v6-green (Named S1): orig_remove throw or scope-probe throw blocks outer cleanup, pin release, copy & C2."""
        for fault_kind in ('remove_throw', 'probe_throw', 'probe_false'):
            cleanup_calls = []
            release_calls = []
            gate = {'blocked': False, 'reason': None, 'client_blocked': False, 'client_reason': None, 'scope_blocked': False, 'scope_reason': None}
            cid = 'f' * 64

            class SpyStore:
                def __init__(self):
                    self.flags = ['/usr/bin/podman']
                    self.env = {}
                    self.root = Path('/tmp')
                    self.retired = False

                def remove_container(self):
                    if fault_kind == 'remove_throw':
                        raise RuntimeError('settled remove failed')

                def cleanup(self):
                    cleanup_calls.append('cleanup')
                    self.retired = True

                def release(self):
                    release_calls.append('release')

                def run(self, *a, **kw):
                    self.remove_container()
                    return 0, b'OC-COVERAGE-XML\n<coverage/>', b''

            class SettledObs:
                def __init__(self, profile, *a, **kw):
                    self._custody = pcg.new_custody_record()
                    self._thread = None
                    self._started = True
                    self._start_pending = False
                    self.dispatch_never_occurred = False
                    self.error = None
                    self.result = _valid_observer_record(
                        profile,
                        extra={
                            'container_id': cid,
                            'container_cgroup': f'/user.slice/libpod-{cid}.scope/container',
                            'container_cgroup_scope': f'/user.slice/libpod-{cid}.scope',
                            'container_cgroup_leaf': f'/user.slice/libpod-{cid}.scope/container',
                        },
                    )

                def start(self):
                    pass

                def is_alive(self):
                    return False

                def is_settled(self):
                    return True

                def stop_and_join(self, timeout=5.0):
                    pass

            st = SpyStore()
            pcg.install_store_teardown_guard(st, gate)
            probe_seen = []

            def fake_retire(scope_p, *, extra_paths=()):
                probe_seen.append((scope_p, extra_paths))
                if fault_kind == 'probe_throw':
                    raise OSError(errno.EIO, 'probe failed')
                if fault_kind == 'probe_false':
                    return False
                return True

            with self.assertRaises(BaseException) as ctx:
                measure.run_observed_launch(
                    st, pcg.SERIAL_ROOT_PROFILE, pcg.SNAPSHOT_ROOT_IMAGE_REF,
                    pcg.expected_closed_options('root', Path('/tmp/m'), Path('/tmp/t'), cpus=2, pids=256, memory='2g'),
                    ('-ec', 'true'), timeout=30, user='1000:1000',
                    observer_factory=lambda prof, s, **kw: SettledObs(prof),
                    teardown_gate=gate,
                    cgroup_retire_fn=fake_retire,
                )
            if fault_kind == 'remove_throw':
                self.assertIsInstance(ctx.exception, RuntimeError)
                self.assertIn('settled remove failed', str(ctx.exception))
            else:
                self.assertEqual(len(probe_seen), 1)
                self.assertTrue(str(probe_seen[0][0]).endswith(f'libpod-{cid}.scope'))
                self.assertEqual(len(probe_seen[0][1]), 1)
                self.assertTrue(str(probe_seen[0][1][0]).endswith('/container'))
                self.assertTrue(gate['scope_blocked'], f'{fault_kind} must keep outer scope_blocked=True')
                self.assertTrue(pcg.teardown_gate_blocked(gate))
                with self.assertRaises(RuntimeError):
                    st.cleanup()
                st.release()
                self.assertEqual(cleanup_calls, [], 'Blocked scope gate MUST prevent outer Store.cleanup')
                self.assertEqual(release_calls, [], 'Blocked scope gate MUST prevent outer Store.release')

    def test_s1_pre_yield_runtime_cleanup_failure_retains_uncertainty_for_main_and_control(self):
        """v5-red / v6-green (Named S1): pre-yield verify failure where root is deleted but runtime rmtree fails retains uncertainty."""
        with tempfile.TemporaryDirectory() as td:
            td_phys = Path(td).resolve(strict=True)
            clean_src = _export_exact_9faf_source(td_phys / 'exact-9faf')
            serial_sb = _bind_exact_9faf_modules(clean_src, ('sonar_sandbox',))['sonar_sandbox']

            sroot = td_phys / 'main-store'
            rt_parent = td_phys / 'rt-parent'
            rt_parent.mkdir(mode=0o700)
            owned = {}
            gate = {'blocked': False, 'reason': None, 'client_blocked': False, 'client_reason': None, 'scope_blocked': False, 'scope_reason': None}
            orig_rmtree = shutil.rmtree

            def fake_mkdtemp(prefix='', dir=None):
                d = rt_parent / 'oc-sonar-runtime-stuck'
                d.mkdir(mode=0o700)
                return str(d)

            def fail_only_runtime_rmtree(path, *a, **kw):
                if 'oc-sonar-runtime-stuck' in str(path):
                    raise OSError(errno.EBUSY, 'runtime stuck')
                return orig_rmtree(path, *a, **kw)

            with mock.patch.object(serial_sb, 'owner_directory', return_value=None), \
                 mock.patch.object(serial_sb.tempfile, 'mkdtemp', side_effect=fake_mkdtemp), \
                 mock.patch.object(serial_sb, 'measurement_mounts', return_value=None), \
                 mock.patch.object(serial_sb, 'capture', return_value=(125, b'', b'bad info')), \
                 mock.patch.object(serial_sb.shutil, 'rmtree', side_effect=fail_only_runtime_rmtree), \
                 mock.patch.object(pcg, 'verify_host_dbus_socket', return_value='unix:path=/run/user/1000/bus'):
                with self.assertRaises(serial_sb.PublishError):
                    with pcg.open_guarded_private_store(
                        serial_sb, sroot, gate, generic_measurement=True, configure_systemd=True, owned_paths=owned,
                    ):
                        pass

            self.assertFalse(sroot.exists(), 'store_root was removed')
            self.assertIsNotNone(owned.get('store_runtime'))
            self.assertTrue(Path(owned['store_runtime']).exists(), 'runtime still exists')
            self.assertTrue(pcg.teardown_gate_blocked(gate), 'Surviving runtime MUST keep teardown_gate blocked even when root is gone')


class TestV6NamedS2IncompleteChildRetryAndPersistentOrphan(unittest.TestCase):
    def test_s2_incomplete_direct_child_cmdline_and_retry_incarnation_and_zombie_orphan_during_google(self):
        """v5-red / v6-green (Named S2): incomplete child cmdline, changed retry starttime/ns, and zombie orphan during Google all refuse."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve(strict=True)
            init_pid, init_start = 8100, 1000
            cid = 'c' * 64
            c2_jobs = [
                ('tests', 'tests', 'test_c2_worker_a.py'),
                ('tests', 'tests', 'test_c2_worker_b.py'),
                ('tests', 'tests', pcg.GOOGLE_SERIAL_BASENAME),
            ]
            c2_roster = frozenset(j[2] for j in c2_jobs)
            boot = 'trap "exit 143" TERM\nexec /measure/venv/bin/python -IB /inputs/root-controller.py controller "$@"\n'
            c2_pref = pcg.build_expected_shell_prefix(boot)
            c2_full = pcg.build_expected_controller_full_cmdline(c2_jobs)
            orphan_cmd = b'/usr/bin/python3\x00-c\x00sleep\x003\x00--c2-setsid-orphan\x00'

            def _mk_state():
                return {
                    'live_ticks': 0, 'accepted_live_ticks': 0, 'max_pids_seen': 0, 'recensus_count': 0,
                    'observed_peaks': None, 'memory_current_max': 0, 'pids_current_max': 0, 'last_live_ns': None,
                    'active_parallel_peak': 0, 'four_workers_first_seen_ns': None, 'last_parallel_worker_seen_ns': None,
                    'google_serial_first_seen_ns': None, 'unknown_worker_count': 0, 'c1_signal_sent': False,
                    'orphan_reparented_seen': False, 'orphan_last_seen_ns': None, 'reason': 'ok',
                }

            # (1) Missing / empty / non-NUL direct-child cmdline in an otherwise Google-positive tick MUST refuse!
            for kind, cmd_bytes in (('missing', None), ('empty', b''), ('non_nul', b'/bin/python3')):
                proc, cg_root, cg_dir = _make_fake_proc_and_cg(root / f'inc_{kind}', init_pid, init_start, f'/user.slice/libpod-{cid}.scope', pcg.CONTROL_C2_PROFILE)
                (proc / str(init_pid) / 'cmdline').write_bytes(c2_full)
                _add_fake_proc(proc, init_pid, 8101, init_pid, 8101, 1001, _worker_cmd(pcg.GOOGLE_SERIAL_BASENAME))
                _add_fake_proc(proc, init_pid, 8102, init_pid, 8102, 1002, b'placeholder\x00')
                if cmd_bytes is None:
                    (proc / '8102' / 'cmdline').unlink()
                else:
                    (proc / '8102' / 'cmdline').write_bytes(cmd_bytes)
                (cg_dir / 'cgroup.procs').write_text(f'{init_pid}\n8101\n8102\n', encoding='ascii')
                obs = pcg.PhaseBObserver(
                    pcg.CONTROL_C2_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=root,
                    expected_worker_basenames=c2_roster, expected_shell_prefix=c2_pref, expected_full_cmdline=c2_full,
                    c2_orphan_check=True, proc_root=proc, cgroup_root=cg_root, clock_ns=lambda: 2_000_000,
                )
                st = _mk_state()
                ok, _ = obs.sample_live_tick(cg_dir, init_pid, init_start, pcg._pid_ns_id(proc, init_pid), st, cid)
                self.assertFalse(ok, f'Incomplete direct-child cmdline ({kind}) MUST NOT be silently skipped')

            # (2) PPID retry with changed starttime refused; legitimate same-incarnation PPID retry passes!
            for mode in ('same_incarnation_ok', 'changed_starttime_refuse'):
                proc, cg_root, cg_dir = _make_fake_proc_and_cg(root / f'retry_{mode}', init_pid, init_start, f'/user.slice/libpod-{cid}.scope', pcg.CONTROL_C2_PROFILE)
                (proc / str(init_pid) / 'cmdline').write_bytes(c2_full)
                _add_fake_proc(proc, init_pid, 8201, 99999, 8201, 2001, _worker_cmd('test_c2_worker_b.py'))  # missing parent -> triggers retry!
                (cg_dir / 'cgroup.procs').write_text(f'{init_pid}\n8201\n', encoding='ascii')
                obs = pcg.PhaseBObserver(
                    pcg.CONTROL_C2_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=root,
                    expected_worker_basenames=c2_roster, expected_shell_prefix=c2_pref, expected_full_cmdline=c2_full,
                    c2_orphan_check=True, proc_root=proc, cgroup_root=cg_root, clock_ns=lambda: 2_000_000,
                )
                reads = {'8201': 0}
                orig_read_file = pcg._read_complete_bounded_file

                def scripted_read(path, max_b, *, budget, pool):
                    if str(path).endswith('/8201/stat'):
                        reads['8201'] += 1
                        if reads['8201'] == 2:
                            new_start = 2001 if mode == 'same_incarnation_ok' else 9999
                            return _make_proc_stat(8201, 'S', init_pid, 8201, new_start).encode('ascii')
                    return orig_read_file(path, max_b, budget=budget, pool=pool)

                st = _mk_state()
                with mock.patch.object(pcg, '_read_complete_bounded_file', side_effect=scripted_read):
                    ok, _ = obs.sample_live_tick(cg_dir, init_pid, init_start, pcg._pid_ns_id(proc, init_pid), st, cid)
                if mode == 'same_incarnation_ok':
                    self.assertTrue(ok, st)
                else:
                    self.assertFalse(ok)
                    self.assertEqual(st['reason'], 'cgroup_pid_incarnation_changed')

            # (3) Positively observed reparented orphan STILL LISTED AS ZOMBIE ('Z') during Google MUST refuse!
            proc, cg_root, cg_dir = _make_fake_proc_and_cg(root / 'zombie_orphan', init_pid, init_start, f'/user.slice/libpod-{cid}.scope', pcg.CONTROL_C2_PROFILE)
            (proc / str(init_pid) / 'cmdline').write_bytes(c2_full)
            clk = [1_000_000]
            obs = pcg.PhaseBObserver(
                pcg.CONTROL_C2_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=root,
                expected_worker_basenames=c2_roster, expected_shell_prefix=c2_pref, expected_full_cmdline=c2_full,
                c2_orphan_check=True, proc_root=proc, cgroup_root=cg_root, clock_ns=lambda: clk[0],
            )
            st = _mk_state()
            init_ns = pcg._pid_ns_id(proc, init_pid)
            # Tick 1: Worker A alive
            _add_fake_proc(proc, init_pid, 8301, init_pid, 8301, 3001, _worker_cmd('test_c2_worker_a.py'))
            (cg_dir / 'cgroup.procs').write_text(f'{init_pid}\n8301\n', encoding='ascii')
            self.assertTrue(obs.sample_live_tick(cg_dir, init_pid, init_start, init_ns, st, cid)[0])
            # Tick 2: Worker A exited; reparented orphan (8302, start 3002) observed
            clk[0] = 2_000_000
            shutil.rmtree(proc / '8301')
            _add_fake_proc(proc, init_pid, 8302, init_pid, 8302, 3002, orphan_cmd)
            (cg_dir / 'cgroup.procs').write_text(f'{init_pid}\n8302\n', encoding='ascii')
            self.assertTrue(obs.sample_live_tick(cg_dir, init_pid, init_start, init_ns, st, cid)[0])
            self.assertTrue(st['orphan_reparented_seen'])
            # Tick 3: Google runs while orphan 8302 (start 3002) is STILL listed as zombie 'Z' with empty cmdline!
            clk[0] = 3_000_000
            (proc / '8302' / 'stat').write_bytes(_make_proc_stat(8302, 'Z', init_pid, 8302, 3002).encode('ascii'))
            (proc / '8302' / 'cmdline').write_bytes(b'')
            _add_fake_proc(proc, init_pid, 8303, init_pid, 8303, 3003, _worker_cmd(pcg.GOOGLE_SERIAL_BASENAME))
            (cg_dir / 'cgroup.procs').write_text(f'{init_pid}\n8302\n8303\n', encoding='ascii')
            ok_z, _ = obs.sample_live_tick(cg_dir, init_pid, init_start, init_ns, st, cid)
            self.assertFalse(ok_z, 'Zombie orphan PID listed during Google MUST be refused!')
            self.assertEqual(st['reason'], 'c2_orphan_survived_into_google')


class TestV6NamedG1G2G3G4S4S5MandatoryControls(unittest.TestCase):
    def test_g1_g2_c2_strict_stub_xml_external_empty_negative_and_role_evidence_mutations(self):
        """v5-red / v6-green (Named G1/G2): strict C2 stub XML, empty external XML refusal, and role_evidence/test_script mutations."""
        # 1. C2 strict stub XML verification
        self.assertTrue(measure.verify_c2_stub_coverage_xml(C2_VALID_STUB_XML)['xml_verified'])
        bad_c2_payloads = [
            b'leading-junk\n' + C2_VALID_STUB_XML,
            C2_VALID_STUB_XML + b'\n' + C2_VALID_STUB_XML,
            C2_VALID_STUB_XML + b'trailing-junk',
            b'OC-COVERAGE-XML\n<coverage><broken',
            b'OC-COVERAGE-XML\n<coverage/>',
            b'OC-COVERAGE-XML\n<coverage><packages><package><classes><class filename="other.py"><lines><line number="2" hits="3"/></lines></class></classes></package></packages></coverage>',
            b'OC-COVERAGE-XML\n<coverage><packages><package><classes><class filename="oc_bridge_merge.py"><lines><line number="1" hits="1"/><line number="2" hits="0"/></lines></class></classes></package></packages></coverage>',
            b'OC-COVERAGE-XML\n<coverage><packages><package><classes><class filename="oc_bridge_merge.py"><lines><line number="99" hits="3"/></lines></class></classes></package></packages></coverage>',
        ]
        for bad in bad_c2_payloads:
            self.assertFalse(measure.verify_c2_stub_coverage_xml(bad)['xml_verified'], f'Must refuse invalid C2 XML: {bad[:60]!r}')

        # 2. Empty <coverage/> packet MUST be refused by verify_phase_b_external_readback (Named G2)
        wf_bytes = OFFLINE_WORKFLOW_PATH.read_bytes()
        wf_sha = hashlib.sha256(wf_bytes).hexdigest()
        fix = _get_real_9faf_xml_fixture()
        empty_r = b'OC-COVERAGE-XML\n<coverage/>'
        empty_rep = b'<?xml version="1.0"?><coverage/>'
        s_rec = _make_complete_arm_receipt('serial', wf_sha, empty_r, empty_r, empty_rep)
        c_rec = _make_complete_arm_receipt('candidate', wf_sha, empty_r, empty_r, empty_rep)
        m_rec = {
            'schema_version': 'phase-b-compare-v1',
            'hosted': _make_hosted(wf_sha),
            'serial_sandbox_sha256': SERIAL_SANDBOX_SHA256,
            'candidate_sandbox_sha256': EXPECTED_CAND_SHA,
            'root_controller_sha256': EXPECTED_RC_SHA,
            'root_bootstrap_sha256': EXPECTED_RB_SHA,
            'ast_systemd_dbus_verified': True,
            'canonical_report_sha256': hashlib.sha256(empty_rep).hexdigest(),
            'benchmark_parity_and_timing_verdict': {
                'passed': True, 'canonical_xml_byte_identical': True,
                'signed_deltas_ns': {'arm_comparable_ns': 0, 'root_only_ns': 0, 'dashboard_only_ns': 0},
                'serial_arm_comparable_ns': s_rec['timings']['arm_comparable_ns'],
                'candidate_arm_comparable_ns': c_rec['timings']['arm_comparable_ns'],
                'serial_timings': dict(s_rec['timings']),
                'candidate_timings': dict(c_rec['timings']),
            },
            'two_image_vfs_fit_verdict': {'passed': True, 'serial_checkpoints': 5, 'candidate_checkpoints': 9},
            'production_transfer_verdict': {
                'status': 'open_pending_root_transfer_disposition',
                'material_differences_carried': list(pcg.REQUIRED_TRANSFER_DIFFERENCES),
                'production_saving_attributed': False,
            },
            'current_qualified_production_saving_seconds': None,
        }
        sz = _zip_bytes([('receipt.json', measure.json_bytes(s_rec), 0o100644), ('root.xml', empty_r, 0o100644), ('dashboard.xml', empty_r, 0o100644), ('report.xml', empty_rep, 0o100644)])
        cz = _zip_bytes([('receipt.json', measure.json_bytes(c_rec), 0o100644), ('root.xml', empty_r, 0o100644), ('dashboard.xml', empty_r, 0o100644), ('report.xml', empty_rep, 0o100644)])
        mz = _zip_bytes([('compare-receipt.json', measure.json_bytes(m_rec), 0o100644)])
        with self.assertRaises(Exception):
            pcg.verify_phase_b_external_readback(
                serial_zip_bytes=sz, candidate_zip_bytes=cz, compare_zip_bytes=mz,
                serial_zip_sha256=hashlib.sha256(sz).hexdigest(),
                candidate_zip_sha256=hashlib.sha256(cz).hexdigest(),
                compare_zip_sha256=hashlib.sha256(mz).hexdigest(),
                run_id='50001', run_attempt='1', head_sha='f' * 40,
                workflow_path=pcg.PUBLIC_WORKFLOW_PATH,
                workflow_bytes_at_head=wf_bytes, expected_workflow_sha256=wf_sha,
                git_dir=fix['git_dir'],
            )

        # 3. Same-count/different-roster & changed dashboard script refused across BOTH consumers; AST test_script mutation refused
        import copy
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve(strict=True)
            helper = TestV6AcceptanceMutationTableAndSourceBinding()
            bs = _make_complete_arm_receipt('serial', wf_sha, fix['root.xml'], fix['dashboard.xml'], fix['report.xml'])
            bc = _make_complete_arm_receipt('candidate', wf_sha, fix['root.xml'], fix['dashboard.xml'], fix['report.xml'])
            for m_name, mut in (
                ('same_count_diff_roster', lambda s, c: c['role_evidence']['root']['command'].__setitem__('roster_sha256', '7' * 64)),
                ('changed_dash_script', lambda s, c: c['role_evidence']['dashboard']['command'].__setitem__('script_sha256', '7' * 64)),
                ('nested_ctrl_sum_exceeds', lambda s, c: c['controls']['c1'].__setitem__('cleanup_ns', c['controls']['c1']['cleanup_ns'] + 1)),
                ('ctrl_total_parent_mismatch', lambda s, c: c['controls']['c1'].__setitem__('total_ns', c['controls']['c1']['total_ns'] + 1)),
            ):
                ms, mc = copy.deepcopy(bs), copy.deepcopy(bc)
                mut(ms, mc)
                helper._verify_both_consumers(root, ms, mc, wf_bytes=wf_bytes, wf_sha=wf_sha, expect_pass=False, label=m_name)

            # Mutated dashboard test_script inside candidate_sonar_sandbox.py MUST fail AST verification
            orig_cand = CANDIDATE_SANDBOX_PATH.read_bytes()
            mut_script = orig_cand.replace(b'OC-COVERAGE-XML', b'OC-COVERAGE-MUT', 1)
            mut_p = root / 'mut_test_script.py'
            mut_p.write_bytes(mut_script)
            with self.assertRaises(fanin.Refused):
                fanin.verify_candidate_sandbox_ast_only(
                    mut_p,
                    serial_sandbox_sha256=SERIAL_SANDBOX_SHA256,
                    expected_candidate_sandbox_sha256=hashlib.sha256(mut_script).hexdigest(),
                )

    def test_g3_inspect_output_limit_terminal_absolute_deadline_and_ambiguous_popen_custody(self):
        """v5-red / v6-green (Named G3): output-limit not superseded by later good inspect; pre-dispatch deadline; ambiguous Popen custody."""
        cid = 'a' * 64
        # (1) Output-limit (-2) followed by good inspect MUST refuse terminally (never accept later good result!)
        seq = iter([(-2, b'', b'output_limit'), (0, f'{cid}|true|1234\n'.encode('ascii'), b'')])
        calls = []

        def runner_overflow(cmd, *, env, cwd, timeout, limit, charge_fn=None):
            calls.append(timeout)
            if charge_fn:
                charge_fn(limit)
            return next(seq)

        obs = pcg.PhaseBObserver(
            pcg.SERIAL_ROOT_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=Path('/tmp'),
            clock_ns=lambda: 1_000_000, inspect_runner=runner_overflow,
        )
        with self.assertRaises(pcg.InspectOutputLimitError):
            obs._discover_container()
        self.assertEqual(len(calls), 1, 'Mandatory output-limit refusal MUST NOT retry into later good inspect')
        self.assertEqual(obs.discovery_bytes, pcg.INSPECT_LIMIT_B)

        # Ordinary miss (125) then good inspect still succeeds
        seq_ok = iter([(125, b'', b'no such container'), (0, f'{cid}|true|1234\n'.encode('ascii'), b'')])
        obs_ok = pcg.PhaseBObserver(
            pcg.SERIAL_ROOT_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=Path('/tmp'),
            clock_ns=lambda: 1_000_000, inspect_runner=lambda *a, **k: next(seq_ok),
        )
        got = obs_ok._discover_container()
        self.assertEqual(got[0], cid)
        self.assertEqual(got[2], 2)

        # (2) Wake at/after 15s deadline (A1:92 reconciled) dispatches ZERO inspect; partial remaining time caps timeout_s
        clk_vals = iter([0, 13_000_000_000, 15_000_000_000, 16_000_000_000])
        timeouts_seen = []

        def runner_cap(cmd, *, env, cwd, timeout, limit, charge_fn=None):
            timeouts_seen.append(timeout)
            return 125, b'', b'miss'

        obs_dl = pcg.PhaseBObserver(
            pcg.SERIAL_ROOT_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=Path('/tmp'),
            clock_ns=lambda: next(clk_vals, 20_000_000_000), inspect_runner=runner_cap,
        )
        obs_dl._discover_container()
        self.assertEqual(len(timeouts_seen), 1, 'Wake at/after 15s deadline MUST dispatch zero further inspect')
        self.assertAlmostEqual(timeouts_seen[0], 2.0, places=3, msg='Partial remaining 2s budget must cap attempt timeout')

        # (3) Ambiguous ValueError/TypeError inside Popen retains unsettled custody; pre-dispatch invalid arg stays settled
        cust_pre = pcg.new_custody_record()
        with self.assertRaises(ValueError):
            pcg._run_bounded_command([], env={}, cwd=Path('/tmp'), timeout=5.0, limit=1024, custody=cust_pre)
        self.assertFalse(pcg.custody_is_unsettled(cust_pre), 'Explicit pre-dispatch validation must keep custody settled')

        for amb_exc in (ValueError('ambiguous popen value error'), TypeError('ambiguous popen type error')):
            cust_amb = pcg.new_custody_record()
            with mock.patch.object(pcg.subprocess, 'Popen', side_effect=amb_exc):
                with self.assertRaises(type(amb_exc)):
                    pcg._run_bounded_command(['/usr/bin/true'], env={}, cwd=Path('/tmp'), timeout=5.0, limit=1024, custody=cust_amb)
            self.assertTrue(pcg.custody_is_unsettled(cust_amb), f'Ambiguous {type(amb_exc).__name__} from Popen MUST retain unsettled custody')

    def test_s4_thread_prepare_fanin_diagnostics_and_atomic_complete_output_publication(self):
        """v5-red / v6-green (Named S4): zero raw stderr leak at thread/prepare/fanin boundaries; atomic complete publication."""
        # (1) Observer thread exception emits ZERO raw traceback to stderr while preserving obs.error & unsettled custody
        sentinel = '/home/secret-user/private-thread-leak'
        obs = pcg.PhaseBObserver(
            pcg.SERIAL_ROOT_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=Path('/tmp'),
        )
        captured_stderr = io.StringIO()
        with mock.patch.object(pcg.subprocess, 'Popen', side_effect=_TrulyUnmarkableInterrupt(sentinel)), \
             mock.patch.object(sys, 'stderr', captured_stderr):
            obs.start()
            obs.stop_and_join(timeout=5.0)
        self.assertEqual(captured_stderr.getvalue(), '', 'Observer thread MUST NOT leak raw traceback to public stderr')
        self.assertIsInstance(obs.error, _TrulyUnmarkableInterrupt)
        self.assertTrue(pcg.custody_is_unsettled(obs._custody))

        # (2) prepare.sh emits ONLY fixed public-safe diagnostic on failure (zero host path / raw git stderr)
        with tempfile.TemporaryDirectory() as td:
            existing = Path(td) / 'already-exists-secret-name'
            existing.mkdir(mode=0o700)
            p_res = subprocess.run(
                ['bash', str(QUAL_DIR / 'prepare.sh'), str(existing)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
            )
            self.assertNotEqual(p_res.returncode, 0)
            self.assertEqual(p_res.stderr.strip(), 'prepare_error: mkdir_failed')
            self.assertNotIn('already-exists-secret-name', p_res.stderr)

            # (3) fanin.py CLI refusal emits ONLY fixed public-safe diagnostic (no paths or tracebacks)
            f_res = subprocess.run(
                [sys.executable, '-IB', str(QUAL_DIR / 'fanin.py'),
                 '--git', str(existing), '--serial', str(existing), '--candidate', str(existing),
                 '--candidate-sandbox', str(CANDIDATE_SANDBOX_PATH),
                 '--serial-sandbox-sha256', SERIAL_SANDBOX_SHA256,
                 '--workflow-sha256', '1' * 64, '--out', str(Path(td) / 'fout')],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
            )
            self.assertNotEqual(f_res.returncode, 0)
            self.assertIn(f_res.stderr.strip(), ('fanin_error: refused', 'fanin_error: failed'))
            self.assertNotIn('already-exists-secret-name', f_res.stderr)
            self.assertNotIn('Traceback', f_res.stderr)

            # (4) Checked looped short write completes cleanly; zero-byte write leaves ZERO partial files in out_dir!
            out_short = Path(td) / 'out-short'
            payload = b'0123456789' * 20
            orig_write = os.write

            def chunked_write(fd, data):
                return orig_write(fd, bytes(data)[:7])

            with mock.patch.object(measure.os, 'write', side_effect=chunked_write):
                meta = measure.write_regular_output_file(out_short, 'receipt.json', payload, limit=4096)
            self.assertEqual(meta['size'], len(payload))
            self.assertEqual((out_short / 'receipt.json').read_bytes(), payload)

            out_fail = Path(td) / 'out-fail'
            with mock.patch.object(measure.os, 'write', return_value=0):
                with self.assertRaises(OSError):
                    measure.write_regular_output_file(out_fail, 'receipt.json', payload, limit=4096)
            self.assertEqual(list(out_fail.iterdir()), [], 'Failed zero-byte write MUST leave zero partial/temp files in out_dir')

    def test_g4_s5_g5_lost_control_statvfs_preflight_order_zip_fifo_and_mandatory_boundaries(self):
        """v5-red / v6-green (Named G4/S5/G5): lost control statvfs, preflight-before-parse, FIFO ZIP refusal, 599+1 & 16384B & 4422B bounds."""
        wf_bytes = OFFLINE_WORKFLOW_PATH.read_bytes()
        wf_sha = hashlib.sha256(wf_bytes).hexdigest()
        fix = _get_real_9faf_xml_fixture()

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve(strict=True)

            # (1) S5: Preflight BOTH arm rosters/sizes BEFORE parsing ANY JSON (invalid JSON in serial + oversize XML in candidate refuses size/roster first!)
            s_dir = root / 's_pre'
            c_dir = root / 'c_pre'
            s_dir.mkdir(mode=0o700)
            c_dir.mkdir(mode=0o700)
            for d in (s_dir, c_dir):
                (d / 'receipt.json').write_bytes(b'{not-valid-json')
                (d / 'root.xml').write_bytes(b'<x/>')
                (d / 'dashboard.xml').write_bytes(b'<x/>')
                (d / 'report.xml').write_bytes(b'<x/>')
            # Make candidate root.xml oversize (REPORT_LIMIT + 1) -> must raise Refused from preflight BEFORE JSONDecodeError!
            (c_dir / 'root.xml').write_bytes(b'x' * (pcg.REPORT_LIMIT + 1))
            expected_run = {k: v for k, v in _make_hosted(wf_sha).items() if k not in ('image_os', 'image_version', 'cpu_count', 'sched_affinity_count')}
            with self.assertRaises(fanin.Refused):
                fanin.compare_arms(
                    serial_dir=s_dir, candidate_dir=c_dir,
                    candidate_sandbox_path=CANDIDATE_SANDBOX_PATH,
                    serial_sandbox_sha256=SERIAL_SANDBOX_SHA256,
                    expected_run=expected_run,
                    expected_common_inputs=_get_real_9faf_xml_fixture()['derived'].get('common_inputs_manifest'),
                )

            # S5: Symlink member in arm dir refused; FIFO declared mode in ZIP refused!
            sym_dir = root / 'sym_dir'
            sym_dir.mkdir(mode=0o700)
            (sym_dir / 'receipt.json').write_bytes(b'{}')
            (sym_dir / 'root.xml').write_bytes(b'<x/>')
            (sym_dir / 'dashboard.xml').write_bytes(b'<x/>')
            (sym_dir / 'report.xml').symlink_to(sym_dir / 'root.xml')
            with self.assertRaises(fanin.Refused):
                fanin.preflight_arm_artifact_dir(sym_dir, 'serial')

            fifo_zip = _zip_bytes([
                ('receipt.json', b'{}', stat.S_IFIFO | 0o600),
                ('root.xml', b'<x/>', 0o100644),
                ('dashboard.xml', b'<x/>', 0o100644),
                ('report.xml', b'<x/>', 0o100644),
            ])
            with self.assertRaises(ValueError):
                pcg._inspect_original_zip(
                    fifo_zip,
                    expected_sha256=hashlib.sha256(fifo_zip).hexdigest(),
                    expected_members=pcg.ARM_ARTIFACT_MEMBERS,
                    size_caps={'receipt.json': pcg.MAX_PHASE_B_RECEIPT_BYTES, 'root.xml': pcg.REPORT_LIMIT, 'dashboard.xml': pcg.REPORT_LIMIT, 'report.xml': pcg.REPORT_LIMIT},
                )

            # (2) G5: Last allowed inspect slot (#599) succeeds + reserved recheck (#600) succeeds (inspect_calls_total == 600)
            cid = 'e' * 64
            attempt_box = {'n': 0}

            def slot_599_runner(cmd, *, env, cwd, timeout, limit, charge_fn=None):
                attempt_box['n'] += 1
                if charge_fn:
                    charge_fn(64)
                if attempt_box['n'] < 599:
                    return 125, b'', b'not yet'
                return 0, f'{cid}|true|9100\n'.encode('ascii'), b''

            obs_599 = pcg.PhaseBObserver(
                pcg.SERIAL_ROOT_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=root,
                clock_ns=lambda: 1_000_000, inspect_runner=slot_599_runner,
            )
            with mock.patch.object(obs_599._stop_event, 'wait', return_value=False):
                d_cid, d_pid, d_att, _ = obs_599._discover_container()
            self.assertEqual((d_cid, d_pid, d_att), (cid, 9100, 599))
            recheck = obs_599._inspect_once()
            self.assertEqual(recheck, (cid, True, 9100))
            self.assertEqual(obs_599.inspect_calls, 600)
            with self.assertRaises(pcg.BudgetExceededError):
                obs_599._inspect_once()

            # (3) G5: Production INSPECT_LIMIT_B = 16,384 B combined stdout+stderr EOF at 16,383 passes vs overflow at 16,384 refuses with positive settlement
            cust = pcg.new_custody_record()
            charged = []
            rc_ok, out_ok, err_ok = pcg._run_bounded_command(
                [sys.executable, '-IB', '-c', 'import sys; sys.stdout.buffer.write(b"a"*10000); sys.stderr.buffer.write(b"b"*6383)'],
                env={'PATH': '/usr/bin:/bin'}, cwd=root, timeout=10.0, limit=pcg.INSPECT_LIMIT_B,
                custody=cust, charge_fn=charged.append,
            )
            self.assertEqual(rc_ok, 0)
            self.assertEqual(len(out_ok) + len(err_ok), 16_383)
            self.assertEqual(sum(charged), 16_383)
            self.assertFalse(pcg.custody_is_unsettled(cust))

            charged_ov = []
            rc_ov, _, err_ov = pcg._run_bounded_command(
                [sys.executable, '-IB', '-c', 'import sys; sys.stdout.buffer.write(b"a"*10000); sys.stderr.buffer.write(b"b"*6384)'],
                env={'PATH': '/usr/bin:/bin'}, cwd=root, timeout=10.0, limit=pcg.INSPECT_LIMIT_B,
                custody=cust, charge_fn=charged_ov.append,
            )
            self.assertEqual((rc_ov, err_ov), (-2, b'output_limit'))
            self.assertEqual(sum(charged_ov), pcg.INSPECT_LIMIT_B)
            self.assertFalse(pcg.custody_is_unsettled(cust))

            # (4) G5: Exact 4,422-byte db932fce ROOT_CONTROLLER argv passes & missing 4th NUL fails closed
            loaded_w, _ = pcg.authenticate_and_load_tooling(fix['git_dir'], ('core_coverage',), verify_git_head=False)
            root_jobs_9faf = [j for j in loaded_w['core_coverage'].suite_jobs(fix['git_dir']) if j[1] != '.']
            ctrl_4422 = pcg.build_expected_controller_full_cmdline(root_jobs_9faf)
            self.assertEqual(len(ctrl_4422), 4422)
            init_pid, init_start = 9200, 1000
            proc, cg_root, cg_dir = _make_fake_proc_and_cg(root / 'g5_4422', init_pid, init_start, f'/user.slice/libpod-{cid}.scope', pcg.CANDIDATE_ROOT_PROFILE)
            boot = 'trap "exit 143" TERM\nexec /measure/venv/bin/python -IB /inputs/root-controller.py controller "$@"\n'
            obs_c = pcg.PhaseBObserver(
                pcg.CANDIDATE_ROOT_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=root,
                expected_shell_prefix=pcg.build_expected_shell_prefix(boot),
                expected_full_cmdline=ctrl_4422, proc_root=proc, cgroup_root=cg_root, clock_ns=lambda: 10_000,
            )
            obs_c.budget.begin_tick()
            (proc / str(init_pid) / 'cmdline').write_bytes(ctrl_4422)
            self.assertEqual(obs_c._verify_pid1_prefix_and_state(init_pid), (True, 'ok'))

            # Missing 4th NUL in controller prefix -> refused!
            obs_bad_nul = pcg.PhaseBObserver(
                pcg.CANDIDATE_ROOT_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=root,
                expected_shell_prefix=pcg.build_expected_shell_prefix(boot),
                expected_full_cmdline=ctrl_4422, proc_root=proc, cgroup_root=cg_root, clock_ns=lambda: 10_000,
            )
            obs_bad_nul.budget.begin_tick()
            (proc / str(init_pid) / 'cmdline').write_bytes(b'/measure/venv/bin/python\x00-IB\x00/inputs/root-controller.py\x00controller_no_nul')
            ok_nul, r_nul = obs_bad_nul._verify_pid1_prefix_and_state(init_pid)
            self.assertFalse(ok_nul)
            self.assertEqual(r_nul, 'pid1_ambiguous_or_missing_nul_prefix')

            # (5) G5: Final-census overflow (cgroup.procs >= procs_max_b) refuses with positive settlement
            (cg_dir / 'cgroup.procs').write_bytes(b'1\n' * (pcg.PROCS_MAX_B_512 // 2))
            fin_state = {
                'reason': 'ok', 'observed_peaks': {'memory.peak': '100', 'pids.peak': '1', 'cpu.stat': 'usage_usec 1'},
                'memory_current_max': 0, 'pids_current_max': 0, 'last_live_ns': 5_000,
                'exit_tail_scope': 'unobserved', 'exit_tail_gap_ms': None, 'final_procs_empty': None,
            }
            self.assertFalse(obs_c.record_final_exit(cg_dir, fin_state))
            self.assertEqual(fin_state['reason'], 'file_read_limit_exceeded')
            self.assertTrue(obs_c.is_settled())

            # (6) G4: Lost post_c1_cleanup statvfs (OSError) MUST NOT report control passed=True
            ctrl_scratch = root / 'g4_ctrl'
            ctrl_scratch.mkdir(mode=0o700)
            tooling = root / 'g4_tooling'
            tooling.mkdir(mode=0o700)
            sv_pts = []
            orig_sv = pcg.sample_backing_statvfs

            def fail_post_c1_sv(path, label):
                if label == 'post_c1_cleanup':
                    raise OSError(errno.EIO, 'statvfs failed')
                return orig_sv(path, label)

            class MinStore:
                def __init__(self, sr: Path):
                    self.root = sr
                    self.runtime = sr / 'rt'
                    self.root.mkdir(mode=0o700)
                    self.runtime.mkdir(mode=0o700)
                    self.flags = ['/usr/bin/podman']
                    self.env = {}
                    self.retired = False

                def verify(self):
                    pass

                def invoke(self, *a, **k):
                    return 0, b'', b''

                def require(self, *a, **k):
                    if a[:2] == ('image', 'inspect'):
                        leaf, cfg = measure.IMAGE_PROOF['root']
                        return f'sha256:{cfg}|sha256:{leaf}|linux|amd64|7|x'.encode('ascii')
                    return b''

                def remove_container(self):
                    pass

                def run(self, *a, **k):
                    self.remove_container()
                    return 1, b'', b''

                def cleanup(self):
                    shutil.rmtree(self.runtime)
                    shutil.rmtree(self.root)
                    self.retired = True

            @contextmanager
            def min_ctx(sr):
                s = MinStore(sr)
                try:
                    yield s
                finally:
                    s.cleanup()

            class MinObs:
                def __init__(self, prof, *a, **k):
                    self._custody = pcg.new_custody_record()
                    self._thread = None
                    self._started = True
                    self._start_pending = False
                    self.dispatch_never_occurred = False
                    self.error = None
                    self.result = _valid_observer_record(prof)

                def start(self):
                    pass

                def is_alive(self):
                    return False

                def is_settled(self):
                    return True

                def stop_and_join(self, timeout=5.0):
                    pass

            class MinSB:
                PYTHON = pcg.SNAPSHOT_ROOT_IMAGE_REF
                MEASURE_USER = 1000
                ROOT_BOOTSTRAP = 'trap "exit 143" TERM\nexec /measure/venv/bin/python -IB /inputs/root-controller.py controller "$@"\n'

            with mock.patch.object(pcg, 'sample_backing_statvfs', side_effect=fail_post_c1_sv):
                c1_res = measure.run_isolated_post_measurement_control(
                    'c1', pcg.CONTROL_C1_PROFILE, MinSB, tooling, ctrl_scratch, root, sv_pts,
                    store_ctx_factory=min_ctx, observer_factory=lambda p, s, **k: MinObs(p),
                    worker_basenames=frozenset(f'test_c1_worker_{i}.py' for i in range(1, 5)),
                    cgroup_retire_fn=lambda p, **k: True,
                )
            self.assertFalse(c1_res['passed'], 'Lost post_c1_cleanup statvfs MUST prevent control passed=True')
            self.assertEqual(c1_res['cleanup_state'], 'unretired_uncertain')


class TestGate2V7Residuals(unittest.TestCase):
    """Targeted v6-RED -> v7-GREEN controls for the three remaining same-class residuals (S-P2-1, Named S5, Named S4)."""

    def test_v7_sp21_equal_wrong_common_inputs_refused_in_both_consumers(self):
        """S-P2-1: BOTH fanin.compare_arms and external readback must refuse matching wrong common input digests/names."""
        fix = _get_real_9faf_xml_fixture()
        r_xml, d_xml, rep_xml = fix['root.xml'], fix['dashboard.xml'], fix['report.xml']
        wf_bytes = b'name: phase-b-v7-sp21\n'
        wf_sha = hashlib.sha256(wf_bytes).hexdigest()
        expected_run = {
            k: v for k, v in _make_hosted(wf_sha).items()
            if k not in ('image_os', 'image_version', 'cpu_count', 'sched_affinity_count')
        }

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            def run_both(label: str, mutator, *, expect_pass: bool):
                sub = root / label
                s_dir = sub / 'serial'
                c_dir = sub / 'candidate'
                s_dir.mkdir(parents=True, mode=0o700)
                c_dir.mkdir(parents=True, mode=0o700)
                s_rec = _make_complete_arm_receipt('serial', wf_sha, r_xml, d_xml, rep_xml)
                c_rec = _make_complete_arm_receipt('candidate', wf_sha, r_xml, d_xml, rep_xml)
                if mutator is not None:
                    mutator(s_rec, c_rec)
                s_comp = s_rec['timings']['arm_comparable_ns']
                c_comp = c_rec['timings']['arm_comparable_ns']
                m_rec = {
                    'schema_version': 'phase-b-compare-v1',
                    'hosted': _make_hosted(wf_sha),
                    'serial_sandbox_sha256': SERIAL_SANDBOX_SHA256,
                    'candidate_sandbox_sha256': EXPECTED_CAND_SHA,
                    'root_controller_sha256': EXPECTED_RC_SHA,
                    'root_bootstrap_sha256': EXPECTED_RB_SHA,
                    'ast_systemd_dbus_verified': True,
                    'canonical_report_sha256': hashlib.sha256(rep_xml).hexdigest(),
                    'benchmark_parity_and_timing_verdict': {
                        'passed': True,
                        'canonical_xml_byte_identical': True,
                        'serial_arm_comparable_ns': s_comp,
                        'candidate_arm_comparable_ns': c_comp,
                        'serial_timings': dict(s_rec['timings']),
                        'candidate_timings': dict(c_rec['timings']),
                        'signed_deltas_ns': {
                            'arm_comparable_ns': c_comp - s_comp,
                            'root_only_ns': c_rec['timings']['root_only_ns'] - s_rec['timings']['root_only_ns'],
                            'dashboard_only_ns': c_rec['timings']['dashboard_only_ns'] - s_rec['timings']['dashboard_only_ns'],
                        },
                    },
                    'two_image_vfs_fit_verdict': {'passed': True, 'serial_checkpoints': 5, 'candidate_checkpoints': 9},
                    'production_transfer_verdict': {
                        'status': 'open_pending_root_transfer_disposition',
                        'material_differences_carried': list(pcg.REQUIRED_TRANSFER_DIFFERENCES),
                        'production_saving_attributed': False,
                    },
                    'current_qualified_production_saving_seconds': None,
                }
                for d, rec in ((s_dir, s_rec), (c_dir, c_rec)):
                    (d / 'receipt.json').write_bytes(measure.json_bytes(rec) + b'\n')
                    (d / 'root.xml').write_bytes(r_xml)
                    (d / 'dashboard.xml').write_bytes(d_xml)
                    (d / 'report.xml').write_bytes(rep_xml)
                sz = _zip_bytes([
                    ('receipt.json', measure.json_bytes(s_rec) + b'\n', 0o100644),
                    ('root.xml', r_xml, 0o100644),
                    ('dashboard.xml', d_xml, 0o100644),
                    ('report.xml', rep_xml, 0o100644),
                ])
                cz = _zip_bytes([
                    ('receipt.json', measure.json_bytes(c_rec) + b'\n', 0o100644),
                    ('root.xml', r_xml, 0o100644),
                    ('dashboard.xml', d_xml, 0o100644),
                    ('report.xml', rep_xml, 0o100644),
                ])
                mz = _zip_bytes([('compare-receipt.json', measure.json_bytes(m_rec) + b'\n', 0o100644)])
                if expect_pass:
                    cmp_res = fanin.compare_arms(
                        serial_dir=s_dir, candidate_dir=c_dir,
                        candidate_sandbox_path=CANDIDATE_SANDBOX_PATH,
                        serial_sandbox_sha256=SERIAL_SANDBOX_SHA256,
                        expected_run=expected_run,
                        canonicalizer=fix['canonicalizer'],
                    )
                    self.assertTrue(cmp_res['benchmark_parity_and_timing_verdict']['passed'])
                    ext_res = pcg.verify_phase_b_external_readback(
                        serial_zip_bytes=sz, candidate_zip_bytes=cz, compare_zip_bytes=mz,
                        serial_zip_sha256=hashlib.sha256(sz).hexdigest(),
                        candidate_zip_sha256=hashlib.sha256(cz).hexdigest(),
                        compare_zip_sha256=hashlib.sha256(mz).hexdigest(),
                        run_id='50001', run_attempt='1', head_sha='f' * 40,
                        workflow_path=pcg.PUBLIC_WORKFLOW_PATH,
                        workflow_bytes_at_head=wf_bytes, expected_workflow_sha256=wf_sha,
                        git_dir=fix['git_dir'],
                    )
                    self.assertTrue(ext_res['verified'])
                else:
                    with self.assertRaises(fanin.Refused, msg=f'compare_arms must refuse {label}'):
                        fanin.compare_arms(
                            serial_dir=s_dir, candidate_dir=c_dir,
                            candidate_sandbox_path=CANDIDATE_SANDBOX_PATH,
                            serial_sandbox_sha256=SERIAL_SANDBOX_SHA256,
                            expected_run=expected_run,
                            canonicalizer=fix['canonicalizer'],
                        )
                    with self.assertRaises(ValueError, msg=f'external_readback must refuse {label}'):
                        pcg.verify_phase_b_external_readback(
                            serial_zip_bytes=sz, candidate_zip_bytes=cz, compare_zip_bytes=mz,
                            serial_zip_sha256=hashlib.sha256(sz).hexdigest(),
                            candidate_zip_sha256=hashlib.sha256(cz).hexdigest(),
                            compare_zip_sha256=hashlib.sha256(mz).hexdigest(),
                            run_id='50001', run_attempt='1', head_sha='f' * 40,
                            workflow_path=pcg.PUBLIC_WORKFLOW_PATH,
                            workflow_bytes_at_head=wf_bytes, expected_workflow_sha256=wf_sha,
                            git_dir=fix['git_dir'],
                        )

            # 1. Healthy positive with authenticated db932fce 5-file common inputs + pinned 6th controller
            run_both('healthy_positive', None, expect_pass=True)

            # 2. Equal wrong common input digest (own.ini altered identically in both arms; all other evidence valid)
            def mutate_equal_wrong_digest(s_rec, c_rec):
                for rec in (s_rec, c_rec):
                    rec['inputs_manifest']['own.ini'] = '9' * 64
                    rec['inputs_sha256'] = hashlib.sha256(measure.json_bytes(rec['inputs_manifest'])).hexdigest()

            run_both('equal_wrong_own_ini_digest', mutate_equal_wrong_digest, expect_pass=False)

            # 3. Equal wrong common wheel filename in both arms (shape/count/equality valid, name unauthenticated)
            def mutate_equal_wrong_wheel_name(s_rec, c_rec):
                for rec in (s_rec, c_rec):
                    whl_key = next(k for k in rec['inputs_manifest'] if k.endswith('.whl'))
                    whl_val = rec['inputs_manifest'].pop(whl_key)
                    rec['inputs_manifest']['coverage-0.0.0-spoof.whl'] = whl_val
                    rec['inputs_sha256'] = hashlib.sha256(measure.json_bytes(rec['inputs_manifest'])).hexdigest()

            run_both('equal_wrong_wheel_name', mutate_equal_wrong_wheel_name, expect_pass=False)

    def test_v7_named_s5_zip_orig_filename_normalization_refused(self):
        """Named S5: _inspect_original_zip must reject NUL-normalized orig_filename while accepting clean original names."""
        caps = {
            'receipt.json': pcg.MAX_PHASE_B_RECEIPT_BYTES,
            'root.xml': pcg.REPORT_LIMIT,
            'dashboard.xml': pcg.REPORT_LIMIT,
            'report.xml': pcg.REPORT_LIMIT,
        }
        # 1. Healthy original-name control
        healthy_zip = _zip_bytes([
            ('receipt.json', b'{"ok":true}', 0o100644),
            ('root.xml', b'<r/>', 0o100644),
            ('dashboard.xml', b'<d/>', 0o100644),
            ('report.xml', b'<c/>', 0o100644),
        ])
        members = pcg._inspect_original_zip(
            healthy_zip,
            expected_sha256=hashlib.sha256(healthy_zip).hexdigest(),
            expected_members=pcg.ARM_ARTIFACT_MEMBERS,
            size_caps=caps,
        )
        self.assertEqual(set(members.keys()), set(pcg.ARM_ARTIFACT_MEMBERS))
        self.assertEqual(members['receipt.json'], b'{"ok":true}')

        # 2. Central-dir + local-header raw name containing NUL ('receipt.json\x00' normalizes to 'receipt.json')
        placeholder_zip = _zip_bytes([
            ('receipt.jsonX', b'{"ok":true}', 0o100644),
            ('root.xml', b'<r/>', 0o100644),
            ('dashboard.xml', b'<d/>', 0o100644),
            ('report.xml', b'<c/>', 0o100644),
        ])
        nul_zip = placeholder_zip.replace(b'receipt.jsonX', b'receipt.json\x00')
        with zipfile.ZipFile(io.BytesIO(nul_zip)) as zf:
            rec_info = next(i for i in zf.infolist() if i.filename == 'receipt.json')
            self.assertEqual(rec_info.filename, 'receipt.json')
            self.assertEqual(rec_info.orig_filename, 'receipt.json\x00')
        with self.assertRaises(ValueError, msg='_inspect_original_zip must reject normalized orig_filename'):
            pcg._inspect_original_zip(
                nul_zip,
                expected_sha256=hashlib.sha256(nul_zip).hexdigest(),
                expected_members=pcg.ARM_ARTIFACT_MEMBERS,
                size_caps=caps,
            )

    def test_v7_named_s4_atomic_complete_set_exposure_and_compound_cleanup_failure(self):
        """Named S4: private complete staging through atomic exposure never leaks partial files even if cleanup fails."""
        xml_files = {
            'root.xml': b'OC-COVERAGE-XML\n<coverage id="r"/>',
            'dashboard.xml': b'OC-COVERAGE-XML\n<coverage id="d"/>',
            'report.xml': b'<?xml version="1.0"?><coverage/>',
        }
        orig_unlink = os.unlink
        orig_rmtree = shutil.rmtree

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            scratch = root / 'scratch'
            scratch.mkdir(mode=0o700)

            # 1. Healthy atomic exposure into pre-created empty 0700 out_dir (exact workflow mkdir -m 0700 shape)
            ok_out = root / 'arm-out-ok'
            ok_out.mkdir(mode=0o700)
            ok_rec = {'schema_version': 'phase-b-arm-v1', 'passed': False, 'reports': {}}
            measure.publish_complete_success_set(ok_out, scratch, xml_files, ok_rec)
            self.assertTrue(ok_rec['passed'])
            self.assertEqual(
                sorted(p.name for p in ok_out.iterdir()),
                ['dashboard.xml', 'receipt.json', 'report.xml', 'root.xml'],
            )
            self.assertEqual([p.name for p in root.iterdir() if p.name.startswith('.publish-stage-')], [])

            # 2. Compound failure: write_public_safe_receipt fails AND os.unlink / shutil.rmtree fail!
            fail_out = root / 'arm-out-fail'
            fail_out.mkdir(mode=0o700)
            fail_rec = {'schema_version': 'phase-b-arm-v1', 'passed': False, 'reports': {}}
            try:
                with mock.patch.object(measure, 'write_public_safe_receipt', side_effect=OSError(errno.EIO, 'receipt write failed')), \
                     mock.patch.object(os, 'unlink', side_effect=PermissionError('unlink denied')), \
                     mock.patch.object(shutil, 'rmtree', side_effect=PermissionError('rmtree denied')):
                    with self.assertRaises(OSError) as ctx:
                        measure.publish_complete_success_set(fail_out, scratch, xml_files, fail_rec)
                # Upload-visible arm-out MUST remain completely empty (ZERO partial XML files exposed!)
                self.assertEqual(
                    sorted(p.name for p in fail_out.iterdir()),
                    [],
                    'Upload-visible out_dir must contain ZERO partial files after compound publish+cleanup failure',
                )
                self.assertFalse(fail_rec['passed'])
                self.assertEqual(fail_rec['reports'], {})
                notes = getattr(ctx.exception, '__notes__', [])
                self.assertTrue(
                    any('stage cleanup failed' in n.lower() for n in notes),
                    f'Failed stage cleanup must be recorded honestly instead of silently suppressed: {notes!r}',
                )
            finally:
                for leftover in list(root.iterdir()):
                    if leftover.name.startswith('.publish-stage-'):
                        orig_rmtree(leftover)

            # 3. End-to-end run_arm compound failure:
            #    (a) 1st receipt write fails + unlink/rmtree blocked -> refusal receipt exposed atomically ONLY (no XML!)
            #    (b) Both receipt writes fail + unlink/rmtree blocked -> upload-visible out_dir stays COMPLETELY EMPTY!
            fix = _get_real_9faf_xml_fixture()
            wf_sha = '3' * 64

            def run_compound_arm(label: str, *, fail_refusal_too: bool):
                sub = root / label
                sub.mkdir(mode=0o700)
                arm_scratch = sub / 'scratch'
                arm_out = sub / 'arm-out'
                arm_scratch.mkdir(mode=0o700)
                arm_out.mkdir(mode=0o700)
                orig_write_rec = measure.write_public_safe_receipt
                calls = {'n': 0}

                def flaky_receipt(odir, payload):
                    calls['n'] += 1
                    if calls['n'] == 1 or fail_refusal_too:
                        raise OSError(errno.EIO, 'simulated I/O failure')
                    return orig_write_rec(odir, payload)

                class CleanStore:
                    def __init__(self, sr: Path):
                        self.root = sr
                        self.runtime = sr / 'rt'
                        self.root.mkdir(mode=0o700)
                        self.runtime.mkdir(mode=0o700)
                        (self.runtime / 'xdg').mkdir(mode=0o700)
                        conf = self.root / 'containers.conf'
                        conf.write_text(pcg.EXPECTED_CONTAINERS_CONF, encoding='ascii')
                        stor = self.root / 'storage.conf'
                        stor.write_text('[storage]\ndriver="vfs"\n', encoding='ascii')
                        self.flags = [pcg.PODMAN, '--root', str(self.root), '--runroot', str(self.runtime), '--tmpdir', str(self.runtime), '--storage-driver=vfs', '--events-backend=file']
                        self.env = {k: 'v' for k in pcg.EXPECTED_STORE_ENV_KEYS}
                        self.env['CONTAINERS_CONF'] = str(conf)
                        self.env['CONTAINERS_STORAGE_CONF'] = str(stor)
                        self.env['DBUS_SESSION_BUS_ADDRESS'] = 'unix:path=/run/user/1000/bus'
                        self.env['PATH'] = '/usr/bin:/bin'
                        self.env['LANG'] = 'C'
                        self.env['XDG_CONFIG_HOME'] = str(self.runtime / 'cfg')
                        self.env['XDG_RUNTIME_DIR'] = str(self.runtime / 'xdg')
                        self.retired = False

                    def verify(self):
                        pass

                    def invoke(self, *a, **k):
                        return 0, b'', b''

                    def require(self, *a, **k):
                        if a[:2] == ('image', 'inspect'):
                            role = 'dashboard' if pcg.SNAPSHOT_OWN_IMAGE_REF in a else 'root'
                            leaf, cfg = measure.IMAGE_PROOF[role]
                            return f'sha256:{cfg}|sha256:{leaf}|linux|amd64|7|x'.encode('ascii')
                        if a[:2] == ('ps', '--all'):
                            return b''
                        if a[:2] == ('images', '--all'):
                            return f'sha256:{pcg.SNAPSHOT_ROOT_IMAGE_CONFIG}\nsha256:{pcg.SNAPSHOT_OWN_IMAGE_CONFIG}\n'.encode('ascii')
                        return b''

                    def remove_container(self):
                        pass

                    def run(self, *a, **k):
                        self.remove_container()
                        return 0, xml_files['root.xml'], b''

                    def cleanup(self):
                        orig_rmtree(self.runtime)
                        orig_rmtree(self.root)
                        self.retired = True

                @contextmanager
                def clean_store_ctx(sr):
                    s = CleanStore(sr)
                    try:
                        yield s
                    finally:
                        s.cleanup()

                class CleanSlot:
                    def __init__(self, sd: Path):
                        self.p = sd / 'copy-slot'

                    def __enter__(self):
                        return self

                    def __exit__(self, *a):
                        pass

                    def stage(self):
                        self.p.mkdir(mode=0o700, exist_ok=True)
                        (self.p / 'ok.py').write_bytes(b'x = 1\n')
                        return self.p

                    def recheck(self):
                        pass

                    def present(self):
                        return self.p.exists()

                    def retire(self):
                        if self.p.exists():
                            orig_rmtree(self.p)

                class CleanObs:
                    def __init__(self, prof):
                        self._custody = pcg.new_custody_record()
                        self._thread = None
                        self._started = True
                        self._start_pending = False
                        self.dispatch_never_occurred = False
                        self.error = None
                        self.result = _valid_observer_record(prof)

                    def start(self):
                        pass

                    def is_alive(self):
                        return False

                    def is_settled(self):
                        return True

                    def stop_and_join(self, timeout=5.0):
                        pass

                def fail_publish_unlink(path, *a, **k):
                    p_str = str(path)
                    if 'arm-out' in p_str or '.publish-stage-' in p_str or '.refusal-stage-' in p_str:
                        raise PermissionError('publish/output cleanup blocked')
                    return orig_unlink(path, *a, **k)

                def fail_publish_rmtree(path, *a, **k):
                    p_str = str(path)
                    if 'arm-out' in p_str or '.publish-stage-' in p_str or '.refusal-stage-' in p_str:
                        raise PermissionError('publish/output rmtree blocked')
                    return orig_rmtree(path, *a, **k)

                try:
                    with mock.patch.object(pcg, 'configure_systemd_cgroup_store', return_value={'cgroup_manager': 'systemd'}), \
                         mock.patch.object(measure, 'write_public_safe_receipt', side_effect=flaky_receipt), \
                         mock.patch.object(os, 'unlink', side_effect=fail_publish_unlink), \
                         mock.patch.object(shutil, 'rmtree', side_effect=fail_publish_rmtree):
                        with self.assertRaises(OSError) as arm_ctx:
                            measure.run_arm(
                                'serial',
                                git_dir=fix['git_dir'],
                                scratch_dir=arm_scratch,
                                out_dir=arm_out,
                                workflow_sha256=wf_sha,
                                hosted_override=_make_hosted(wf_sha),
                                store_ctx_factory=clean_store_ctx,
                                observer_factory=lambda prof, st, **kw: CleanObs(prof),
                                tooling_builder=lambda sd, sb: sd / 'tooling',
                                jobs_provider=lambda gd: ([('tests', 'tests', 't_a.py')], [('tools/dashboard/tests', '.', 'test_d.py')]),
                                report_merger=lambda r, o: xml_files['report.xml'],
                                checkout_verifier=lambda gd: None,
                                source_copy_slot_factory=lambda gd, sd: CleanSlot(sd),
                                cgroup_retire_fn=lambda p, **k: True,
                            )
                    visible = sorted(p.name for p in arm_out.iterdir())
                    return visible, arm_out, arm_ctx.exception
                finally:
                    for leftover in list(sub.iterdir()):
                        if leftover.name.startswith(('.publish-stage-', '.refusal-stage-')):
                            orig_rmtree(leftover)

            visible_refusal, ref_out, _ = run_compound_arm('compound_refusal_ok', fail_refusal_too=False)
            self.assertEqual(
                visible_refusal,
                ['receipt.json'],
                f'Upload-visible out_dir must expose ONLY complete sanitized refusal receipt (never partial XML): {visible_refusal}',
            )
            ref_payload = json.loads((ref_out / 'receipt.json').read_text(encoding='ascii'))
            self.assertFalse(ref_payload['passed'])
            self.assertEqual(ref_payload['refusal_reason'], 'receipt_write_failed')
            self.assertEqual(ref_payload['reports'], {})

            visible_empty, _, exc_both = run_compound_arm('compound_both_fail', fail_refusal_too=True)
            self.assertEqual(
                visible_empty,
                [],
                f'Upload-visible out_dir must remain completely empty when both success and refusal publication fail: {visible_empty}',
            )
            both_notes = getattr(exc_both, '__notes__', [])
            self.assertTrue(
                any('refusal receipt atomic publication failed' in n.lower() for n in both_notes),
                f'Failed refusal publication must be recorded on primary exception: {both_notes!r}',
            )


class TestGate2V8RequiredAndG5Evidence(unittest.TestCase):
    """Targeted v7-RED -> v8-GREEN controls for S3, G3, G4 plus binding A6:151 G5 evidence assertions."""

    def test_v8_s3_shared_independent_receipt_acceptance_and_bounded_four_worker_witness(self):
        """S3 (v7-RED -> v8-GREEN): complete shared reader acceptance + producer bounded 4-worker witness."""
        import copy

        fix = _get_real_9faf_xml_fixture()
        r_xml, d_xml, rep_xml = fix['root.xml'], fix['dashboard.xml'], fix['report.xml']
        wf_bytes = OFFLINE_WORKFLOW_PATH.read_bytes()
        wf_sha = hashlib.sha256(wf_bytes).hexdigest()
        expected_run = {
            k: v for k, v in _make_hosted(wf_sha).items()
            if k not in ('image_os', 'image_version', 'cpu_count', 'sched_affinity_count')
        }
        base_s = _make_complete_arm_receipt('serial', wf_sha, r_xml, d_xml, rep_xml)
        base_c = _make_complete_arm_receipt('candidate', wf_sha, r_xml, d_xml, rep_xml)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve(strict=True)

            def check_both(label: str, s_rec: dict, c_rec: dict, *, expect_pass: bool):
                sub = root / label
                s_dir = sub / 'serial'
                c_dir = sub / 'candidate'
                s_dir.mkdir(parents=True, mode=0o700)
                c_dir.mkdir(parents=True, mode=0o700)
                for d, rec in ((s_dir, s_rec), (c_dir, c_rec)):
                    (d / 'receipt.json').write_bytes(measure.json_bytes(rec) + b'\n')
                    (d / 'root.xml').write_bytes(r_xml)
                    (d / 'dashboard.xml').write_bytes(d_xml)
                    (d / 'report.xml').write_bytes(rep_xml)
                s_comp = s_rec['timings']['arm_comparable_ns']
                c_comp = c_rec['timings']['arm_comparable_ns']
                m_rec = {
                    'schema_version': 'phase-b-compare-v1',
                    'hosted': _make_hosted(wf_sha),
                    'serial_sandbox_sha256': SERIAL_SANDBOX_SHA256,
                    'candidate_sandbox_sha256': EXPECTED_CAND_SHA,
                    'root_controller_sha256': EXPECTED_RC_SHA,
                    'root_bootstrap_sha256': EXPECTED_RB_SHA,
                    'ast_systemd_dbus_verified': True,
                    'canonical_report_sha256': hashlib.sha256(rep_xml).hexdigest(),
                    'benchmark_parity_and_timing_verdict': {
                        'passed': True,
                        'canonical_xml_byte_identical': True,
                        'serial_arm_comparable_ns': s_comp,
                        'candidate_arm_comparable_ns': c_comp,
                        'serial_timings': dict(s_rec['timings']),
                        'candidate_timings': dict(c_rec['timings']),
                        'signed_deltas_ns': {
                            'arm_comparable_ns': c_comp - s_comp,
                            'root_only_ns': c_rec['timings']['root_only_ns'] - s_rec['timings']['root_only_ns'],
                            'dashboard_only_ns': c_rec['timings']['dashboard_only_ns'] - s_rec['timings']['dashboard_only_ns'],
                        },
                    },
                    'two_image_vfs_fit_verdict': {'passed': True, 'serial_checkpoints': 5, 'candidate_checkpoints': 9},
                    'production_transfer_verdict': {
                        'status': 'open_pending_root_transfer_disposition',
                        'material_differences_carried': list(pcg.REQUIRED_TRANSFER_DIFFERENCES),
                        'production_saving_attributed': False,
                    },
                    'current_qualified_production_saving_seconds': None,
                }
                sz = _zip_bytes([
                    ('receipt.json', measure.json_bytes(s_rec) + b'\n', 0o100644),
                    ('root.xml', r_xml, 0o100644), ('dashboard.xml', d_xml, 0o100644), ('report.xml', rep_xml, 0o100644),
                ])
                cz = _zip_bytes([
                    ('receipt.json', measure.json_bytes(c_rec) + b'\n', 0o100644),
                    ('root.xml', r_xml, 0o100644), ('dashboard.xml', d_xml, 0o100644), ('report.xml', rep_xml, 0o100644),
                ])
                mz = _zip_bytes([('compare-receipt.json', measure.json_bytes(m_rec) + b'\n', 0o100644)])
                if expect_pass:
                    res = fanin.compare_arms(
                        serial_dir=s_dir, candidate_dir=c_dir,
                        candidate_sandbox_path=CANDIDATE_SANDBOX_PATH,
                        serial_sandbox_sha256=SERIAL_SANDBOX_SHA256,
                        expected_run=expected_run, canonicalizer=fix['canonicalizer'],
                    )
                    self.assertTrue(res['benchmark_parity_and_timing_verdict']['passed'])
                    ext = pcg.verify_phase_b_external_readback(
                        serial_zip_bytes=sz, candidate_zip_bytes=cz, compare_zip_bytes=mz,
                        serial_zip_sha256=hashlib.sha256(sz).hexdigest(),
                        candidate_zip_sha256=hashlib.sha256(cz).hexdigest(),
                        compare_zip_sha256=hashlib.sha256(mz).hexdigest(),
                        run_id='50001', run_attempt='1', head_sha='f' * 40,
                        workflow_path=pcg.PUBLIC_WORKFLOW_PATH,
                        workflow_bytes_at_head=wf_bytes, expected_workflow_sha256=wf_sha,
                        canonicalizer=fix['canonicalizer'],
                    )
                    self.assertTrue(ext['verified'])
                else:
                    with self.assertRaises(fanin.Refused, msg=f'compare_arms must refuse S3 mutation {label}'):
                        fanin.compare_arms(
                            serial_dir=s_dir, candidate_dir=c_dir,
                            candidate_sandbox_path=CANDIDATE_SANDBOX_PATH,
                            serial_sandbox_sha256=SERIAL_SANDBOX_SHA256,
                            expected_run=expected_run, canonicalizer=fix['canonicalizer'],
                        )
                    with self.assertRaises(ValueError, msg=f'external_readback must refuse S3 mutation {label}'):
                        pcg.verify_phase_b_external_readback(
                            serial_zip_bytes=sz, candidate_zip_bytes=cz, compare_zip_bytes=mz,
                            serial_zip_sha256=hashlib.sha256(sz).hexdigest(),
                            candidate_zip_sha256=hashlib.sha256(cz).hexdigest(),
                            compare_zip_sha256=hashlib.sha256(mz).hexdigest(),
                            run_id='50001', run_attempt='1', head_sha='f' * 40,
                            workflow_path=pcg.PUBLIC_WORKFLOW_PATH,
                            workflow_bytes_at_head=wf_bytes, expected_workflow_sha256=wf_sha,
                            canonicalizer=fix['canonicalizer'],
                        )

            # 1. Healthy positive + exact legitimate through_last_live_sample_before_exit with BOTH final_procs_empty=None and True
            role_cmd_lens = fix['derived'].get('role_full_cmdline_bytes') or {}
            l_cand = role_cmd_lens.get('candidate_root', 4422)
            l_sroot = role_cmd_lens.get('serial_root', 5220)
            l_dash = role_cmd_lens.get('candidate_dashboard', 910)
            l_c1 = getattr(
                pcg, 'CONTROL_C1_FULL_CMDLINE_B',
                len(pcg.build_expected_controller_full_cmdline(tuple(sorted(('tests', 'tests', n) for n in pcg.CONTROL_C1_WORKERS)))),
            )
            l_c2 = getattr(
                pcg, 'CONTROL_C2_FULL_CMDLINE_B',
                len(pcg.build_expected_controller_full_cmdline(tuple(sorted(('tests', 'tests', n) for n in pcg.CONTROL_C2_WORKERS)))),
            )
            startup_fixed_b = getattr(pcg, 'MIN_STARTUP_FIXED_B', 120)
            s_other_max_b = getattr(pcg, 'STARTUP_OTHER_MAX_STRICT_EOF_B', 29_939)
            final_eof_slots = getattr(pcg, 'FINAL_STRICT_EOF_SLOTS', 6)
            min_stat_b = getattr(pcg, 'MIN_PROC_STAT_B', 41)
            min_metrics_b = getattr(pcg, 'MIN_METRICS_5_B', 16)
            worker_fixed_b = getattr(pcg, 'WORKER_ARGV_FIXED_B', 111)
            ell_ctrl = getattr(pcg, 'MIN_CONTROLLER_TICK_B', 125)
            init_procs_b = getattr(pcg, 'MIN_INIT_PROCS_B', 1)
            serial_pref_b = fix['derived'].get('serial_shell_prefix_bytes', 128)
            ell_serial = init_procs_b + min_stat_b + serial_pref_b + min_metrics_b  # 186 B

            def _smin(obs_rec: dict, prof, cmd_len: int) -> int:
                return (
                    cmd_len + startup_fixed_b
                    + len(obs_rec['container_cgroup'].encode('ascii'))
                    + len(prof.cpu_max) + len(prof.memory_max) + len(prof.pids_max)
                )

            def _fmin(obs_rec: dict) -> int:
                if obs_rec['exit_tail_scope'] != 'post_exit_before_cgroup_teardown':
                    return 0
                pk = obs_rec['observed_peaks']
                return max(min_metrics_b, len(pk['memory.peak']) + len(pk['pids.peak']) + len(pk['cpu.stat']) + 2)

            def _wfloor(nlens: list[int], orphan_n: int = 0) -> int:
                k = len(nlens) + orphan_n
                return ell_ctrl + 2 * k + k * min_stat_b + sum(worker_fixed_b + n for n in nlens) + orphan_n * (len(pcg.C2_ORPHAN_MARKER) + 1)

            cand_obs0 = base_c['launches']['root']
            sroot_obs0 = base_s['launches']['root']
            dash_obs0 = base_c['launches']['dashboard']
            c1_obs0 = base_c['controls']['c1']['observer']
            c2_obs0 = base_c['controls']['c2']['observer']

            s_min_cand = _smin(cand_obs0, pcg.CANDIDATE_ROOT_PROFILE, l_cand)
            s_min_sroot = _smin(sroot_obs0, pcg.SERIAL_ROOT_PROFILE, l_sroot)
            s_min_dash = _smin(dash_obs0, pcg.CANDIDATE_DASHBOARD_PROFILE, l_dash)
            s_min_c1 = _smin(c1_obs0, pcg.CONTROL_C1_PROFILE, l_c1)
            s_min_c2 = _smin(c2_obs0, pcg.CONTROL_C2_PROFILE, l_c2)
            f_min_cand = _fmin(cand_obs0)
            f_min_sroot = _fmin(sroot_obs0)
            f_min_dash = _fmin(dash_obs0)
            f_min_c1 = _fmin(c1_obs0)
            f_min_c2 = _fmin(c2_obs0)

            allowed_par_names = fix['derived']['root_worker_basenames'] - {pcg.GOOGLE_SERIAL_BASENAME}
            allowed_par_lens = [len(w.encode('utf-8')) for w in allowed_par_names]
            rem_par_lens = sorted(len(w.encode('utf-8')) for w in (allowed_par_names - set(cand_obs0['four_workers_names'])))
            q_cand_four = _wfloor([len(w.encode('utf-8')) for w in cand_obs0['four_workers_names']])
            w_cand_four = q_cand_four - ell_ctrl
            q_cand_par = _wfloor([min(allowed_par_lens)])
            q_google = _wfloor([len(pcg.GOOGLE_SERIAL_BASENAME.encode('utf-8'))])  # 304 B
            w_google = q_google - ell_ctrl
            q_cand_other = q_cand_par + q_google + ell_ctrl
            extra1_b = min_stat_b + worker_fixed_b + rem_par_lens[0] + 2
            cand_seen6_min_other = 3 * ell_ctrl + w_google + extra1_b
            # Trace-derived seen=14, A=5, F=L: each non-init extra worker adds >=2 B in cgroup.procs (sep+PID) beyond live init_pid in ell_ctrl.
            extra9_lens = rem_par_lens[:9]
            extra9_items = [min_stat_b + worker_fixed_b + n + 2 for n in extra9_lens]
            extra9_total_with_sep = sum(extra9_items)
            extra9_rem6_with_sep = sum(extra9_items[:6])
            cand_seen14_min_other = 4 * ell_ctrl + min(
                w_google + extra9_total_with_sep,
                w_cand_four + extra9_total_with_sep,
                w_cand_four + w_google + extra9_rem6_with_sep,
            )
            # Independent trace-derived seen=8, A=3, F=L: e=3 extras across m=1 pre-F slot.
            extra3_items = [min_stat_b + worker_fixed_b + n + 2 for n in rem_par_lens[:3]]
            extra3_total_with_sep = sum(extra3_items)
            cand_seen8_min_other = 2 * ell_ctrl + min(
                w_google + extra3_total_with_sep,
                w_cand_four + extra3_total_with_sep,
                w_cand_four + w_google,
            )
            # Legitimate L > F (y_max=1, K=4) packing: seen=14, A=5, L-F=250ms, using 4 shortest four_names so H absorbs top4 extras.
            shortest_par_names = sorted(allowed_par_names, key=lambda w: (len(w.encode('utf-8')), w))
            short_four_names = shortest_par_names[:4]
            w_short_four = _wfloor([len(w.encode('utf-8')) for w in short_four_names]) - ell_ctrl
            short_rem9 = sorted(len(w.encode('utf-8')) for w in (allowed_par_names - set(short_four_names)))[:9]
            short_items9 = [min_stat_b + worker_fixed_b + n + 2 for n in short_rem9]
            short_seen14_L_gt_F_min_other = 4 * ell_ctrl + min(
                w_google + sum(short_items9),
                w_short_four + sum(short_items9),
                w_short_four + w_google + sum(short_items9[:5]),
            )
            q_c1_four = _wfloor([19] * 4)  # 817 B exact (live init_pid + 4 workers = 9 B cgroup.procs)
            q_c1_other = _wfloor([19]) + ell_ctrl + ell_ctrl
            q_c2_peak2 = _wfloor([19, 19])  # 471 B
            q_c2_other = _wfloor([], orphan_n=1) + q_google + ell_ctrl
            q_c2_w1 = _wfloor([19])  # 298 B
            q_c2_orp = _wfloor([], orphan_n=1)  # 187 B
            v_cand = pcg.CANDIDATE_ROOT_PROFILE.total_cap_b - pcg.STARTUP_TOTAL_B - pcg.CANDIDATE_ROOT_PROFILE.final_reserve_b
            f_max_cand = pcg.CANDIDATE_ROOT_PROFILE.final_reserve_b - final_eof_slots
            s_max_cand = l_cand + s_other_max_b
            tick_eof_512 = getattr(pcg, 'TICK_SUCCESS_MAX_512_B', 380_601)
            tick_eof_512_r0 = tick_eof_512 - (pcg.PROCS_MAX_B_512 - 1)  # 372,410 B (no Pass-2 procs when N==A, R==0, K==512)
            tick_eof_256 = getattr(pcg, 'TICK_SUCCESS_MAX_256_B', 176_185)
            tick_eof_256_r0 = tick_eof_256 - (pcg.PROCS_MAX_B_256 - 1)  # 172,090 B (no Pass-2 procs when N==A, R==0, K==256)
            tick_eof_256_r0_k2 = (pcg.PROCS_MAX_B_256 - 1) + 3 * (pcg.STAT_MAX_B - 1) + pcg.INIT_PREFIX_MAX_B + (pcg.CGROUP_METRICS_MAX_B - 5)  # 10,103 B
            # Disjoint witness additions for baseline records (memory_current_max='524288' -> +5 B; live init_pid already priced in ell_ctrl/ell_serial)
            base_mem_extra = len(str(cand_obs0['memory_current_max'])) - 1  # 5 B
            base_last_live_extra = f_min_cand - min_metrics_b  # 24 - 16 = 8 B for default peaks
            serial_k2_non_init_b = 2 + min_stat_b  # 43 B beyond ell_serial=186 -> 186 + 43 = 229 B
            recensus_p1_b = getattr(pcg, 'RECENSUS_EXTRA_PASS1_MIN_B', 44)
            partial_retry_b = init_procs_b + min_stat_b + recensus_p1_b  # 86 B (44 B Pass-1 + 42 B Pass-2 init)
            if role_cmd_lens:
                self.assertEqual(role_cmd_lens['candidate_root'], 4422)
                self.assertGreater(role_cmd_lens['serial_root'], role_cmd_lens['candidate_root'])
                self.assertEqual(role_cmd_lens['serial_dashboard'], role_cmd_lens['candidate_dashboard'])
                self.assertEqual(role_cmd_lens['control_c1'], l_c1)
                self.assertEqual(role_cmd_lens['control_c2'], l_c2)
                self.assertEqual(q_c1_four, 817)

            check_both('healthy_baseline', copy.deepcopy(base_s), copy.deepcopy(base_c), expect_pass=True)
            for tag, fpe in (('tail_empty_none', None), ('tail_empty_true', True)):
                ts, tc = copy.deepcopy(base_s), copy.deepcopy(base_c)
                tc['launches']['root'].update({
                    'exit_tail_scope': 'through_last_live_sample_before_exit',
                    'last_live_ns': 3_000_000_000,
                    'container_exit_ns': 4_000_000_000,
                    'exit_tail_gap_ms': 1000.0,
                    'final_procs_empty': fpe,
                })
                tc['timings']['root_measure_ns'] = 5_000_000_000
                _recompute_arm_timings(tc)
                check_both(tag, ts, tc, expect_pass=True)

            # Coherent default discovery attempt/elapsed boundaries (150 attempts @ 15000ms + 2 attempts @ 99.999ms rounding tolerance)
            for tag, att, dms, r_meas, t_shift in (
                ('disc_coherent_150_15s', 150, 15000.0, 20_000_000_000, 15_000_000_000),
                ('disc_coherent_2_round', 2, 99.999, 5_000_000_000, 0),
            ):
                ds, dc = copy.deepcopy(base_s), copy.deepcopy(base_c)
                dc_r = dc['launches']['root']
                dc_r.update({
                    'discovery_attempts': att,
                    'inspect_calls_total': att + 1,
                    'discovery_ms': dms,
                    'discovery_bytes_read': (att + 1) * (pcg.INSPECT_LIMIT_B - 1),
                })
                if t_shift:
                    for tk in ('four_workers_first_seen_ns', 'last_parallel_worker_seen_ns', 'google_serial_first_seen_ns', 'last_live_ns', 'container_exit_ns'):
                        dc_r[tk] += t_shift
                dc['timings']['root_measure_ns'] = r_meas
                _recompute_arm_timings(dc)
                check_both(tag, ds, dc, expect_pass=True)

            # Valid S3 coincidences, partial-tick (live_ticks > accepted_live_ticks with coherent >=250ms/partial tail), C2 observed-name positives, and strong byte-pool positives
            valid_v13_cases = [
                ('cand_coincident_2_acc_3_live_seen5', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                    'container_exit_ns': 1_550_000_000,
                    'accepted_live_ticks': 2, 'live_ticks': 3, 'active_parallel_peak': 4, 'seen_worker_count': 5,
                })),
                ('cand_coincident_3_acc_seen6_valid', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                    'container_exit_ns': 1_350_000_000,
                    'accepted_live_ticks': 3, 'live_ticks': 3, 'active_parallel_peak': 4, 'seen_worker_count': 6,
                })),
                ('cand_distinct_tail_4_acc_5_live_seen6_valid', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_600_000_000,
                    'container_exit_ns': 1_850_000_000,
                    'accepted_live_ticks': 4, 'live_ticks': 5, 'active_parallel_peak': 4, 'seen_worker_count': 6,
                })),
                ('c1_coincident_1_acc_2_live', lambda s, c: c['controls']['c1']['observer'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_250_000_000,
                    'accepted_live_ticks': 1, 'live_ticks': 2,
                })),
                ('c2_coincident_3_L_lt_O_peak2_seen3', lambda s, c: c['controls']['c2']['observer'].update({
                    'last_parallel_worker_seen_ns': 1_000_000_000, 'orphan_last_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 2_300_000_000, 'last_live_ns': 2_300_000_000,
                    'container_exit_ns': 2_550_000_000,
                    'accepted_live_ticks': 3, 'live_ticks': 4, 'active_parallel_peak': 2, 'seen_worker_count': 3,
                })),
                ('c2_L_lt_O_peak1_seen3_acc4_valid', lambda s, c: c['controls']['c2']['observer'].update({
                    'last_parallel_worker_seen_ns': 1_000_000_000, 'orphan_last_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 2_300_000_000, 'last_live_ns': 2_300_000_000,
                    'container_exit_ns': 2_350_000_000,
                    'accepted_live_ticks': 4, 'live_ticks': 4, 'active_parallel_peak': 1, 'seen_worker_count': 3,
                    'max_pids_seen': 2, 'pids_current_max': 2,
                })),
                ('c2_L_lt_O_peak1_seen2_acc3_valid', lambda s, c: c['controls']['c2']['observer'].update({
                    'last_parallel_worker_seen_ns': 1_000_000_000, 'orphan_last_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 2_300_000_000, 'last_live_ns': 2_300_000_000,
                    'container_exit_ns': 2_350_000_000,
                    'accepted_live_ticks': 3, 'live_ticks': 3, 'active_parallel_peak': 1, 'seen_worker_count': 2,
                    'max_pids_seen': 2, 'pids_current_max': 2,
                })),
                ('c2_O_eq_L_peak1_seen3_acc3_valid', lambda s, c: c['controls']['c2']['observer'].update({
                    'last_parallel_worker_seen_ns': 1_300_000_000, 'orphan_last_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 2_300_000_000, 'last_live_ns': 2_300_000_000,
                    'container_exit_ns': 2_350_000_000,
                    'accepted_live_ticks': 3, 'live_ticks': 3, 'active_parallel_peak': 1, 'seen_worker_count': 3,
                    'max_pids_seen': 3, 'pids_current_max': 2,
                })),
                ('c2_O_lt_L_peak1_seen3_acc4_valid', lambda s, c: c['controls']['c2']['observer'].update({
                    'orphan_last_seen_ns': 1_300_000_000, 'last_parallel_worker_seen_ns': 1_600_000_000,
                    'google_serial_first_seen_ns': 2_600_000_000, 'last_live_ns': 2_600_000_000,
                    'container_exit_ns': 2_650_000_000,
                    'accepted_live_ticks': 4, 'live_ticks': 4, 'active_parallel_peak': 1, 'seen_worker_count': 3,
                    'max_pids_seen': 2, 'pids_current_max': 2,
                })),
                # S3 cumulative worker-name + separator + first-four capacity positives
                ('bp_c2_L_lt_O_peak1_seen3_exact_min', lambda s, c: c['controls']['c2']['observer'].update({
                    'last_parallel_worker_seen_ns': 1_000_000_000, 'orphan_last_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 2_300_000_000, 'last_live_ns': 2_300_000_000,
                    'container_exit_ns': 2_350_000_000,
                    'accepted_live_ticks': 4, 'live_ticks': 4, 'active_parallel_peak': 1, 'seen_worker_count': 3,
                    'max_pids_seen': 2, 'pids_current_max': 2,
                    'observer_max_tick_bytes': 2048,
                    'observer_bytes_read': s_min_c2 + f_min_c2 + 2048 + q_c2_w1 + q_c2_w1 + q_c2_orp,
                })),
                ('bp_c2_L_lt_O_peak1_seen2_lower_counterpart_valid', lambda s, c: c['controls']['c2']['observer'].update({
                    'last_parallel_worker_seen_ns': 1_000_000_000, 'orphan_last_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 2_300_000_000, 'last_live_ns': 2_300_000_000,
                    'container_exit_ns': 2_350_000_000,
                    'accepted_live_ticks': 3, 'live_ticks': 3, 'active_parallel_peak': 1, 'seen_worker_count': 2,
                    'max_pids_seen': 2, 'pids_current_max': 2,
                    'observer_max_tick_bytes': 2048,
                    'observer_bytes_read': s_min_c2 + f_min_c2 + 2048 + q_c2_w1 + q_c2_orp,
                })),
                ('bp_cand_seen6_F_eq_L_G_eq_T_exact_min', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                    'container_exit_ns': 1_350_000_000,
                    'accepted_live_ticks': 4, 'live_ticks': 4, 'active_parallel_peak': 4, 'seen_worker_count': 6,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_cand + f_min_cand + 4096 + cand_seen6_min_other,
                })),
                ('bp_cand_seen14_F_eq_L_separator_exact_min', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                    'container_exit_ns': 1_350_000_000,
                    'accepted_live_ticks': 5, 'live_ticks': 5, 'active_parallel_peak': 4, 'seen_worker_count': 14,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_cand + f_min_cand + 4096 + cand_seen14_min_other,
                })),
                ('bp_cand_seen8_A3_F_eq_L_separator_exact_min', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                    'container_exit_ns': 1_350_000_000,
                    'accepted_live_ticks': 3, 'live_ticks': 3, 'active_parallel_peak': 4, 'seen_worker_count': 8,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_cand + f_min_cand + 4096 + cand_seen8_min_other,
                })),
                ('bp_cand_seen15_A5_L_gt_F_valid_later_slot', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_250_000_000,
                    'google_serial_first_seen_ns': 1_550_000_000, 'last_live_ns': 1_550_000_000,
                    'container_exit_ns': 1_600_000_000,
                    'accepted_live_ticks': 5, 'live_ticks': 5, 'active_parallel_peak': 4, 'seen_worker_count': 15,
                    'observer_max_tick_bytes': 4096, 'observer_bytes_read': 24000,
                })),
                ('bp_cand_seen14_A5_L_gt_F_H_absorbs_4extra_valid', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': short_four_names,
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_250_000_000,
                    'google_serial_first_seen_ns': 1_550_000_000, 'last_live_ns': 1_550_000_000,
                    'container_exit_ns': 1_600_000_000,
                    'accepted_live_ticks': 5, 'live_ticks': 5, 'active_parallel_peak': 4, 'seen_worker_count': 14,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_cand + f_min_cand + 4096 + short_seen14_L_gt_F_min_other,
                })),
                ('disc_bytes_142_exact', lambda s, c: c['launches']['root'].__setitem__('discovery_bytes_read', 142)),
                # S3 strong byte-pool positives with coherent live-init census, digit-width, loss-tail, retry, and strict-EOF headroom
                ('bp_cand_exact_min_with_final', lambda s, c: c['launches']['root'].update({
                    'observer_max_tick_bytes': q_cand_four,
                    'observer_bytes_read': s_min_cand + f_min_cand + q_cand_four + q_cand_other + base_mem_extra,
                })),
                ('bp_cand_exact_min_dir_loss_zero_final', lambda s, c: c['launches']['root'].update({
                    'exit_tail_scope': 'through_last_live_sample_before_exit',
                    'exit_tail_gap_ms': 50.0, 'final_procs_empty': None,
                    'observer_max_tick_bytes': q_cand_four,
                    'observer_bytes_read': s_min_cand + 0 + q_cand_four + q_cand_other + base_last_live_extra + base_mem_extra,
                })),
                ('bp_c1_exact_817_witness_floor', lambda s, c: c['controls']['c1']['observer'].update({
                    'observer_max_tick_bytes': q_c1_four,
                    'observer_bytes_read': s_min_c1 + f_min_c1 + q_c1_four + q_c1_other + base_mem_extra,
                })),
                ('bp_c2_exact_peak2_471_witness_floor', lambda s, c: c['controls']['c2']['observer'].update({
                    'observer_max_tick_bytes': q_c2_peak2,
                    'observer_bytes_read': s_min_c2 + f_min_c2 + q_c2_peak2 + q_c2_other + base_mem_extra,
                })),
                ('bp_serial_root_k1_exact_186_valid', lambda s, c: s['launches']['root'].update({
                    'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 5,
                    'observer_max_tick_bytes': ell_serial,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 4 * ell_serial,
                })),
                ('bp_serial_root_k2_exact_229_with_mem_digits', lambda s, c: s['launches']['root'].update({
                    'observer_max_tick_bytes': ell_serial + serial_k2_non_init_b,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + (ell_serial + serial_k2_non_init_b) + 3 * ell_serial + base_mem_extra,
                })),
                ('bp_serial_root_k2_colocated_in_H_234', lambda s, c: s['launches']['root'].update({
                    'observer_max_tick_bytes': ell_serial + serial_k2_non_init_b + base_mem_extra,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + (ell_serial + serial_k2_non_init_b + base_mem_extra) + 3 * ell_serial,
                })),
                ('bp_serial_root_partial_N5_A4_k2_H186_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 5, 'accepted_live_ticks': 4, 'container_exit_ns': 2_450_000_000,
                    'memory_current_max': 5, 'observer_max_tick_bytes': ell_serial,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 4 * ell_serial + init_procs_b + min_stat_b + serial_k2_non_init_b,
                })),
                ('bp_serial_root_dir_loss_zero_final_last_live_24B_valid', lambda s, c: s['launches']['root'].update({
                    'exit_tail_scope': 'through_last_live_sample_before_exit',
                    'exit_tail_gap_ms': 50.0, 'final_procs_empty': None,
                    'observed_peaks': {'memory.peak': '524288', 'pids.peak': '1', 'cpu.stat': 'usage_usec 1000'},
                    'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 524288,
                    'observer_max_tick_bytes': ell_serial + 8 + 5,
                    'observer_bytes_read': s_min_sroot + 0 + (ell_serial + 8 + 5) + 3 * ell_serial,
                })),
                ('bp_serial_root_dir_loss_zero_final_H194_work_exact_valid', lambda s, c: s['launches']['root'].update({
                    'exit_tail_scope': 'through_last_live_sample_before_exit',
                    'exit_tail_gap_ms': 50.0, 'final_procs_empty': None,
                    'observed_peaks': {'memory.peak': '524288', 'pids.peak': '1', 'cpu.stat': 'usage_usec 1000'},
                    'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 524288,
                    'observer_max_tick_bytes': ell_serial + 8,
                    'observer_bytes_read': s_min_sroot + 0 + (ell_serial + 8) + 3 * ell_serial + 5,
                })),
                ('bp_serial_root_recensus_on_partial_N2_A1_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'container_exit_ns': 2_450_000_000,
                })),
                ('bp_serial_root_recensus_1_k2_N2_A2_exact_H230_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 2, 'recensus_count': 1,
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': ell_serial + recensus_p1_b,  # 230 B
                    'observer_bytes_read': s_min_sroot + f_min_sroot + (ell_serial + recensus_p1_b) + (ell_serial + serial_k2_non_init_b),
                })),
                ('bp_serial_root_recensus_2_k2_outside_H_exact_87B_valid', lambda s, c: s['launches']['root'].update({
                    'recensus_count': 2, 'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 4096 + 3 * ell_serial + serial_k2_non_init_b + recensus_p1_b,
                })),
                ('bp_serial_root_partial_H_on_partial_tick_k6_H257_valid', lambda s, c: s['launches']['root'].update({
                    # G-P3-9 valid partial-H placement: 4 accepted ticks (186 B each) + 1 partial census tick K=6 (42+5*43=257 B)
                    'live_ticks': 5, 'accepted_live_ticks': 4, 'container_exit_ns': 2_450_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '6', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 6, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 257,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 257 + 4 * ell_serial,
                })),
                ('bp_c1_F4_eq_L_eq_Tlast_dir_loss_exact_H825_valid', lambda s, c: c['controls']['c1']['observer'].update({
                    'four_workers_first_seen_ns': 2_200_000_000, 'last_parallel_worker_seen_ns': 2_200_000_000,
                    'last_live_ns': 2_200_000_000, 'container_exit_ns': 2_250_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit',
                    'exit_tail_gap_ms': 50.0, 'final_procs_empty': None,
                    'observer_max_tick_bytes': q_c1_four + base_last_live_extra,  # 817 + 8 = 825 B
                    'observer_bytes_read': 16384,
                })),
                ('bp_c1_F4_lt_Tlast_dir_loss_H817_still_valid', lambda s, c: c['controls']['c1']['observer'].update({
                    'exit_tail_scope': 'through_last_live_sample_before_exit',
                    'exit_tail_gap_ms': 50.0, 'final_procs_empty': None,
                    'observer_max_tick_bytes': q_c1_four,  # 817 B valid because F4 < Tlast
                    'observer_bytes_read': 16384,
                })),
                ('bp_cand_N2_A2_F4_eq_L_R1_exact_H4096_plus_348_valid', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                    'container_exit_ns': 1_350_000_000,
                    'live_ticks': 2, 'accepted_live_ticks': 2, 'recensus_count': 1, 'seen_worker_count': 5,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_cand + f_min_cand + 4096 + q_google + recensus_p1_b,
                })),
                ('bp_serial_root_strict_eof_256_R0_K256_172090_valid', lambda s, c: s['launches']['root'].update({
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '256', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 256, 'pids_current_max': 256,
                    'observer_max_tick_bytes': tick_eof_256_r0,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + tick_eof_256_r0 + 3 * ell_serial + 64,
                })),
                ('bp_serial_root_strict_eof_256_R0_K2_10103_valid', lambda s, c: s['launches']['root'].update({
                    'observer_max_tick_bytes': tick_eof_256_r0_k2,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + tick_eof_256_r0_k2 + 3 * ell_serial + 64,
                })),
                ('bp_serial_root_strict_eof_256_R1_K256_176185_valid', lambda s, c: s['launches']['root'].update({
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '256', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 256, 'pids_current_max': 256, 'recensus_count': 1,
                    'observer_max_tick_bytes': tick_eof_256,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + tick_eof_256 + 3 * ell_serial + 128,
                })),
                ('bp_cand_exact_L_upper_partial_ticks_N6_A4', lambda s, c: c['launches']['root'].update({
                    'live_ticks': 6, 'accepted_live_ticks': 4, 'container_exit_ns': 2_700_000_000,
                    'observer_max_tick_bytes': 2048,
                    'observer_bytes_read': s_max_cand + f_max_cand + 6 * 2048,
                })),
                ('bp_cand_fixed_live_pool_all_accepted_R0_K512_372410_exact', lambda s, c: (
                    c['launches']['root'].update({
                        'live_ticks': pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks,
                        'accepted_live_ticks': pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks,
                        'observed_peaks': {'memory.peak': '761856', 'pids.peak': '512', 'cpu.stat': 'usage_usec 4371'},
                        'max_pids_seen': 512, 'pids_current_max': 512,
                        'observer_max_tick_bytes': tick_eof_512_r0,
                        'observer_bytes_read': s_max_cand + f_max_cand + (v_cand - 1),
                        'last_live_ns': 1_201_000_000_000, 'container_exit_ns': 1_201_050_000_000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 1_220_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('bp_cand_fixed_live_pool_all_accepted_R1_K512_380601_exact', lambda s, c: (
                    c['launches']['root'].update({
                        'live_ticks': pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks,
                        'accepted_live_ticks': pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks,
                        'observed_peaks': {'memory.peak': '761856', 'pids.peak': '512', 'cpu.stat': 'usage_usec 4371'},
                        'max_pids_seen': 512, 'pids_current_max': 512, 'recensus_count': 1,
                        'observer_max_tick_bytes': tick_eof_512,
                        'observer_bytes_read': s_max_cand + f_max_cand + (v_cand - 1),
                        'last_live_ns': 1_201_000_000_000, 'container_exit_ns': 1_201_050_000_000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 1_220_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('bp_cand_fixed_live_pool_genuine_partial_R0_K512_H372410_valid', lambda s, c: (
                    c['launches']['root'].update({
                        'live_ticks': pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks,
                        'accepted_live_ticks': pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks - 1,
                        'observed_peaks': {'memory.peak': '761856', 'pids.peak': '512', 'cpu.stat': 'usage_usec 4371'},
                        'max_pids_seen': 512, 'pids_current_max': 512, 'recensus_count': 0,
                        'observer_max_tick_bytes': tick_eof_512_r0,
                        'observer_bytes_read': s_max_cand + f_max_cand + v_cand,
                        'last_live_ns': 1_201_000_000_000, 'container_exit_ns': 1_201_250_000_000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 1_220_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('bp_cand_fixed_live_pool_genuine_partial_R1_K512_H380601_valid', lambda s, c: (
                    c['launches']['root'].update({
                        'live_ticks': pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks,
                        'accepted_live_ticks': pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks - 1,
                        'observed_peaks': {'memory.peak': '761856', 'pids.peak': '512', 'cpu.stat': 'usage_usec 4371'},
                        'max_pids_seen': 512, 'pids_current_max': 512, 'recensus_count': 1,
                        'observer_max_tick_bytes': tick_eof_512,
                        'observer_bytes_read': s_max_cand + f_max_cand + v_cand,
                        'last_live_ns': 1_201_000_000_000, 'container_exit_ns': 1_201_250_000_000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 1_220_000_000_000),
                    _recompute_arm_timings(c),
                )),
                # S3 v18 forced partial-retry placement exact positives (and preserved partial-only K/R update)
                ('bp_serial_v18_N2_A1_R1_exact_H4096_plus_86_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_250_000_000,
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 4096 + partial_retry_b,
                })),
                ('bp_serial_v18_N2_A1_R1_exact_H229_plus_86_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_250_000_000,
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': ell_serial + serial_k2_non_init_b,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + ell_serial + serial_k2_non_init_b + partial_retry_b,
                })),
                ('bp_c1_v18_N2_A1_R1_exact_H4096_plus_86_valid', lambda s, c: c['controls']['c1']['observer'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_250_000_000,
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_c1 + f_min_c1 + 4096 + partial_retry_b,
                })),
                ('bp_cand_v18_N3_A2_R2_exact_H4096_plus_434_valid', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                    'container_exit_ns': 1_550_000_000,
                    'live_ticks': 3, 'accepted_live_ticks': 2, 'recensus_count': 2, 'seen_worker_count': 5,
                    'memory_current_max': 5,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_cand + f_min_cand + 4096 + q_google + recensus_p1_b + partial_retry_b,
                })),
                # S3 v19 genuine co-located partial K+retry (when accepted tick holds prior witness) + physical valid counterparts
                ('bp_serial_v19_N2_A1_R1_K4_H229_genuine_coloc_live444_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_250_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '4', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 4, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': ell_serial + serial_k2_non_init_b,  # 229: Attempt 1 holds prior child; Partial 2 does retry(44)+K=4(171)=215<=229
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 444,
                })),
                ('bp_serial_v25_N4_A2_R1_K6_H257_physical_live716_exact_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 4, 'accepted_live_ticks': 2, 'recensus_count': 1,
                    'last_live_ns': 1_500_000_000, 'container_exit_ns': 2_000_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '6', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 6, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 257,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 716,
                })),
                ('bp_serial_v19_N3_A2_R2_K2_H273_chaining_live588_exact_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 3, 'accepted_live_ticks': 2, 'recensus_count': 2,
                    'last_live_ns': 1_500_000_000, 'container_exit_ns': 1_750_000_000,
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 273,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 588,
                })),
                # S3 v20 exact counterparts: Tick-A retained peaks+child (H=237), candidate R=2 H=870 & R=1 H=826,
                # C1 F4==L==Tlast R=2 W=4476, and serial single-pass+retry UB exact 153716
                ('bp_serial_v20_N2_A1_R1_K4_dirloss_H237_exact_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_250_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit',
                    'exit_tail_gap_ms': 250.0, 'final_procs_empty': None,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '4', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 4, 'pids_current_max': 4, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 237,
                    'observer_bytes_read': 6500,
                })),
                ('bp_cand_v20_N3_A3_R2_seen6_H870_exact_valid', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                    'container_exit_ns': 1_650_000_000,
                    'live_ticks': 3, 'accepted_live_ticks': 3, 'recensus_count': 2, 'seen_worker_count': 6,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 870, 'observer_bytes_read': 24000,
                })),
                ('bp_cand_v20_N3_A3_R1_seen6_H826_counterpart_valid', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                    'container_exit_ns': 1_650_000_000,
                    'live_ticks': 3, 'accepted_live_ticks': 3, 'recensus_count': 1, 'seen_worker_count': 6,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 826, 'observer_bytes_read': 24000,
                })),
                ('bp_c1_v20_N3_A3_R2_F4_eq_Tlast_W4476_exact_valid', lambda s, c: c['controls']['c1']['observer'].update({
                    'four_workers_first_seen_ns': 2_200_000_000, 'last_parallel_worker_seen_ns': 2_200_000_000,
                    'last_live_ns': 2_200_000_000, 'container_exit_ns': 2_250_000_000,
                    'live_ticks': 3, 'accepted_live_ticks': 3, 'recensus_count': 2,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_c1 + f_min_c1 + 4476,
                })),
                ('bp_serial_v20_N2_A2_R1_K2_H100000_exact_single_pass_ub_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 2, 'recensus_count': 1,
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 100_000,
                    'observer_bytes_read': (l_sroot + s_other_max_b) + (pcg.SERIAL_ROOT_PROFILE.final_reserve_b - final_eof_slots) + tick_eof_256_r0_k2 + 100_000,
                })),
                # S3 v21 eligible-tick K placement, strict predecessor child, pigeonhole extra-slot, and read-stage exact valid boundaries
                ('bp_cand_v21_N2_A2_R0_K15_H863_exact_valid', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000, 'container_exit_ns': 1_650_000_000,
                    'live_ticks': 2, 'accepted_live_ticks': 2, 'recensus_count': 0, 'seen_worker_count': 5,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '15', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 15, 'pids_current_max': 15, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 863, 'observer_bytes_read': 24000,
                })),
                ('bp_cand_v21_N2_A2_R0_K14_H826_counterpart_valid', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000, 'container_exit_ns': 1_650_000_000,
                    'live_ticks': 2, 'accepted_live_ticks': 2, 'recensus_count': 0, 'seen_worker_count': 5,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '14', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 14, 'pids_current_max': 14, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 826, 'observer_bytes_read': 24000,
                })),
                ('bp_cand_v21_N2_A2_R1_K14_H864_exact_valid', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000, 'container_exit_ns': 1_650_000_000,
                    'live_ticks': 2, 'accepted_live_ticks': 2, 'recensus_count': 1, 'seen_worker_count': 5,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '14', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 14, 'pids_current_max': 14, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 864, 'observer_bytes_read': 24000,
                })),
                ('bp_c1_v21_N1_A1_R0_K6_H860_exact_valid', lambda s, c: c['controls']['c1']['observer'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_050_000_000,
                    'live_ticks': 1, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '6', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 6, 'pids_current_max': 6, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 860, 'observer_bytes_read': 15000,
                })),
                ('bp_c1_v21_N2_A1_R1_K512_H372410_acc_single_valid', lambda s, c: c['controls']['c1']['observer'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_250_000_000,
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '512', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 512, 'pids_current_max': 512, 'memory_current_max': 5,
                    'observer_max_tick_bytes': tick_eof_512_r0,
                    'observer_bytes_read': s_min_c1 + f_min_c1 + tick_eof_512_r0 + partial_retry_b + 64,
                })),
                ('bp_c2_v21_GP3_14_N3_A3_R0_OeqL_K4_H384_exact_valid', lambda s, c: c['controls']['c2']['observer'].update({
                    'active_parallel_peak': 1, 'seen_worker_count': 3,
                    'last_parallel_worker_seen_ns': 1_500_000_000, 'orphan_last_seen_ns': 1_500_000_000,
                    'google_serial_first_seen_ns': 2_000_000_000, 'last_live_ns': 2_000_000_000, 'container_exit_ns': 2_600_000_000,
                    'live_ticks': 3, 'accepted_live_ticks': 3, 'recensus_count': 0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '4', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 4, 'pids_current_max': 4, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 384, 'observer_bytes_read': 15000,
                })),
                ('bp_cand_v21_GP3_15_N3_A3_F4ltLltG_seen9_R2_H844_exact_valid', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000, 'container_exit_ns': 1_650_000_000,
                    'live_ticks': 3, 'accepted_live_ticks': 3, 'recensus_count': 2, 'seen_worker_count': 9,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 844, 'observer_bytes_read': 24000,
                })),
                ('bp_cand_v21_N4_A3_R2_K5_H826_W1385_exact_valid', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000, 'container_exit_ns': 1_900_000_000,
                    'live_ticks': 4, 'accepted_live_ticks': 3, 'recensus_count': 2, 'seen_worker_count': 5,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 826,
                    'observer_bytes_read': s_min_cand + f_min_cand + 1385,
                })),
                # S3 v22 exact serial_root 3-zone solver boundaries (closing all 102 serial oracle W-underpricing cases)
                ('bp_serial_v22_A2_P0_R1_K4_H323_W553_exact_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 2, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_050_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '4', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 4, 'pids_current_max': 4, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 323,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 553,
                })),
                ('bp_serial_v22_A2_P0_dl_R0_K2_H230_W424_exact_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 2, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_050_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit',
                    'exit_tail_gap_ms': 50.0, 'final_procs_empty': None,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 230,
                    'observer_bytes_read': s_min_sroot + 424,
                })),
                # V23 valid counterparts (Named S3 partial/metric/roster/repeat, Named G6 timed schedule, AGY G-P2-1 real executions)
                ('bp_v23_serial_N2_A1_K1_R0_H9081_W9081_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_300_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '1', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 9081,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 9081,
                })),
                ('bp_v23_serial_N2_A1_K2_R0_H12000_W12229_interrupted_p2_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_300_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 12000,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 12229,
                })),
                ('bp_v23_serial_GP3_9_mem10_W1002_exact_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 5, 'accepted_live_ticks': 4, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_300_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '6', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 6, 'pids_current_max': 2, 'memory_current_max': 10,
                    'observer_max_tick_bytes': 257,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 1002,
                })),
                ('bp_v23_cand_seen13_H816_two_group_pack_valid', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_500_000_000,
                    'google_serial_first_seen_ns': 1_800_000_000, 'last_live_ns': 1_800_000_000,
                    'container_exit_ns': 1_850_000_000,
                    'live_ticks': 4, 'accepted_live_ticks': 4, 'recensus_count': 0, 'seen_worker_count': 13,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 816,
                    'observer_bytes_read': s_min_cand + f_min_cand + 2729,
                })),
                ('bp_v23_cand_seen5_repeat_four_names_W1397_valid', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_sonar_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                    'container_exit_ns': 1_650_000_000,
                    'live_ticks': 3, 'accepted_live_ticks': 3, 'recensus_count': 0, 'seen_worker_count': 5,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 800,
                    'observer_bytes_read': s_min_cand + f_min_cand + 1397,
                })),
                ('bp_v23_cand_g6_timed_1s_R2_W1847_valid', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                        'container_exit_ns': 1_650_000_000,
                        'live_ticks': 4, 'accepted_live_ticks': 4, 'recensus_count': 2, 'seen_worker_count': 7,
                        'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                        'observer_max_tick_bytes': 826,
                        'observer_bytes_read': s_min_cand + f_min_cand + 1847,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 1_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('bp_v23_cand_g6_timed_1p2s_R2_W1804_valid', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                        'container_exit_ns': 1_650_000_000,
                        'live_ticks': 4, 'accepted_live_ticks': 4, 'recensus_count': 2, 'seen_worker_count': 7,
                        'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                        'observer_max_tick_bytes': 826,
                        'observer_bytes_read': s_min_cand + f_min_cand + 1804,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 1_200_000_000),
                    _recompute_arm_timings(c),
                )),
                ('bp_v23_cand_gp2_1a_A4_R3_K15_seen10_H857_W2897_valid', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                    'container_exit_ns': 1_650_000_000,
                    'live_ticks': 4, 'accepted_live_ticks': 4, 'recensus_count': 3, 'seen_worker_count': 10,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '15', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 15, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 857,
                    'observer_bytes_read': s_min_cand + (f_min_cand + 1) + 2897,
                })),
                ('bp_v23_cand_gp2_1b_A4_R1_K15_seen9_H1054_W2618_valid', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                    'container_exit_ns': 1_650_000_000,
                    'live_ticks': 4, 'accepted_live_ticks': 4, 'recensus_count': 1, 'seen_worker_count': 9,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '15', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 15, 'pids_current_max': 15, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 1054,
                    'observer_bytes_read': s_min_cand + (f_min_cand + 1) + 2618,
                })),
                ('bp_v23_cand_seen12_H810_exact_pack_valid', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                    'container_exit_ns': 1_650_000_000,
                    'live_ticks': 4, 'accepted_live_ticks': 4, 'recensus_count': 0, 'seen_worker_count': 12,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 810,
                    'observer_bytes_read': s_min_cand + f_min_cand + 2600,
                })),
                # V24 valid counterparts (Named S3-A scope-dependent partials, Named S3-B/AGY S-P2-1 full-roster
                # thresholds, Named G6 interior retries, AGY G-P2-1 control_c2 O>L dual timeline, AGY S-P2-2 ip2 ub)
                ('bp_v24_serial_S3A_N2_A1_K2_R1_H171838_post_exit_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_300_000_000,
                    'exit_tail_scope': 'post_exit_before_cgroup_teardown', 'final_procs_empty': True, 'exit_tail_gap_ms': 0.0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 171838,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 172067,
                })),
                ('bp_v24_serial_S3A_N2_A1_K2_R1_H176185_dir_loss_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_300_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit', 'final_procs_empty': None, 'exit_tail_gap_ms': 300.0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 176185,
                    'observer_bytes_read': s_min_sroot + 176500,
                })),
                ('bp_v24_serial_S3A_aggB_N3_A1_K1_H9081_post_exit_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 3, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_600_000_000,
                    'exit_tail_scope': 'post_exit_before_cgroup_teardown', 'final_procs_empty': True, 'exit_tail_gap_ms': 0.0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '1', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 9081,
                    'observer_bytes_read': role_cmd_lens['serial_root'] + pcg.STARTUP_OTHER_MAX_STRICT_EOF_B + pcg.SERIAL_ROOT_PROFILE.final_reserve_b - pcg.FINAL_STRICT_EOF_SLOTS + 9081 + 4734 + 4606,
                })),
                ('bp_v24_cand_S3B_E15_4bin_H819_exact_valid', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_780_000_000,
                    'google_serial_first_seen_ns': 2_080_000_000, 'last_live_ns': 2_080_000_000,
                    'container_exit_ns': 2_130_000_000,
                    'live_ticks': 6, 'accepted_live_ticks': 6, 'recensus_count': 0, 'seen_worker_count': 20,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 819,
                    'observer_bytes_read': s_min_cand + f_min_cand + 4500,
                })),
                ('bp_v24_cand_S3B_E19_5bin_H823_exact_valid', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 2_050_000_000,
                    'google_serial_first_seen_ns': 2_350_000_000, 'last_live_ns': 2_350_000_000,
                    'container_exit_ns': 2_400_000_000,
                    'live_ticks': 7, 'accepted_live_ticks': 7, 'recensus_count': 0, 'seen_worker_count': 24,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 823,
                    'observer_bytes_read': s_min_cand + f_min_cand + 5300,
                })),
                ('bp_v24_cand_S3B_E27_7bin_H827_exact_valid', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 2_550_000_000,
                    'google_serial_first_seen_ns': 2_850_000_000, 'last_live_ns': 2_850_000_000,
                    'container_exit_ns': 2_900_000_000,
                    'live_ticks': 9, 'accepted_live_ticks': 9, 'recensus_count': 0, 'seen_worker_count': 32,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 827,
                    'observer_bytes_read': s_min_cand + f_min_cand + 7000,
                })),
                ('bp_v24_cand_S3B_E103_26bin_H852_exact_valid', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 7_550_000_000,
                        'google_serial_first_seen_ns': 7_850_000_000, 'last_live_ns': 7_850_000_000,
                        'container_exit_ns': 7_900_000_000,
                        'live_ticks': 28, 'accepted_live_ticks': 28, 'recensus_count': 0, 'seen_worker_count': 108,
                        'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                        'observer_max_tick_bytes': 852,
                        'observer_bytes_read': s_min_cand + f_min_cand + 23500,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 9_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('bp_v24_cand_G6_A14_E32_R8_H864_B13443_valid', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 3_080_000_000,
                        'google_serial_first_seen_ns': 4_380_000_000, 'last_live_ns': 4_380_000_000,
                        'container_exit_ns': 4_430_000_000,
                        'live_ticks': 14, 'accepted_live_ticks': 14, 'recensus_count': 8, 'seen_worker_count': 37,
                        'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                        'observer_max_tick_bytes': 864,
                        'observer_bytes_read': 13443,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 3_600_000_000),
                    _recompute_arm_timings(c),
                )),
                ('bp_v24_c2_GP2_1_OgtL_p2_s3_A4_R3_H471_W1392_valid', lambda s, c: c['controls']['c2']['observer'].update({
                    'active_parallel_peak': 2, 'seen_worker_count': 3,
                    'last_parallel_worker_seen_ns': 1_000_000_000, 'orphan_last_seen_ns': 1_250_000_000,
                    'google_serial_first_seen_ns': 1_500_000_000, 'last_live_ns': 1_500_000_000,
                    'container_exit_ns': 2_500_000_000,
                    'live_ticks': 4, 'accepted_live_ticks': 4, 'recensus_count': 3,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '3', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 3, 'pids_current_max': 3, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 471,
                    'observer_bytes_read': s_min_c2 + f_min_c2 + 1392,
                })),
                ('bp_v24_c2_GP2_1_OgtL_p2_s3_A5_R4_TgtG_H471_W1561_valid', lambda s, c: c['controls']['c2']['observer'].update({
                    'active_parallel_peak': 2, 'seen_worker_count': 3,
                    'last_parallel_worker_seen_ns': 1_000_000_000, 'orphan_last_seen_ns': 1_250_000_000,
                    'google_serial_first_seen_ns': 1_500_000_000, 'last_live_ns': 1_750_000_000,
                    'container_exit_ns': 2_500_000_000,
                    'live_ticks': 5, 'accepted_live_ticks': 5, 'recensus_count': 4,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '3', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 3, 'pids_current_max': 3, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 471,
                    'observer_bytes_read': s_min_c2 + f_min_c2 + 1561,
                })),
                ('bp_v25_serial_SP2_2_P2_R0_K2_H171710_termloss_ub_exact_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 3, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_600_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit', 'final_procs_empty': None, 'exit_tail_gap_ms': 600.0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 171710,
                    'observer_bytes_read': role_cmd_lens['serial_root'] + pcg.STARTUP_OTHER_MAX_STRICT_EOF_B + pcg.SERIAL_ROOT_PROFILE.procs_max_b + 10103 + 171710 + 4606,
                })),
                ('bp_v25_c1_SP2_2_P2_R0_K5_H343422_termloss_ub_exact_valid', lambda s, c: c['controls']['c1']['observer'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_250_000_000,
                    'last_live_ns': 1_250_000_000, 'container_exit_ns': 1_850_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit', 'final_procs_empty': None, 'exit_tail_gap_ms': 600.0,
                    'live_ticks': 4, 'accepted_live_ticks': 2, 'recensus_count': 0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '5', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 343422,
                    'observer_bytes_read': role_cmd_lens['control_c1'] + pcg.STARTUP_OTHER_MAX_STRICT_EOF_B + pcg.CONTROL_C1_PROFILE.procs_max_b + 2 * 19309 + 343422 + 8702,
                })),
                ('bp_v25_c2_SP2_2_P2_R0_K2_H343422_termloss_ub_exact_valid', lambda s, c: c['controls']['c2']['observer'].update({
                    'active_parallel_peak': 1, 'seen_worker_count': 2,
                    'last_parallel_worker_seen_ns': 1_000_000_000, 'orphan_last_seen_ns': 1_250_000_000,
                    'google_serial_first_seen_ns': 1_500_000_000, 'last_live_ns': 1_500_000_000,
                    'container_exit_ns': 2_500_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit', 'final_procs_empty': None, 'exit_tail_gap_ms': 1000.0,
                    'live_ticks': 5, 'accepted_live_ticks': 3, 'recensus_count': 0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 343422,
                    'observer_bytes_read': role_cmd_lens['control_c2'] + pcg.STARTUP_OTHER_MAX_STRICT_EOF_B + pcg.CONTROL_C2_PROFILE.procs_max_b + 3 * 14710 + 343422 + 8702,
                })),
                # V25 valid counterparts (Named S3-A/S3-B/G6-A/G6-B + AGY S-P2-1/S-P2-2/S-P2-3)
                ('bp_v25_serial_S3A_through_last_True_H171838_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_300_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit', 'final_procs_empty': True, 'exit_tail_gap_ms': 300.0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 171838,
                    'observer_bytes_read': s_min_sroot + 172100,
                })),
                ('bp_v25_serial_S3A_through_last_None_B_S_1000_4096_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 1, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_300_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit', 'final_procs_empty': None, 'exit_tail_gap_ms': 300.0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '1', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 1000,
                    'observer_bytes_read': role_cmd_lens['serial_root'] + pcg.STARTUP_OTHER_MAX_STRICT_EOF_B + pcg.SERIAL_ROOT_PROFILE.procs_max_b + 1000,
                })),
                ('bp_v25_serial_S3B_P3_R0_K2_H171710_exact_191025_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 4, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_850_000_000,
                    'exit_tail_scope': 'post_exit_before_cgroup_teardown', 'final_procs_empty': True, 'exit_tail_gap_ms': 0.0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 171710,
                    'observer_bytes_read': role_cmd_lens['serial_root'] + pcg.STARTUP_OTHER_MAX_STRICT_EOF_B + pcg.SERIAL_ROOT_PROFILE.final_reserve_b - pcg.FINAL_STRICT_EOF_SLOTS + 10103 + 171710 + 2 * 4606,
                })),
                ('bp_v25_serial_S3B_dirgone_P2_R1_H176185_tail0_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 3, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_600_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit', 'final_procs_empty': None, 'exit_tail_gap_ms': 600.0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 176185,
                    'observer_bytes_read': role_cmd_lens['serial_root'] + pcg.STARTUP_OTHER_MAX_STRICT_EOF_B + pcg.SERIAL_ROOT_PROFILE.procs_max_b + 10103 + 176185,
                })),
                ('bp_v25_serial_G6A_H189_W193_mem12345_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 1, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_050_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '1', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 12345,
                    'observer_max_tick_bytes': 189,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 193,
                })),
                ('bp_v25_serial_G6A_H190_W190_mem12345_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 1, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_050_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '1', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 12345,
                    'observer_max_tick_bytes': 190,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 190,
                })),
                ('bp_v25_serial_G6A_H186_W190_mem12345_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 1, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_050_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '1', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 12345,
                    'observer_max_tick_bytes': 186,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 190,
                })),
                ('bp_v25_serial_SP2_3_H194_W203_mem2G_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 1, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_050_000_000,
                    'observed_peaks': {'memory.peak': '2000000000', 'pids.peak': '1', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 2_000_000_000,
                    'observer_max_tick_bytes': 194,
                    'observer_bytes_read': s_min_sroot + (f_min_sroot + 4) + 203,
                })),
                ('bp_v25_cand_SP2_3_H802_W1115_mem4G_valid', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                    'container_exit_ns': 1_350_000_000,
                    'live_ticks': 2, 'accepted_live_ticks': 2, 'recensus_count': 0, 'seen_worker_count': 5,
                    'observed_peaks': {'memory.peak': '4000000000', 'pids.peak': '5', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 4_000_000_000,
                    'observer_max_tick_bytes': 802,
                    'observer_bytes_read': s_min_cand + (f_min_cand + 4) + 1115,
                })),
                ('bp_v25_c1_SP2_3_H825_W834_mem4G_valid', lambda s, c: c['controls']['c1']['observer'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_050_000_000,
                    'live_ticks': 1, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'observed_peaks': {'memory.peak': '4000000000', 'pids.peak': '5', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 4_000_000_000,
                    'observer_max_tick_bytes': 825,
                    'observer_bytes_read': s_min_c1 + (f_min_c1 + 4) + 834,
                })),
                ('bp_v25_c2_SP2_3_H479_W979_mem4G_valid', lambda s, c: c['controls']['c2']['observer'].update({
                    'active_parallel_peak': 2, 'seen_worker_count': 3,
                    'last_parallel_worker_seen_ns': 1_000_000_000, 'orphan_last_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                    'container_exit_ns': 2_650_000_000,
                    'live_ticks': 3, 'accepted_live_ticks': 3, 'recensus_count': 0,
                    'observed_peaks': {'memory.peak': '4000000000', 'pids.peak': '3', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 3, 'pids_current_max': 3, 'memory_current_max': 4_000_000_000,
                    'observer_max_tick_bytes': 479,
                    'observer_bytes_read': s_min_c2 + (f_min_c2 + 4) + 979,
                })),
                ('bp_v25_serial_G6B_A10_translated_t3s_E3p3s_valid', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 10, 'accepted_live_ticks': 10, 'recensus_count': 0,
                    'last_live_ns': 3_000_000_000, 'container_exit_ns': 3_300_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '1', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 1000, 'observer_bytes_read': 16384,
                })),
                ('bp_v25_cand_GP2_1_seen108_A35_H839_fast_valid', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 8_500_000_000,
                        'google_serial_first_seen_ns': 9_000_000_000, 'last_live_ns': 9_000_000_000,
                        'container_exit_ns': 9_050_000_000,
                        'live_ticks': 35, 'accepted_live_ticks': 35, 'recensus_count': 0, 'seen_worker_count': 108,
                        'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                        'observer_max_tick_bytes': 839,
                        'observer_bytes_read': s_min_cand + f_min_cand + 24003,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 12_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('bp_v25_cand_GP2_1_seen108_A28_R2_K10_H862_fast_valid', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 7_500_000_000,
                        'google_serial_first_seen_ns': 8_000_000_000, 'last_live_ns': 8_000_000_000,
                        'container_exit_ns': 8_050_000_000,
                        'live_ticks': 28, 'accepted_live_ticks': 28, 'recensus_count': 2, 'seen_worker_count': 108,
                        'observed_peaks': {'memory.peak': '761856', 'pids.peak': '10', 'cpu.stat': 'usage_usec 4371'},
                        'max_pids_seen': 10, 'pids_current_max': 10, 'memory_current_max': 5,
                        'observer_max_tick_bytes': 862,
                        'observer_bytes_read': s_min_cand + (f_min_cand + 1) + 24000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 12_000_000_000),
                    _recompute_arm_timings(c),
                )),
            ]
            for tag, mut in valid_v13_cases:
                vs, vc = copy.deepcopy(base_s), copy.deepcopy(base_c)
                mut(vs, vc)
                check_both(tag, vs, vc, expect_pass=True)

            # 2. Independent single-decision S3 (cumulative worker bytes + strong byte pools + C2 observed names + worker capacity) & G4-reader mutations
            s3_mutations = [
                # S3 v14 cumulative worker-name byte-floor isolated refusals (ample H and timing, exact boundary - 1 and bare-filler deficit)
                ('bp_c2_L_lt_O_peak1_seen3_bare_filler_172B_deficit', lambda s, c: c['controls']['c2']['observer'].update({
                    'last_parallel_worker_seen_ns': 1_000_000_000, 'orphan_last_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 2_300_000_000, 'last_live_ns': 2_300_000_000,
                    'container_exit_ns': 2_350_000_000,
                    'accepted_live_ticks': 4, 'live_ticks': 4, 'active_parallel_peak': 1, 'seen_worker_count': 3,
                    'max_pids_seen': 2, 'pids_current_max': 2,
                    'observer_max_tick_bytes': 2048,
                    'observer_bytes_read': s_min_c2 + f_min_c2 + 2048 + q_c2_w1 + q_c2_orp + ell_ctrl,
                })),
                ('bp_c2_L_lt_O_peak1_seen3_below_min_by_1', lambda s, c: c['controls']['c2']['observer'].update({
                    'last_parallel_worker_seen_ns': 1_000_000_000, 'orphan_last_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 2_300_000_000, 'last_live_ns': 2_300_000_000,
                    'container_exit_ns': 2_350_000_000,
                    'accepted_live_ticks': 4, 'live_ticks': 4, 'active_parallel_peak': 1, 'seen_worker_count': 3,
                    'max_pids_seen': 2, 'pids_current_max': 2,
                    'observer_max_tick_bytes': 2048,
                    'observer_bytes_read': s_min_c2 + f_min_c2 + 2048 + q_c2_w1 + q_c2_w1 + q_c2_orp - 1,
                })),
                ('bp_cand_seen6_F_eq_L_G_eq_T_bare_filler_167B_deficit', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                    'container_exit_ns': 1_350_000_000,
                    'accepted_live_ticks': 4, 'live_ticks': 4, 'active_parallel_peak': 4, 'seen_worker_count': 6,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_cand + f_min_cand + 4096 + q_google + ell_ctrl + ell_ctrl,
                })),
                ('bp_cand_seen6_F_eq_L_G_eq_T_below_min_by_1', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                    'container_exit_ns': 1_350_000_000,
                    'accepted_live_ticks': 4, 'live_ticks': 4, 'active_parallel_peak': 4, 'seen_worker_count': 6,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_cand + f_min_cand + 4096 + cand_seen6_min_other - 1,
                })),
                ('bp_cand_seen14_larger_union_below_min_by_1', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                    'container_exit_ns': 1_350_000_000,
                    'accepted_live_ticks': 5, 'live_ticks': 5, 'active_parallel_peak': 4, 'seen_worker_count': 14,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_cand + f_min_cand + 4096 + cand_seen14_min_other - 1,
                })),
                # S3 v15 isolated first-four capacity, separator, strict-EOF, census, digit-width, loss-tail, and retry refusals
                ('s3_v15_first_four_seen15_A5_F_eq_L_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                    'container_exit_ns': 1_350_000_000,
                    'accepted_live_ticks': 5, 'live_ticks': 5, 'active_parallel_peak': 4, 'seen_worker_count': 15,
                    'observer_max_tick_bytes': 4096, 'observer_bytes_read': 24000,
                })),
                ('s3_v15_first_four_seen9_A3_F_eq_L_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                    'container_exit_ns': 1_350_000_000,
                    'accepted_live_ticks': 3, 'live_ticks': 3, 'active_parallel_peak': 4, 'seen_worker_count': 9,
                    'observer_max_tick_bytes': 4096, 'observer_bytes_read': 24000,
                })),
                ('s3_v15_first_four_seen16_A5_L_gt_F_250ms_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_250_000_000,
                    'google_serial_first_seen_ns': 1_550_000_000, 'last_live_ns': 1_550_000_000,
                    'container_exit_ns': 1_600_000_000,
                    'accepted_live_ticks': 5, 'live_ticks': 5, 'active_parallel_peak': 4, 'seen_worker_count': 16,
                    'observer_max_tick_bytes': 4096, 'observer_bytes_read': 24000,
                })),
                ('s3_v15_seen8_A3_F_eq_L_separator_short_by_1', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                    'container_exit_ns': 1_350_000_000,
                    'accepted_live_ticks': 3, 'live_ticks': 3, 'active_parallel_peak': 4, 'seen_worker_count': 8,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_cand + f_min_cand + 4096 + cand_seen8_min_other - 1,
                })),
                ('s3_v15_seen14_L_gt_F_4extra_separator_short_by_1', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': short_four_names,
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_250_000_000,
                    'google_serial_first_seen_ns': 1_550_000_000, 'last_live_ns': 1_550_000_000,
                    'container_exit_ns': 1_600_000_000,
                    'accepted_live_ticks': 5, 'live_ticks': 5, 'active_parallel_peak': 4, 'seen_worker_count': 14,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_cand + f_min_cand + 4096 + short_seen14_L_gt_F_min_other - 1,
                })),
                ('s3_v15_seen14_F_eq_L_short4_cannot_absorb_4extra_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': short_four_names,
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                    'container_exit_ns': 1_350_000_000,
                    'accepted_live_ticks': 5, 'live_ticks': 5, 'active_parallel_peak': 4, 'seen_worker_count': 14,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_cand + f_min_cand + 4096 + short_seen14_L_gt_F_min_other,
                })),
                ('s3_v15_strict_eof_512_raw_ceiling_381312_refused', lambda s, c: (
                    c['launches']['root'].update({
                        'live_ticks': pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks,
                        'accepted_live_ticks': pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks,
                        'observer_max_tick_bytes': pcg.CANDIDATE_ROOT_PROFILE.tick_ceiling_b,
                        'observer_bytes_read': s_max_cand + f_max_cand + (v_cand - 1),
                        'last_live_ns': 1_201_000_000_000, 'container_exit_ns': 1_201_050_000_000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 1_220_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('s3_v15_strict_eof_512_380602_plus1_refused', lambda s, c: c['launches']['root'].update({
                    'observer_max_tick_bytes': tick_eof_512 + 1,
                    'observer_bytes_read': s_min_cand + f_min_cand + tick_eof_512 + 1 + 4096,
                })),
                ('s3_v15_strict_eof_256_176186_plus1_refused', lambda s, c: s['launches']['root'].update({
                    'observer_max_tick_bytes': tick_eof_256 + 1,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + tick_eof_256 + 1 + 4096,
                })),
                ('s3_v15_all_accepted_live_pool_exact_V_no_eof_byte_refused', lambda s, c: (
                    c['launches']['root'].update({
                        'live_ticks': pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks,
                        'accepted_live_ticks': pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks,
                        'observed_peaks': {'memory.peak': '761856', 'pids.peak': '512', 'cpu.stat': 'usage_usec 4371'},
                        'max_pids_seen': 512, 'pids_current_max': 512,
                        'observer_max_tick_bytes': tick_eof_512_r0,
                        'observer_bytes_read': s_max_cand + f_max_cand + v_cand,
                        'last_live_ns': 1_201_000_000_000, 'container_exit_ns': 1_201_050_000_000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 1_220_000_000_000),
                    _recompute_arm_timings(c),
                )),
                # S3 v17 isolated whole-class refusals: retry K>=2 & 44B/prior-child, C2 O==L K>=3, C1 Tlast H>=825, Attempt-1 retry placement, no-retry single-pass H ceilings
                ('s3_v17_retry_R1_K1_unreachable_refused', lambda s, c: s['launches']['root'].update({
                    'recensus_count': 1, 'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 4096, 'observer_bytes_read': 16384,
                })),
                ('s3_v17_retry_R2_K1_unreachable_refused', lambda s, c: s['launches']['root'].update({
                    'recensus_count': 2, 'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 4096, 'observer_bytes_read': 16384,
                })),
                ('s3_v17_serial_N2_A2_K2_R1_H229_needs_230_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 2, 'recensus_count': 1,
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 229, 'observer_bytes_read': 16384,
                })),
                ('s3_v17_serial_N2_A2_K2_R1_H4096_omits_prior_child_43B_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 2, 'recensus_count': 1,
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 4096 + ell_serial + serial_k2_non_init_b - 1,
                })),
                ('s3_v17_c2_O_eq_L_peak1_seen3_K2_needs_K3_refused', lambda s, c: c['controls']['c2']['observer'].update({
                    'last_parallel_worker_seen_ns': 1_300_000_000, 'orphan_last_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 2_300_000_000, 'last_live_ns': 2_300_000_000,
                    'container_exit_ns': 2_350_000_000,
                    'accepted_live_ticks': 3, 'live_ticks': 3, 'active_parallel_peak': 1, 'seen_worker_count': 3,
                    'max_pids_seen': 2, 'pids_current_max': 2,
                })),
                ('s3_v17_c1_F4_eq_L_eq_Tlast_dir_loss_H817_needs_825_refused', lambda s, c: c['controls']['c1']['observer'].update({
                    'four_workers_first_seen_ns': 2_200_000_000, 'last_parallel_worker_seen_ns': 2_200_000_000,
                    'last_live_ns': 2_200_000_000, 'container_exit_ns': 2_250_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit',
                    'exit_tail_gap_ms': 50.0, 'final_procs_empty': None,
                    'observer_max_tick_bytes': q_c1_four,  # 817 < 825
                    'observer_bytes_read': 16384,
                })),
                ('s3_v17_c1_F4_eq_L_eq_Tlast_dir_loss_H824_short_by_1_refused', lambda s, c: c['controls']['c1']['observer'].update({
                    'four_workers_first_seen_ns': 2_200_000_000, 'last_parallel_worker_seen_ns': 2_200_000_000,
                    'last_live_ns': 2_200_000_000, 'container_exit_ns': 2_250_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit',
                    'exit_tail_gap_ms': 50.0, 'final_procs_empty': None,
                    'observer_max_tick_bytes': q_c1_four + base_last_live_extra - 1,  # 824 < 825
                    'observer_bytes_read': 16384,
                })),
                ('s3_v17_cand_N2_A2_F4_eq_L_R1_H4096_plus_304_ineligible_retry_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                    'container_exit_ns': 1_350_000_000,
                    'live_ticks': 2, 'accepted_live_ticks': 2, 'recensus_count': 1, 'seen_worker_count': 5,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_cand + f_min_cand + 4096 + q_google,
                })),
                ('s3_v17_cand_N2_A2_F4_eq_L_R1_H4096_plus_347_short_by_1_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                    'container_exit_ns': 1_350_000_000,
                    'live_ticks': 2, 'accepted_live_ticks': 2, 'recensus_count': 1, 'seen_worker_count': 5,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_cand + f_min_cand + 4096 + q_google + recensus_p1_b - 1,
                })),
                ('s3_v17_cand_N_eq_A_R0_K512_H380601_unavailable_pass2_refused', lambda s, c: (
                    c['launches']['root'].update({
                        'live_ticks': pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks,
                        'accepted_live_ticks': pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks,
                        'observed_peaks': {'memory.peak': '761856', 'pids.peak': '512', 'cpu.stat': 'usage_usec 4371'},
                        'max_pids_seen': 512, 'pids_current_max': 512,
                        'observer_max_tick_bytes': tick_eof_512,  # 380,601 > 372,410
                        'observer_bytes_read': s_max_cand + f_max_cand + (v_cand - 1),
                        'last_live_ns': 1_201_000_000_000, 'container_exit_ns': 1_201_050_000_000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 1_220_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('s3_v17_cand_N_eq_A_R0_K512_H372411_plus1_refused', lambda s, c: (
                    c['launches']['root'].update({
                        'live_ticks': pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks,
                        'accepted_live_ticks': pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks,
                        'observed_peaks': {'memory.peak': '761856', 'pids.peak': '512', 'cpu.stat': 'usage_usec 4371'},
                        'max_pids_seen': 512, 'pids_current_max': 512,
                        'observer_max_tick_bytes': tick_eof_512_r0 + 1,  # 372,411 > 372,410
                        'observer_bytes_read': s_max_cand + f_max_cand + (v_cand - 1),
                        'last_live_ns': 1_201_000_000_000, 'container_exit_ns': 1_201_050_000_000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 1_220_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('s3_v17_serial_N_eq_A_R0_K256_H176185_unavailable_pass2_refused', lambda s, c: s['launches']['root'].update({
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '256', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 256, 'pids_current_max': 256,
                    'observer_max_tick_bytes': tick_eof_256,  # 176,185 > 172,090
                    'observer_bytes_read': s_min_sroot + f_min_sroot + tick_eof_256 + 3 * ell_serial + 64,
                })),
                ('s3_v17_serial_N_eq_A_R0_K256_H172091_plus1_refused', lambda s, c: s['launches']['root'].update({
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '256', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 256, 'pids_current_max': 256,
                    'observer_max_tick_bytes': tick_eof_256_r0 + 1,  # 172,091 > 172,090
                    'observer_bytes_read': s_min_sroot + f_min_sroot + tick_eof_256_r0 + 1 + 3 * ell_serial + 64,
                })),
                ('s3_v17_serial_N_eq_A_R0_K2_H10104_exceeds_k2_slots_refused', lambda s, c: s['launches']['root'].update({
                    'observer_max_tick_bytes': tick_eof_256_r0_k2 + 1,  # 10,104 > 10,103
                    'observer_bytes_read': s_min_sroot + f_min_sroot + tick_eof_256_r0_k2 + 1 + 3 * ell_serial + 64,
                })),
                # S3 v18 isolated forced partial-retry placement refusals (Attempt 1 cannot retry -> R > A - 1 forces partial retries >= 86 B each)
                ('s3_v18_serial_N2_A1_R1_H4096_plus_43_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_250_000_000,
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 4096 + serial_k2_non_init_b,
                })),
                ('s3_v18_serial_N2_A1_R1_H4096_plus_85_short_by_1_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_250_000_000,
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 4096 + partial_retry_b - 1,
                })),
                ('s3_v18_serial_N3_A1_R2_H4096_plus_171_short_by_1_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 3, 'accepted_live_ticks': 1, 'recensus_count': 2,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_500_000_000,
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 4096 + 2 * partial_retry_b - 1,
                })),
                ('s3_v18_c1_N2_A1_R1_H4096_plus_85_short_by_1_refused', lambda s, c: c['controls']['c1']['observer'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_250_000_000,
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_c1 + f_min_c1 + 4096 + partial_retry_b - 1,
                })),
                ('s3_v18_cand_N3_A2_R2_H4096_plus_433_short_by_1_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                    'container_exit_ns': 1_550_000_000,
                    'live_ticks': 3, 'accepted_live_ticks': 2, 'recensus_count': 2, 'seen_worker_count': 5,
                    'memory_current_max': 5,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_cand + f_min_cand + 4096 + q_google + recensus_p1_b + partial_retry_b - 1,
                })),
                ('s3_v18_serial_N4_A2_R2_K5_H229_placement_b_no_acc_retry_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 4, 'accepted_live_ticks': 2, 'recensus_count': 2,
                    'last_live_ns': 1_500_000_000, 'container_exit_ns': 2_000_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '5', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 5, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': ell_serial + serial_k2_non_init_b,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + (ell_serial + serial_k2_non_init_b) + 2 * ell_serial + serial_k2_non_init_b + partial_retry_b - 1,
                })),
                # S3 v19 isolated partial-census/retry overlap, Placement B1/B2 witness, unreachable-K, and retry-chain refusals
                ('s3_v19_serial_N3_A1_R1_K2_H186_live315_overlap_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 3, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_500_000_000,
                    'max_pids_seen': 2, 'pids_current_max': 1, 'memory_current_max': 5,
                    'observer_max_tick_bytes': ell_serial,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 315,
                })),
                ('s3_v19_serial_N3_A1_R1_K2_H186_live356_short_by_1_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 3, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_500_000_000,
                    'max_pids_seen': 2, 'pids_current_max': 1, 'memory_current_max': 5,
                    'observer_max_tick_bytes': ell_serial,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 356,
                })),
                ('s3_v19_serial_N3_A1_R1_K4_H186_live442_short_by_1_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 3, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_500_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '4', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 4, 'pids_current_max': 1, 'memory_current_max': 5,
                    'observer_max_tick_bytes': ell_serial,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 442,
                })),
                ('s3_v19_serial_N4_A2_R2_K5_H229_unreachable_K_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 4, 'accepted_live_ticks': 2, 'recensus_count': 2,
                    'last_live_ns': 1_500_000_000, 'container_exit_ns': 2_000_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '5', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 5, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': ell_serial + serial_k2_non_init_b,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 900,
                })),
                ('s3_v19_serial_N3_A1_R2_H4096_plus_214_chain_child_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 3, 'accepted_live_ticks': 1, 'recensus_count': 2,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_500_000_000,
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 4096 + 2 * partial_retry_b + serial_k2_non_init_b - 1,
                })),
                ('s3_v19_serial_N4_A2_R1_K6_H257_b1_live714_short_by_1_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 4, 'accepted_live_ticks': 2, 'recensus_count': 1,
                    'last_live_ns': 1_500_000_000, 'container_exit_ns': 2_000_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '6', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 6, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 257,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 714,
                })),
                ('s3_v19_serial_N3_A2_R2_K2_H230_non_chaining_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 3, 'accepted_live_ticks': 2, 'recensus_count': 2,
                    'last_live_ns': 1_500_000_000, 'container_exit_ns': 1_750_000_000,
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 230,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 650,
                })),
                # S3 v20 isolated refusals: Tick-A child+retained peaks (H=229/236), forced partial > N-A (H=826/869),
                # C1 later-worker borrow (W=4390/4475), single-pass ceiling reused on Attempt 1 (B=200000 / UB+1), and non-chaining 629
                ('s3_v20_serial_N2_A1_R1_K4_dirloss_H229_needs_237_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_250_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit',
                    'exit_tail_gap_ms': 250.0, 'final_procs_empty': None,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '4', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 4, 'pids_current_max': 4, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 229, 'observer_bytes_read': 6500,
                })),
                ('s3_v20_serial_N2_A1_R1_K4_dirloss_H236_short_by_1_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_250_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit',
                    'exit_tail_gap_ms': 250.0, 'final_procs_empty': None,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '4', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 4, 'pids_current_max': 4, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 236, 'observer_bytes_read': 6500,
                })),
                ('s3_v20_cand_N3_A3_R2_seen6_H826_no_partial_slot_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                    'container_exit_ns': 1_650_000_000,
                    'live_ticks': 3, 'accepted_live_ticks': 3, 'recensus_count': 2, 'seen_worker_count': 6,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 826, 'observer_bytes_read': 24000,
                })),
                ('s3_v20_cand_N3_A3_R2_seen6_H869_short_by_1_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                    'container_exit_ns': 1_650_000_000,
                    'live_ticks': 3, 'accepted_live_ticks': 3, 'recensus_count': 2, 'seen_worker_count': 6,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 869, 'observer_bytes_read': 24000,
                })),
                ('s3_v20_cand_N4_A4_R3_seen6_H869_attempt1_distinct_from_f4_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                    'container_exit_ns': 1_650_000_000,
                    'live_ticks': 4, 'accepted_live_ticks': 4, 'recensus_count': 3, 'seen_worker_count': 6,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 869, 'observer_bytes_read': 24000,
                })),
                ('s3_v20_c1_N3_A3_R2_F4_eq_Tlast_W4390_refused', lambda s, c: c['controls']['c1']['observer'].update({
                    'four_workers_first_seen_ns': 2_200_000_000, 'last_parallel_worker_seen_ns': 2_200_000_000,
                    'last_live_ns': 2_200_000_000, 'container_exit_ns': 2_250_000_000,
                    'live_ticks': 3, 'accepted_live_ticks': 3, 'recensus_count': 2,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_c1 + f_min_c1 + 4390,
                })),
                ('s3_v20_c1_N3_A3_R2_F4_eq_Tlast_W4475_short_by_1_refused', lambda s, c: c['controls']['c1']['observer'].update({
                    'four_workers_first_seen_ns': 2_200_000_000, 'last_parallel_worker_seen_ns': 2_200_000_000,
                    'last_live_ns': 2_200_000_000, 'container_exit_ns': 2_250_000_000,
                    'live_ticks': 3, 'accepted_live_ticks': 3, 'recensus_count': 2,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_c1 + f_min_c1 + 4475,
                })),
                ('s3_v20_serial_N2_A2_R1_K2_H100000_B200000_single_pass_ub_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 2, 'recensus_count': 1,
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 100_000, 'observer_bytes_read': 200_000,
                })),
                ('s3_v20_serial_N2_A2_R1_K2_H100000_ub_plus1_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 2, 'recensus_count': 1,
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 100_000,
                    'observer_bytes_read': (l_sroot + s_other_max_b) + (pcg.SERIAL_ROOT_PROFILE.final_reserve_b - final_eof_slots) + tick_eof_256_r0_k2 + 100_000 + 1,
                })),
                ('s3_v20_serial_N4_A2_R2_K2_H230_live629_short_by_1_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 4, 'accepted_live_ticks': 2, 'recensus_count': 2,
                    'last_live_ns': 1_500_000_000, 'container_exit_ns': 2_000_000_000,
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 230,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 629,
                })),
                # S3 v21 isolated refusals: eligible-tick K placement, strict predecessor child, pigeonhole extra-slot, and partial read-stage ceilings
                ('s3_v21_cand_N2_A2_R0_K15_H826_no_bare_filler_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000, 'container_exit_ns': 1_650_000_000,
                    'live_ticks': 2, 'accepted_live_ticks': 2, 'recensus_count': 0, 'seen_worker_count': 5,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '15', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 15, 'pids_current_max': 15, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 826, 'observer_bytes_read': 24000,
                })),
                ('s3_v21_cand_N2_A2_R0_K15_H862_short_by_1_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000, 'container_exit_ns': 1_650_000_000,
                    'live_ticks': 2, 'accepted_live_ticks': 2, 'recensus_count': 0, 'seen_worker_count': 5,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '15', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 15, 'pids_current_max': 15, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 862, 'observer_bytes_read': 24000,
                })),
                ('s3_v21_cand_N2_A2_R1_K14_H863_forced_G_retry_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000, 'container_exit_ns': 1_650_000_000,
                    'live_ticks': 2, 'accepted_live_ticks': 2, 'recensus_count': 1, 'seen_worker_count': 5,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '14', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 14, 'pids_current_max': 14, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 863, 'observer_bytes_read': 24000,
                })),
                ('s3_v21_c1_N1_A1_R0_K6_H817_only_F4_refused', lambda s, c: c['controls']['c1']['observer'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_050_000_000,
                    'live_ticks': 1, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '6', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 6, 'pids_current_max': 6, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 817, 'observer_bytes_read': 15000,
                })),
                ('s3_v21_c1_N1_A1_R0_K6_H859_short_by_1_refused', lambda s, c: c['controls']['c1']['observer'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_050_000_000,
                    'live_ticks': 1, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '6', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 6, 'pids_current_max': 6, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 859, 'observer_bytes_read': 15000,
                })),
                ('s3_v21_c2_GP3_14_N3_A3_R0_OeqL_K4_H360_no_filler_refused', lambda s, c: c['controls']['c2']['observer'].update({
                    'active_parallel_peak': 1, 'seen_worker_count': 3,
                    'last_parallel_worker_seen_ns': 1_500_000_000, 'orphan_last_seen_ns': 1_500_000_000,
                    'google_serial_first_seen_ns': 2_000_000_000, 'last_live_ns': 2_000_000_000, 'container_exit_ns': 2_600_000_000,
                    'live_ticks': 3, 'accepted_live_ticks': 3, 'recensus_count': 0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '4', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 4, 'pids_current_max': 4, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 360, 'observer_bytes_read': 15000,
                })),
                ('s3_v21_c2_GP3_14_N3_A3_R0_OeqL_K4_H383_short_by_1_refused', lambda s, c: c['controls']['c2']['observer'].update({
                    'active_parallel_peak': 1, 'seen_worker_count': 3,
                    'last_parallel_worker_seen_ns': 1_500_000_000, 'orphan_last_seen_ns': 1_500_000_000,
                    'google_serial_first_seen_ns': 2_000_000_000, 'last_live_ns': 2_000_000_000, 'container_exit_ns': 2_600_000_000,
                    'live_ticks': 3, 'accepted_live_ticks': 3, 'recensus_count': 0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '4', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 4, 'pids_current_max': 4, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 383, 'observer_bytes_read': 15000,
                })),
                ('s3_v21_cand_GP3_15_N3_A3_F4ltLltG_seen9_R2_H843_pigeonhole_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000, 'container_exit_ns': 1_650_000_000,
                    'live_ticks': 3, 'accepted_live_ticks': 3, 'recensus_count': 2, 'seen_worker_count': 9,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 843, 'observer_bytes_read': 24000,
                })),
                ('s3_v21_cand_N4_A3_R2_K5_H826_W1343_partial_credit_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000, 'container_exit_ns': 1_900_000_000,
                    'live_ticks': 4, 'accepted_live_ticks': 3, 'recensus_count': 2, 'seen_worker_count': 5,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 826,
                    'observer_bytes_read': s_min_cand + f_min_cand + 1343,
                })),
                ('s3_v21_cand_N4_A3_R2_K5_H826_W1384_short_by_1_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000, 'container_exit_ns': 1_900_000_000,
                    'live_ticks': 4, 'accepted_live_ticks': 3, 'recensus_count': 2, 'seen_worker_count': 5,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 826,
                    'observer_bytes_read': s_min_cand + f_min_cand + 1384,
                })),
                ('s3_v21_cand_N4800_A4799_R0_K512_H380601_partial_stage_refused', lambda s, c: (
                    c['launches']['root'].update({
                        'live_ticks': pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks,
                        'accepted_live_ticks': pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks - 1,
                        'observed_peaks': {'memory.peak': '761856', 'pids.peak': '512', 'cpu.stat': 'usage_usec 4371'},
                        'max_pids_seen': 512, 'pids_current_max': 512, 'recensus_count': 0,
                        'observer_max_tick_bytes': tick_eof_512,
                        'observer_bytes_read': s_max_cand + f_max_cand + v_cand,
                        'last_live_ns': 1_201_000_000_000, 'container_exit_ns': 1_201_250_000_000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 1_220_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('s3_v21_c1_N2_A1_R1_K512_H380601_no_acc_retry_refused', lambda s, c: c['controls']['c1']['observer'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_250_000_000,
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '512', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 512, 'pids_current_max': 512, 'memory_current_max': 5,
                    'observer_max_tick_bytes': tick_eof_512,
                    'observer_bytes_read': s_min_c1 + f_min_c1 + tick_eof_512 + partial_retry_b + 64,
                })),
                # S3 v22 exact serial_root 3-zone solver refusals (W-1 and witness-underpricing boundaries)
                ('s3_v22_serial_A2_P0_R1_K4_H323_W552_short_by_1_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 2, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_050_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '4', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 4, 'pids_current_max': 4, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 323,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 552,
                })),
                ('s3_v22_serial_A2_P0_dl_R0_K2_H230_W423_short_by_1_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 2, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_050_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit',
                    'exit_tail_gap_ms': 50.0, 'final_procs_empty': None,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 230,
                    'observer_bytes_read': s_min_sroot + 423,
                })),
                ('s3_v22_serial_A2_P2_dl_R1_K2_H229_W509_and_585_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 4, 'accepted_live_ticks': 2, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_500_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit',
                    'exit_tail_gap_ms': 500.0, 'final_procs_empty': None,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 229,
                    'observer_bytes_read': s_min_sroot + 585,
                })),
                ('s3_v22_serial_A2_P2_dl_R1_K4_H229_W671_short_by_1_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 4, 'accepted_live_ticks': 2, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_500_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit',
                    'exit_tail_gap_ms': 500.0, 'final_procs_empty': None,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '4', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 4, 'pids_current_max': 4, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 229,
                    'observer_bytes_read': s_min_sroot + 671,
                })),
                # S3/G6 v23 isolated refusals (partial read-stage & predecessor dependency, metric-digit witness,
                # distinct roster packing & repeat, timed k_pre upper bound, controller packing/Attempt-1/dir_loss tail)
                ('s3_v23_serial_N2_A1_K1_R0_H100000_unreachable_partial_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_300_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '1', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 100000,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 100186,
                })),
                ('s3_v23_serial_N2_A1_K2_R0_H12000_W12228_missing_pred_child_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_300_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 12000,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 12228,
                })),
                ('s3_v23_serial_GP3_9_mem10_W1001_partial_hides_metric_digit_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 5, 'accepted_live_ticks': 4, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_300_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '6', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 6, 'pids_current_max': 2, 'memory_current_max': 10,
                    'observer_max_tick_bytes': 257,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 1001,
                })),
                ('s3_v23_cand_seen13_H815_two_group_pack_impossible_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_500_000_000,
                    'google_serial_first_seen_ns': 1_800_000_000, 'last_live_ns': 1_800_000_000,
                    'container_exit_ns': 1_850_000_000,
                    'live_ticks': 4, 'accepted_live_ticks': 4, 'recensus_count': 0, 'seen_worker_count': 13,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 815,
                    'observer_bytes_read': s_min_cand + f_min_cand + 2729,
                })),
                ('s3_v23_cand_seen5_repeat_four_names_W1396_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_sonar_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                    'container_exit_ns': 1_650_000_000,
                    'live_ticks': 3, 'accepted_live_ticks': 3, 'recensus_count': 0, 'seen_worker_count': 5,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 800,
                    'observer_bytes_read': s_min_cand + f_min_cand + 1396,
                })),
                ('g6_v23_cand_timed_1s_R2_W1846_forced_kpre1_filler_child_refused', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                        'container_exit_ns': 1_650_000_000,
                        'live_ticks': 4, 'accepted_live_ticks': 4, 'recensus_count': 2, 'seen_worker_count': 7,
                        'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                        'observer_max_tick_bytes': 826,
                        'observer_bytes_read': s_min_cand + f_min_cand + 1846,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 1_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('s3_v23_cand_seen12_H809_pigeonhole_impossible_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                    'container_exit_ns': 1_650_000_000,
                    'live_ticks': 4, 'accepted_live_ticks': 4, 'recensus_count': 0, 'seen_worker_count': 12,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 809,
                    'observer_bytes_read': s_min_cand + f_min_cand + 2600,
                })),
                ('s3_v23_cand_seen9_K15_H809_phantom_filler_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                    'container_exit_ns': 1_650_000_000,
                    'live_ticks': 4, 'accepted_live_ticks': 4, 'recensus_count': 0, 'seen_worker_count': 9,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '15', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 15, 'pids_current_max': 15, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 809,
                    'observer_bytes_read': s_min_cand + (f_min_cand + 1) + 2700,
                })),
                ('s3_v23_cand_seen9_K15_R3_H838_coupled_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                    'container_exit_ns': 1_650_000_000,
                    'live_ticks': 4, 'accepted_live_ticks': 4, 'recensus_count': 3, 'seen_worker_count': 9,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '15', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 15, 'pids_current_max': 15, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 838,
                    'observer_bytes_read': s_min_cand + (f_min_cand + 1) + 2800,
                })),
                ('s3_v23_cand_seen12_R2_H837_att1_conflation_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_250_000_000,
                    'google_serial_first_seen_ns': 1_500_000_000, 'last_live_ns': 1_500_000_000,
                    'container_exit_ns': 1_550_000_000,
                    'live_ticks': 4, 'accepted_live_ticks': 4, 'recensus_count': 2, 'seen_worker_count': 12,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 837,
                    'observer_bytes_read': s_min_cand + f_min_cand + 2700,
                })),
                ('s3_v23_cand_A3_R2_dirloss_Lm750_H1054_att1_filler_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                    'container_exit_ns': 1_650_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit', 'final_procs_empty': None, 'exit_tail_gap_ms': 50.0,
                    'live_ticks': 3, 'accepted_live_ticks': 3, 'recensus_count': 2, 'seen_worker_count': 5,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '5', 'cpu.stat': 'usage_usec 4371\n' + ''.join(f'k{i:03d} 0\n' for i in range(104)) + 'user_usec 44\n'},
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 1054,
                    'observer_bytes_read': s_min_cand + 2200,
                })),
                ('s3_v23_c1_A2_P1_R1_dirloss_Lm750_H875_tail_child_refused', lambda s, c: c['controls']['c1']['observer'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'last_live_ns': 1_300_000_000, 'container_exit_ns': 1_600_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit', 'final_procs_empty': None, 'exit_tail_gap_ms': 300.0,
                    'live_ticks': 3, 'accepted_live_ticks': 2, 'recensus_count': 1,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '5', 'cpu.stat': 'usage_usec 4371\n' + ''.join(f'k{i:03d} 0\n' for i in range(104)) + 'user_usec 44\n'},
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 875, 'observer_bytes_read': s_min_c1 + 2000,
                })),
                ('s3_v23_cand_A3_P1_R2_dirloss_Lm750_H875_tail_child_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_600_000_000,
                    'container_exit_ns': 1_900_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit', 'final_procs_empty': None, 'exit_tail_gap_ms': 300.0,
                    'live_ticks': 4, 'accepted_live_ticks': 3, 'recensus_count': 2, 'seen_worker_count': 5,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '5', 'cpu.stat': 'usage_usec 4371\n' + ''.join(f'k{i:03d} 0\n' for i in range(104)) + 'user_usec 44\n'},
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 875, 'observer_bytes_read': s_min_cand + 2500,
                })),
                ('s3_v23_c2_A4_P1_R3_dirloss_Lm750_H875_tail_child_refused', lambda s, c: c['controls']['c2']['observer'].update({
                    'active_parallel_peak': 1, 'seen_worker_count': 2,
                    'last_parallel_worker_seen_ns': 1_000_000_000, 'orphan_last_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_900_000_000,
                    'container_exit_ns': 2_500_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit', 'final_procs_empty': None, 'exit_tail_gap_ms': 600.0,
                    'live_ticks': 5, 'accepted_live_ticks': 4, 'recensus_count': 3,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371\n' + ''.join(f'k{i:03d} 0\n' for i in range(104)) + 'user_usec 44\n'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 875, 'observer_bytes_read': s_min_c2 + 2500,
                })),
                # S3/G6 v24 isolated refusals (Named S3-A, Named S3-B / AGY S-P2-1, Named G6, AGY G-P2-1, AGY S-P2-2)
                ('s3_v24_serial_S3A_N2_A1_K2_R1_H175000_post_exit_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_300_000_000,
                    'exit_tail_scope': 'post_exit_before_cgroup_teardown', 'final_procs_empty': True, 'exit_tail_gap_ms': 0.0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 175000,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 175300,
                })),
                ('s3_v24_serial_S3A_N2_A1_K2_R1_H171839_post_exit_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_300_000_000,
                    'exit_tail_scope': 'post_exit_before_cgroup_teardown', 'final_procs_empty': True, 'exit_tail_gap_ms': 0.0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 171839,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 172100,
                })),
                ('s3_v24_serial_S3A_aggB_N3_A1_K1_H9081_post_exit_over_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 3, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_600_000_000,
                    'exit_tail_scope': 'post_exit_before_cgroup_teardown', 'final_procs_empty': True, 'exit_tail_gap_ms': 0.0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '1', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 9081,
                    'observer_bytes_read': role_cmd_lens['serial_root'] + pcg.STARTUP_OTHER_MAX_STRICT_EOF_B + pcg.SERIAL_ROOT_PROFILE.final_reserve_b - pcg.FINAL_STRICT_EOF_SLOTS + 9081 + 2 * 4734 + 1,
                })),
                ('s3_v24_cand_S3B_E15_4bin_H810_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_780_000_000,
                    'google_serial_first_seen_ns': 2_080_000_000, 'last_live_ns': 2_080_000_000,
                    'container_exit_ns': 2_130_000_000,
                    'live_ticks': 6, 'accepted_live_ticks': 6, 'recensus_count': 0, 'seen_worker_count': 20,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 810,
                    'observer_bytes_read': s_min_cand + f_min_cand + 4500,
                })),
                ('s3_v24_cand_S3B_E15_4bin_H818_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_780_000_000,
                    'google_serial_first_seen_ns': 2_080_000_000, 'last_live_ns': 2_080_000_000,
                    'container_exit_ns': 2_130_000_000,
                    'live_ticks': 6, 'accepted_live_ticks': 6, 'recensus_count': 0, 'seen_worker_count': 20,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 818,
                    'observer_bytes_read': s_min_cand + f_min_cand + 4500,
                })),
                ('s3_v24_cand_S3B_E19_5bin_H822_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 2_050_000_000,
                    'google_serial_first_seen_ns': 2_350_000_000, 'last_live_ns': 2_350_000_000,
                    'container_exit_ns': 2_400_000_000,
                    'live_ticks': 7, 'accepted_live_ticks': 7, 'recensus_count': 0, 'seen_worker_count': 24,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 822,
                    'observer_bytes_read': s_min_cand + f_min_cand + 5300,
                })),
                ('s3_v24_cand_S3B_E27_7bin_H826_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 2_550_000_000,
                    'google_serial_first_seen_ns': 2_850_000_000, 'last_live_ns': 2_850_000_000,
                    'container_exit_ns': 2_900_000_000,
                    'live_ticks': 9, 'accepted_live_ticks': 9, 'recensus_count': 0, 'seen_worker_count': 32,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 826,
                    'observer_bytes_read': s_min_cand + f_min_cand + 7000,
                })),
                ('s3_v24_cand_S3B_E103_26bin_H851_refused', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 7_550_000_000,
                        'google_serial_first_seen_ns': 7_850_000_000, 'last_live_ns': 7_850_000_000,
                        'container_exit_ns': 7_900_000_000,
                        'live_ticks': 28, 'accepted_live_ticks': 28, 'recensus_count': 0, 'seen_worker_count': 108,
                        'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                        'observer_max_tick_bytes': 851,
                        'observer_bytes_read': s_min_cand + f_min_cand + 23500,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 9_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('s3_v24_cand_G6_A14_E32_R9_H864_forced_4retry_bins_refused', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 3_080_000_000,
                        'google_serial_first_seen_ns': 4_380_000_000, 'last_live_ns': 4_380_000_000,
                        'container_exit_ns': 4_430_000_000,
                        'live_ticks': 14, 'accepted_live_ticks': 14, 'recensus_count': 9, 'seen_worker_count': 37,
                        'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                        'observer_max_tick_bytes': 864,
                        'observer_bytes_read': 14500,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 3_600_000_000),
                    _recompute_arm_timings(c),
                )),
                ('s3_v24_c2_GP2_1_OgtL_p2_s3_A4_R3_H471_W1391_refused', lambda s, c: c['controls']['c2']['observer'].update({
                    'active_parallel_peak': 2, 'seen_worker_count': 3,
                    'last_parallel_worker_seen_ns': 1_000_000_000, 'orphan_last_seen_ns': 1_250_000_000,
                    'google_serial_first_seen_ns': 1_500_000_000, 'last_live_ns': 1_500_000_000,
                    'container_exit_ns': 2_500_000_000,
                    'live_ticks': 4, 'accepted_live_ticks': 4, 'recensus_count': 3,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '3', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 3, 'pids_current_max': 3, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 471,
                    'observer_bytes_read': s_min_c2 + f_min_c2 + 1391,
                })),
                ('s3_v25_serial_SP2_2_P2_R0_K2_H171710_termloss_ub_plus1_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 3, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_600_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit', 'final_procs_empty': None, 'exit_tail_gap_ms': 600.0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 171710,
                    'observer_bytes_read': role_cmd_lens['serial_root'] + pcg.STARTUP_OTHER_MAX_STRICT_EOF_B + pcg.SERIAL_ROOT_PROFILE.procs_max_b + 10103 + 171710 + 4606 + 1,
                })),
                ('s3_v25_dash_SP2_2_P2_R0_K2_H171710_termloss_ub_plus1_refused', lambda s, c: s['launches']['dashboard'].update({
                    'live_ticks': 3, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_600_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit', 'final_procs_empty': None, 'exit_tail_gap_ms': 600.0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 171710,
                    'observer_bytes_read': role_cmd_lens['serial_dashboard'] + pcg.STARTUP_OTHER_MAX_STRICT_EOF_B + pcg.SERIAL_DASHBOARD_PROFILE.procs_max_b + 10103 + 171710 + 4606 + 1,
                })),
                ('s3_v25_c1_SP2_2_P2_R0_K5_H343422_termloss_ub_plus1_refused', lambda s, c: c['controls']['c1']['observer'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_250_000_000,
                    'last_live_ns': 1_250_000_000, 'container_exit_ns': 1_850_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit', 'final_procs_empty': None, 'exit_tail_gap_ms': 600.0,
                    'live_ticks': 4, 'accepted_live_ticks': 2, 'recensus_count': 0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '5', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 343422,
                    'observer_bytes_read': role_cmd_lens['control_c1'] + pcg.STARTUP_OTHER_MAX_STRICT_EOF_B + pcg.CONTROL_C1_PROFILE.procs_max_b + 2 * 19309 + 343422 + 8702 + 1,
                })),
                ('s3_v25_cand_SP2_2_P2_R0_K5_H343422_termloss_ub_plus1_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_250_000_000, 'last_live_ns': 1_250_000_000,
                    'container_exit_ns': 1_850_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit', 'final_procs_empty': None, 'exit_tail_gap_ms': 600.0,
                    'live_ticks': 4, 'accepted_live_ticks': 2, 'recensus_count': 0, 'seen_worker_count': 5,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '5', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 343422,
                    'observer_bytes_read': role_cmd_lens['candidate_root'] + pcg.STARTUP_OTHER_MAX_STRICT_EOF_B + pcg.CANDIDATE_ROOT_PROFILE.procs_max_b + 2 * 19309 + 343422 + 8702 + 1,
                })),
                ('s3_v25_c2_SP2_2_P2_R0_K2_H343422_termloss_ub_plus1_refused', lambda s, c: c['controls']['c2']['observer'].update({
                    'active_parallel_peak': 1, 'seen_worker_count': 2,
                    'last_parallel_worker_seen_ns': 1_000_000_000, 'orphan_last_seen_ns': 1_250_000_000,
                    'google_serial_first_seen_ns': 1_500_000_000, 'last_live_ns': 1_500_000_000,
                    'container_exit_ns': 2_500_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit', 'final_procs_empty': None, 'exit_tail_gap_ms': 1000.0,
                    'live_ticks': 5, 'accepted_live_ticks': 3, 'recensus_count': 0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 343422,
                    'observer_bytes_read': role_cmd_lens['control_c2'] + pcg.STARTUP_OTHER_MAX_STRICT_EOF_B + pcg.CONTROL_C2_PROFILE.procs_max_b + 3 * 14710 + 343422 + 8702 + 1,
                })),
                # V25 isolated refusals: Named S3-A/S3-B/G6-A/G6-B + AGY S-P2-1/S-P2-2/S-P2-3 + converted resurrection fixtures
                ('s3_v25_serial_S3A_through_last_True_H176185_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 2, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_300_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit', 'final_procs_empty': True, 'exit_tail_gap_ms': 300.0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 176185,
                    'observer_bytes_read': s_min_sroot + 176500,
                })),
                ('s3_v25_serial_S3A_through_last_None_B_S_1000_4097_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 1, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_300_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit', 'final_procs_empty': None, 'exit_tail_gap_ms': 300.0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '1', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 1000,
                    'observer_bytes_read': role_cmd_lens['serial_root'] + pcg.STARTUP_OTHER_MAX_STRICT_EOF_B + pcg.SERIAL_ROOT_PROFILE.procs_max_b + 1000 + 1,
                })),
                ('s3_v25_serial_S3B_P3_R0_K2_H171710_359279_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 4, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_850_000_000,
                    'exit_tail_scope': 'post_exit_before_cgroup_teardown', 'final_procs_empty': True, 'exit_tail_gap_ms': 0.0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 171710,
                    'observer_bytes_read': role_cmd_lens['serial_root'] + pcg.STARTUP_OTHER_MAX_STRICT_EOF_B + pcg.SERIAL_ROOT_PROFILE.final_reserve_b - pcg.FINAL_STRICT_EOF_SLOTS + 359279,
                })),
                ('s3_v25_serial_S3B_P3_R0_K2_H171710_191026_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 4, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_850_000_000,
                    'exit_tail_scope': 'post_exit_before_cgroup_teardown', 'final_procs_empty': True, 'exit_tail_gap_ms': 0.0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 171710,
                    'observer_bytes_read': role_cmd_lens['serial_root'] + pcg.STARTUP_OTHER_MAX_STRICT_EOF_B + pcg.SERIAL_ROOT_PROFILE.final_reserve_b - pcg.FINAL_STRICT_EOF_SLOTS + 191026,
                })),
                ('s3_v25_serial_S3B_dirgone_P2_R1_H176185_plus1_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 3, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_600_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit', 'final_procs_empty': None, 'exit_tail_gap_ms': 600.0,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 176185,
                    'observer_bytes_read': role_cmd_lens['serial_root'] + pcg.STARTUP_OTHER_MAX_STRICT_EOF_B + pcg.SERIAL_ROOT_PROFILE.procs_max_b + 10103 + 176185 + 1,
                })),
                # Converted synthetic multi-partial resurrection fixtures (impossible on Linux PhaseBObserver)
                ('s3_v25_resurrect_N3_A1_R2_r_part2_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 3, 'accepted_live_ticks': 1, 'recensus_count': 2,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_500_000_000,
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 4096 + 2 * partial_retry_b + serial_k2_non_init_b,
                })),
                ('s3_v25_resurrect_N3_A1_R1_H186_reseed_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 3, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_500_000_000,
                    'max_pids_seen': 2, 'pids_current_max': 1, 'memory_current_max': 5,
                    'observer_max_tick_bytes': ell_serial,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + ell_serial + (init_procs_b + min_stat_b + serial_k2_non_init_b) + partial_retry_b,
                })),
                ('s3_v25_resurrect_N5_A2_R2_K5_H229_r_part2_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 5, 'accepted_live_ticks': 2, 'recensus_count': 2,
                    'last_live_ns': 1_500_000_000, 'container_exit_ns': 2_250_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '5', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 5, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': ell_serial + serial_k2_non_init_b,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + (ell_serial + serial_k2_non_init_b) + 2 * ell_serial + 2 * partial_retry_b + serial_k2_non_init_b,
                })),
                ('s3_v25_resurrect_N3_A1_R1_K4_H186_reseed_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 3, 'accepted_live_ticks': 1, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_500_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '4', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 4, 'pids_current_max': 1, 'memory_current_max': 5,
                    'observer_max_tick_bytes': ell_serial,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 443,
                })),
                ('s3_v25_resurrect_N4_A2_R1_K6_H257_live715_reseed_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 4, 'accepted_live_ticks': 2, 'recensus_count': 1,
                    'last_live_ns': 1_500_000_000, 'container_exit_ns': 2_000_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '6', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 6, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 257,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 715,
                })),
                ('s3_v25_resurrect_N4_A2_R2_K2_H230_reseed_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 4, 'accepted_live_ticks': 2, 'recensus_count': 2,
                    'last_live_ns': 1_500_000_000, 'container_exit_ns': 2_000_000_000,
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 230,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 630,
                })),
                ('s3_v25_resurrect_A2_P2_dl_R1_K2_H229_reseed_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 4, 'accepted_live_ticks': 2, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_500_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit', 'exit_tail_gap_ms': 500.0, 'final_procs_empty': None,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '2', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 229, 'observer_bytes_read': s_min_sroot + 586,
                })),
                ('s3_v25_resurrect_A2_P2_dl_R1_K4_H229_reseed_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 4, 'accepted_live_ticks': 2, 'recensus_count': 1,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_500_000_000,
                    'exit_tail_scope': 'through_last_live_sample_before_exit', 'exit_tail_gap_ms': 500.0, 'final_procs_empty': None,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '4', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 4, 'pids_current_max': 4, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 229, 'observer_bytes_read': s_min_sroot + 672,
                })),
                # Whole-field metric indivisibility (Named G6-A + AGY S-P2-3 across all 5 roles)
                ('s3_v25_serial_G6A_H189_W190_mem12345_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 1, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_050_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '1', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 12345,
                    'observer_max_tick_bytes': 189, 'observer_bytes_read': s_min_sroot + f_min_sroot + 190,
                })),
                ('s3_v25_serial_G6A_H189_W192_mem12345_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 1, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_050_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '1', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 12345,
                    'observer_max_tick_bytes': 189, 'observer_bytes_read': s_min_sroot + f_min_sroot + 192,
                })),
                ('s3_v25_serial_SP2_3_H194_W202_mem2G_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 1, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_050_000_000,
                    'observed_peaks': {'memory.peak': '2000000000', 'pids.peak': '1', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 2_000_000_000,
                    'observer_max_tick_bytes': 194, 'observer_bytes_read': s_min_sroot + (f_min_sroot + 4) + 202,
                })),
                ('s3_v25_dash_SP2_3_H194_W202_mem2G_refused', lambda s, c: s['launches']['dashboard'].update({
                    'live_ticks': 1, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_050_000_000,
                    'observed_peaks': {'memory.peak': '2000000000', 'pids.peak': '1', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 2_000_000_000,
                    'observer_max_tick_bytes': 194, 'observer_bytes_read': s_min_dash + (f_min_dash + 4) + 202,
                })),
                ('s3_v25_cand_SP2_3_H802_W1114_mem4G_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                    'container_exit_ns': 1_350_000_000,
                    'live_ticks': 2, 'accepted_live_ticks': 2, 'recensus_count': 0, 'seen_worker_count': 5,
                    'observed_peaks': {'memory.peak': '4000000000', 'pids.peak': '5', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 4_000_000_000,
                    'observer_max_tick_bytes': 802, 'observer_bytes_read': s_min_cand + (f_min_cand + 4) + 1114,
                })),
                ('s3_v25_c1_SP2_3_H825_W833_mem4G_refused', lambda s, c: c['controls']['c1']['observer'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_050_000_000,
                    'live_ticks': 1, 'accepted_live_ticks': 1, 'recensus_count': 0,
                    'observed_peaks': {'memory.peak': '4000000000', 'pids.peak': '5', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 4_000_000_000,
                    'observer_max_tick_bytes': 825, 'observer_bytes_read': s_min_c1 + (f_min_c1 + 4) + 833,
                })),
                ('s3_v25_c2_SP2_3_H479_W978_mem4G_refused', lambda s, c: c['controls']['c2']['observer'].update({
                    'active_parallel_peak': 2, 'seen_worker_count': 3,
                    'last_parallel_worker_seen_ns': 1_000_000_000, 'orphan_last_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                    'container_exit_ns': 2_650_000_000,
                    'live_ticks': 3, 'accepted_live_ticks': 3, 'recensus_count': 0,
                    'observed_peaks': {'memory.peak': '4000000000', 'pids.peak': '3', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 3, 'pids_current_max': 3, 'memory_current_max': 4_000_000_000,
                    'observer_max_tick_bytes': 479, 'observer_bytes_read': s_min_c2 + (f_min_c2 + 4) + 978,
                })),
                # Named G6-B nonnegative clock origin & controller k_pre_origin_max
                ('s3_v25_serial_G6B_A10_t1s_E1p3s_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 10, 'accepted_live_ticks': 10, 'recensus_count': 0,
                    'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_300_000_000,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': '1', 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 1000, 'observer_bytes_read': 16384,
                })),
                ('s3_v25_cand_G6B_kpre_origin_overflow_refused', lambda s, c: c['launches']['root'].update({
                    'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                    'four_workers_first_seen_ns': 200_000_000, 'last_parallel_worker_seen_ns': 200_000_000,
                    'google_serial_first_seen_ns': 500_000_000, 'last_live_ns': 500_000_000,
                    'container_exit_ns': 550_000_000,
                    'live_ticks': 3, 'accepted_live_ticks': 3, 'recensus_count': 0, 'seen_worker_count': 5,
                    'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 1000, 'observer_bytes_read': 24000,
                })),
                # AGY S-P2-1 forged fast refusals (previously hung unbounded in V24)
                ('s3_v25_cand_SP2_1_E103_m29_H839_fast_refused', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 8_250_000_000,
                        'google_serial_first_seen_ns': 8_750_000_000, 'last_live_ns': 8_750_000_000,
                        'container_exit_ns': 8_800_000_000,
                        'live_ticks': 31, 'accepted_live_ticks': 31, 'recensus_count': 0, 'seen_worker_count': 108,
                        'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                        'observer_max_tick_bytes': 839, 'observer_bytes_read': s_min_cand + f_min_cand + 24000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 12_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('s3_v25_cand_SP2_1_E40_m11_H828_fast_refused', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_names': ['test_ci.py', 'test_lockcmp.py', 'test_oc_dns.py', 'test_oc_net.py'],
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 3_750_000_000,
                        'google_serial_first_seen_ns': 4_250_000_000, 'last_live_ns': 4_250_000_000,
                        'container_exit_ns': 4_300_000_000,
                        'live_ticks': 13, 'accepted_live_ticks': 13, 'recensus_count': 0, 'seen_worker_count': 45,
                        'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                        'observer_max_tick_bytes': 828, 'observer_bytes_read': s_min_cand + f_min_cand + 10000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 8_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('s3_v15_serial_k2_H185_no_census_room_refused', lambda s, c: s['launches']['root'].update({
                    'observer_max_tick_bytes': 185,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 4 * 185,
                })),
                ('s3_v16_serial_k1_H185_omits_live_init_procs_token_refused', lambda s, c: s['launches']['root'].update({
                    'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 185,
                    'observer_bytes_read': 16384,
                })),
                ('s3_v16_c1_H815_omits_live_init_census_token_refused', lambda s, c: c['controls']['c1']['observer'].update({
                    'observer_max_tick_bytes': 815,
                    'observer_bytes_read': 16384,
                })),
                ('s3_v16_c1_H816_short_by_1_of_817_refused', lambda s, c: c['controls']['c1']['observer'].update({
                    'observer_max_tick_bytes': q_c1_four - 1,
                    'observer_bytes_read': 16384,
                })),
                ('s3_v16_cand_H824_omits_live_init_census_token_refused', lambda s, c: c['launches']['root'].update({
                    'observer_max_tick_bytes': q_cand_four - 2,
                    'observer_bytes_read': 16384,
                })),
                ('s3_v16_c2_peak2_H469_omits_live_init_census_token_refused', lambda s, c: c['controls']['c2']['observer'].update({
                    'observer_max_tick_bytes': q_c2_peak2 - 2,
                    'observer_bytes_read': 16384,
                })),
                ('s3_v15_serial_k2_H228_short_by_1_refused', lambda s, c: s['launches']['root'].update({
                    'observer_max_tick_bytes': ell_serial + serial_k2_non_init_b - 1,
                    'observer_bytes_read': 16384,
                })),
                ('s3_v15_serial_k2_H229_mem_digits_short_by_1_refused', lambda s, c: s['launches']['root'].update({
                    'observer_max_tick_bytes': ell_serial + serial_k2_non_init_b,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + (ell_serial + serial_k2_non_init_b) + 3 * ell_serial + base_mem_extra - 1,
                })),
                ('s3_v15_serial_partial_N5_A4_k2_H186_short_by_1_refused', lambda s, c: s['launches']['root'].update({
                    'live_ticks': 5, 'accepted_live_ticks': 4, 'container_exit_ns': 2_450_000_000,
                    'memory_current_max': 5, 'observer_max_tick_bytes': ell_serial,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 4 * ell_serial + init_procs_b + min_stat_b + serial_k2_non_init_b - 1,
                })),
                ('s3_v15_serial_dir_loss_last_live_24B_H193_refused', lambda s, c: s['launches']['root'].update({
                    'exit_tail_scope': 'through_last_live_sample_before_exit',
                    'exit_tail_gap_ms': 50.0, 'final_procs_empty': None,
                    'observed_peaks': {'memory.peak': '524288', 'pids.peak': '1', 'cpu.stat': 'usage_usec 1000'},
                    'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 524288,
                    'observer_max_tick_bytes': ell_serial + 8 - 1,
                    'observer_bytes_read': 16384,
                })),
                ('s3_v15_serial_dir_loss_last_live_24B_B_short_by_1_refused', lambda s, c: s['launches']['root'].update({
                    'exit_tail_scope': 'through_last_live_sample_before_exit',
                    'exit_tail_gap_ms': 50.0, 'final_procs_empty': None,
                    'observed_peaks': {'memory.peak': '524288', 'pids.peak': '1', 'cpu.stat': 'usage_usec 1000'},
                    'max_pids_seen': 1, 'pids_current_max': 1, 'memory_current_max': 524288,
                    'observer_max_tick_bytes': ell_serial + 8,
                    'observer_bytes_read': s_min_sroot + 0 + (ell_serial + 8) + 3 * ell_serial + 5 - 1,
                })),
                ('s3_v15_recensus_equals_N4_empty_first_set_refused', lambda s, c: s['launches']['root'].update({
                    'recensus_count': 4,
                })),
                ('s3_v15_recensus_1_H229_short_by_1_refused', lambda s, c: s['launches']['root'].update({
                    'recensus_count': 1, 'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': ell_serial + recensus_p1_b - 1,
                    'observer_bytes_read': 16384,
                })),
                ('s3_v15_recensus_2_outside_H_short_by_1_refused', lambda s, c: s['launches']['root'].update({
                    'recensus_count': 2, 'max_pids_seen': 2, 'pids_current_max': 2, 'memory_current_max': 5,
                    'observer_max_tick_bytes': 4096,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 4096 + 3 * ell_serial + serial_k2_non_init_b + recensus_p1_b - 1,
                })),
                # S3 strong byte-pool isolated refusals (each isolates ONLY its own predicate with ample other fields)
                ('bp_cand_low_H_512_with_ample_B', lambda s, c: c['launches']['root'].update({
                    'observer_max_tick_bytes': 512, 'observer_bytes_read': 16384,
                })),
                ('bp_cand_low_H_qmax_minus_1_ample_B', lambda s, c: c['launches']['root'].update({
                    'observer_max_tick_bytes': q_cand_four - 1, 'observer_bytes_read': 16384,
                })),
                ('bp_c1_low_H_814_with_ample_B', lambda s, c: c['controls']['c1']['observer'].update({
                    'observer_max_tick_bytes': q_c1_four - 1, 'observer_bytes_read': 16384,
                })),
                ('bp_serial_root_low_H_184_ample_B', lambda s, c: s['launches']['root'].update({
                    'observer_max_tick_bytes': ell_serial - 1, 'observer_bytes_read': 16384,
                })),
                ('bp_h_zero', lambda s, c: c['launches']['root'].__setitem__('observer_max_tick_bytes', 0)),
                ('bp_b_eq_h_2048', lambda s, c: c['launches']['root'].update({
                    'observer_bytes_read': 2048, 'observer_max_tick_bytes': 2048,
                })),
                ('bp_cand_low_B_with_adequate_H', lambda s, c: c['launches']['root'].update({
                    'observer_max_tick_bytes': 2048,
                    'observer_bytes_read': s_min_cand + f_min_cand + 2048 + q_cand_other - 1,
                })),
                ('bp_final_scope_floor_violated', lambda s, c: c['launches']['root'].update({
                    'observer_max_tick_bytes': q_cand_four,
                    'observer_bytes_read': s_min_cand + f_min_cand + q_cand_four + q_cand_other - 1,
                })),
                ('bp_serial_root_b_below_min_by_1', lambda s, c: s['launches']['root'].update({
                    'observer_max_tick_bytes': 2048,
                    'observer_bytes_read': s_min_sroot + f_min_sroot + 2048 + 3 * ell_serial - 1,
                })),
                ('bp_dash_b_below_min_by_1', lambda s, c: c['launches']['dashboard'].update({
                    'observer_max_tick_bytes': 2048,
                    'observer_bytes_read': s_min_dash + f_min_dash + 2048 + 3 * ell_serial - 1,
                })),
                ('bp_c1_b_below_min_by_1', lambda s, c: c['controls']['c1']['observer'].update({
                    'observer_max_tick_bytes': 2048,
                    'observer_bytes_read': s_min_c1 + f_min_c1 + 2048 + q_c1_other - 1,
                })),
                ('bp_c2_b_below_min_by_1', lambda s, c: c['controls']['c2']['observer'].update({
                    'observer_max_tick_bytes': 2048,
                    'observer_bytes_read': s_min_c2 + f_min_c2 + 2048 + q_c2_other - 1,
                })),
                ('bp_cand_unused_startup_reserve_plus_1', lambda s, c: c['launches']['root'].update({
                    'live_ticks': 6, 'accepted_live_ticks': 4, 'container_exit_ns': 2_700_000_000,
                    'observer_max_tick_bytes': 2048,
                    'observer_bytes_read': s_max_cand + f_max_cand + 6 * 2048 + 1,
                })),
                ('bp_cand_fixed_live_pool_overflow_by_1', lambda s, c: (
                    c['launches']['root'].update({
                        'live_ticks': pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks,
                        'accepted_live_ticks': pcg.CANDIDATE_ROOT_PROFILE.max_live_ticks,
                        'observed_peaks': {'memory.peak': '761856', 'pids.peak': '512', 'cpu.stat': 'usage_usec 4371'},
                        'max_pids_seen': 512, 'pids_current_max': 512,
                        'observer_max_tick_bytes': tick_eof_512_r0,
                        'observer_bytes_read': s_max_cand + f_max_cand + v_cand,
                        'last_live_ns': 1_201_000_000_000, 'container_exit_ns': 1_201_050_000_000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 1_220_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('bp_cand_b_1mib_contradicts_4x2048', lambda s, c: c['launches']['root'].update({
                    'live_ticks': 4, 'accepted_live_ticks': 4, 'observer_max_tick_bytes': 2048,
                    'observer_bytes_read': 1_048_576,
                })),
                # S3 C2 observed-name identity implication: O <= L => seen_worker_count >= 3
                ('c2_O_eq_L_peak1_seen2_fails', lambda s, c: c['controls']['c2']['observer'].update({
                    'last_parallel_worker_seen_ns': 1_300_000_000, 'orphan_last_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 2_300_000_000, 'last_live_ns': 2_300_000_000,
                    'container_exit_ns': 2_350_000_000,
                    'accepted_live_ticks': 3, 'live_ticks': 3, 'active_parallel_peak': 1, 'seen_worker_count': 2,
                    'max_pids_seen': 2, 'pids_current_max': 2,
                })),
                ('c2_O_lt_L_peak1_seen2_fails', lambda s, c: c['controls']['c2']['observer'].update({
                    'orphan_last_seen_ns': 1_300_000_000, 'last_parallel_worker_seen_ns': 1_600_000_000,
                    'google_serial_first_seen_ns': 2_600_000_000, 'last_live_ns': 2_600_000_000,
                    'container_exit_ns': 2_650_000_000,
                    'accepted_live_ticks': 4, 'live_ticks': 4, 'active_parallel_peak': 1, 'seen_worker_count': 2,
                    'max_pids_seen': 2, 'pids_current_max': 2,
                })),
                # S3 worker-capacity isolated refusals (partial attempts must NOT grant worker capacity)
                ('wc_cand_coincident_A2_N4_P4_seen6_fails', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                    'container_exit_ns': 1_350_000_000,
                    'accepted_live_ticks': 2, 'live_ticks': 4, 'active_parallel_peak': 4, 'seen_worker_count': 6,
                })),
                ('wc_cand_distinct_tail_A3_N5_P4_seen6_fails', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_600_000_000,
                    'container_exit_ns': 1_650_000_000,
                    'accepted_live_ticks': 3, 'live_ticks': 5, 'active_parallel_peak': 4, 'seen_worker_count': 6,
                })),
                ('wc_c2_L_lt_O_A3_N5_P1_seen3_fails', lambda s, c: c['controls']['c2']['observer'].update({
                    'last_parallel_worker_seen_ns': 1_000_000_000, 'orphan_last_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                    'container_exit_ns': 1_650_000_000,
                    'accepted_live_ticks': 3, 'live_ticks': 5, 'active_parallel_peak': 1, 'seen_worker_count': 3,
                    'max_pids_seen': 2, 'pids_current_max': 2,
                })),
                ('wc_c2_L_lt_O_T_gt_G_A4_P1_seen3_fails', lambda s, c: c['controls']['c2']['observer'].update({
                    'last_parallel_worker_seen_ns': 1_000_000_000, 'orphan_last_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_900_000_000,
                    'container_exit_ns': 1_950_000_000,
                    'accepted_live_ticks': 4, 'live_ticks': 4, 'active_parallel_peak': 1, 'seen_worker_count': 3,
                    'max_pids_seen': 2, 'pids_current_max': 2,
                })),
                ('cand_acc_lt_4_distinct', lambda s, c: c['launches']['root'].update({'accepted_live_ticks': 3, 'live_ticks': 3})),
                ('cand_acc_lt_2_coincident', lambda s, c: c['launches']['root'].update({
                    'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                    'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                    'container_exit_ns': 1_350_000_000,
                    'accepted_live_ticks': 1, 'live_ticks': 2,
                })),
                ('c1_acc_lt_3_distinct', lambda s, c: c['controls']['c1']['observer'].update({'accepted_live_ticks': 2, 'live_ticks': 2})),
                ('c2_acc_lt_4_L_lt_O', lambda s, c: c['controls']['c2']['observer'].update({'accepted_live_ticks': 3, 'live_ticks': 3})),
                ('c2_acc_lt_4_L_gt_O', lambda s, c: c['controls']['c2']['observer'].update({
                    'orphan_last_seen_ns': 1_300_000_000, 'last_parallel_worker_seen_ns': 1_600_000_000,
                    'google_serial_first_seen_ns': 1_900_000_000, 'last_live_ns': 1_900_000_000,
                    'container_exit_ns': 1_950_000_000,
                    'accepted_live_ticks': 3, 'live_ticks': 3,
                })),
                ('c2_acc_lt_3_L_eq_O', lambda s, c: c['controls']['c2']['observer'].update({
                    'last_parallel_worker_seen_ns': 1_300_000_000, 'orphan_last_seen_ns': 1_300_000_000,
                    'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                    'container_exit_ns': 1_650_000_000,
                    'accepted_live_ticks': 2, 'live_ticks': 2,
                })),
                ('c2_peak2_seen2_inconsistent', lambda s, c: c['controls']['c2']['observer'].update({
                    'active_parallel_peak': 2, 'seen_worker_count': 2,
                })),
                ('disc_bytes_141_below_min', lambda s, c: c['launches']['root'].__setitem__('discovery_bytes_read', 141)),
                ('tick_max_gt_obs_total', lambda s, c: c['launches']['root'].update({
                    'observer_bytes_read': 16384, 'observer_max_tick_bytes': 16385,
                })),
                ('c1_settled_disk_true', lambda s, c: c['controls']['c1'].__setitem__('settled_disk_space_observed', True)),
                ('c1_settled_disk_missing', lambda s, c: c['controls']['c1'].pop('settled_disk_space_observed', None)),
                ('c1_settled_disk_nonbool', lambda s, c: c['controls']['c1'].__setitem__('settled_disk_space_observed', 0)),
                ('c1_stderr_disk_space', lambda s, c: c['controls']['c1'].__setitem__('stderr_category', 'disk_space')),
                ('c2_settled_disk_true', lambda s, c: c['controls']['c2'].__setitem__('settled_disk_space_observed', True)),
                ('c2_settled_disk_missing', lambda s, c: c['controls']['c2'].pop('settled_disk_space_observed', None)),
                ('c2_stderr_disk_space', lambda s, c: c['controls']['c2'].__setitem__('stderr_category', 'disk_space')),
                ('arm_stderr_disk_space', lambda s, c: c.__setitem__('stderr_category', 'disk_space')),
                ('disc_599_attempts_15s_impossible', lambda s, c: c['launches']['root'].update({
                    'discovery_attempts': 599, 'inspect_calls_total': 600,
                    'discovery_ms': 15000.0, 'discovery_bytes_read': 600 * (pcg.INSPECT_LIMIT_B - 1),
                })),
                ('disc_151_attempts_15s_exhausted', lambda s, c: c['launches']['root'].update({
                    'discovery_attempts': 151, 'inspect_calls_total': 152,
                    'discovery_ms': 15000.0, 'discovery_bytes_read': 152 * (pcg.INSPECT_LIMIT_B - 1),
                })),
                ('disc_10_attempts_500ms_impossible', lambda s, c: c['launches']['root'].update({
                    'discovery_attempts': 10, 'inspect_calls_total': 11, 'discovery_ms': 500.0,
                })),
                ('tail_final_procs_missing', lambda s, c: (
                    c['launches']['root'].update({
                        'exit_tail_scope': 'through_last_live_sample_before_exit',
                        'last_live_ns': 3_000_000_000, 'container_exit_ns': 3_500_000_000, 'exit_tail_gap_ms': 500.0,
                    }),
                    c['launches']['root'].pop('final_procs_empty', None),
                )),
                ('tail_final_procs_false', lambda s, c: c['launches']['root'].update({
                    'exit_tail_scope': 'through_last_live_sample_before_exit',
                    'last_live_ns': 3_000_000_000, 'container_exit_ns': 3_500_000_000, 'exit_tail_gap_ms': 500.0,
                    'final_procs_empty': False,
                })),
                ('tail_gap_ms_mismatch_raw', lambda s, c: c['launches']['root'].update({
                    'exit_tail_scope': 'through_last_live_sample_before_exit',
                    'last_live_ns': 3_000_000_000, 'container_exit_ns': 3_500_000_000, 'exit_tail_gap_ms': 123.0,
                    'final_procs_empty': None,
                })),
                ('disc_attempts_vs_inspect_mismatch', lambda s, c: c['launches']['root'].update({
                    'discovery_attempts': 1, 'inspect_calls_total': 600,
                })),
                ('disc_ms_over_15s', lambda s, c: c['launches']['root'].__setitem__('discovery_ms', 15000.001)),
                ('disc_bytes_refusal_ceiling', lambda s, c: c['launches']['root'].update({
                    'discovery_attempts': 599, 'inspect_calls_total': 600,
                    'discovery_bytes_read': 600 * pcg.INSPECT_LIMIT_B,
                })),
                ('disc_bytes_zero', lambda s, c: c['launches']['root'].__setitem__('discovery_bytes_read', 0)),
                ('cand_parallel_peak_5', lambda s, c: c['launches']['root'].__setitem__('active_parallel_peak', 5)),
                ('cand_infeasible_max_pids_4', lambda s, c: c['launches']['root'].__setitem__('max_pids_seen', 4)),
                ('pids_current_exceeds_peak', lambda s, c: c['launches']['root'].__setitem__('pids_current_max', 99)),
                ('mem_current_exceeds_peak', lambda s, c: c['launches']['root'].__setitem__('memory_current_max', 99999999)),
                ('four_workers_names_missing', lambda s, c: c['launches']['root'].__setitem__('four_workers_names', None)),
                ('four_workers_names_unenrolled', lambda s, c: c['launches']['root'].__setitem__(
                    'four_workers_names', ['test_fake_1.py', 'test_fake_2.py', 'test_fake_3.py', 'test_fake_4.py']
                )),
                ('four_workers_names_has_google', lambda s, c: c['launches']['root'].__setitem__(
                    'four_workers_names', [pcg.GOOGLE_SERIAL_BASENAME, *c['launches']['root']['four_workers_names'][:3]]
                )),
                ('c1_exit_code_bool_true', lambda s, c: c['controls']['c1'].__setitem__('exit_code', True)),
                ('c2_exit_code_bool_false', lambda s, c: c['controls']['c2'].__setitem__('exit_code', False)),
                ('c2_stub_hits_zero', lambda s, c: c['controls']['c2'].__setitem__('stub_line2_hits', 0)),
                ('c2_stub_hits_bool', lambda s, c: c['controls']['c2'].__setitem__('stub_line2_hits', True)),
                ('c2_last_parallel_after_google', lambda s, c: c['controls']['c2']['observer'].__setitem__('last_parallel_worker_seen_ns', 2_200_000_000)),
                ('effective_profile_cgroupfs', lambda s, c: s['effective_profile'].__setitem__('cgroup_manager', 'cgroupfs')),
                ('effective_profile_serial_controls_true', lambda s, c: s['effective_profile'].__setitem__('controls_post_main_isolated', True)),
            ]
            for label, mut in s3_mutations:
                ms, mc = copy.deepcopy(base_s), copy.deepcopy(base_c)
                mut(ms, mc)
                check_both(label, ms, mc, expect_pass=False)

            # 3. Producer PhaseBObserver emits exact bounded 4 sorted enrolled names in four_workers_names
            #    PLUS bounded state-machine proof of bootstrap-prefix -> ONE controller full startup read & reversed/mismatch/missing refusal
            sm_proc = root / 'sm_proc'
            (sm_proc / '100').mkdir(parents=True, mode=0o700)
            sm_jobs = [('tests', 'tests', 'test_a.py'), ('tests', 'tests', pcg.GOOGLE_SERIAL_BASENAME)]
            sm_boot = 'trap "exit 143" TERM\nexec /measure/venv/bin/python -IB /inputs/root-controller.py controller "$@"\n'
            sm_boot_full = pcg.build_expected_shell_full_cmdline(sm_boot, sm_jobs)
            sm_ctrl_full = pcg.build_expected_controller_full_cmdline(sm_jobs)
            sm_obs = pcg.PhaseBObserver(
                pcg.CANDIDATE_ROOT_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=root,
                expected_shell_prefix=pcg.build_expected_shell_prefix(sm_boot),
                expected_full_cmdline=sm_ctrl_full,
                proc_root=sm_proc,
            )
            # Bootstrap ticks: ONLY live pool charged; startup_remaining untouched!
            (sm_proc / '100' / 'cmdline').write_bytes(sm_boot_full)
            s_rem0 = sm_obs.budget.startup_remaining
            sm_obs.budget.begin_tick()
            self.assertEqual(sm_obs._verify_pid1_prefix_and_state(100), (True, 'ok'))
            sm_obs.budget.end_tick()
            self.assertEqual(sm_obs.budget.startup_remaining, s_rem0)
            self.assertFalse(sm_obs._full_cmdline_verified)
            # First controller tick: EXACTLY one full startup read of len(sm_ctrl_full)
            (sm_proc / '100' / 'cmdline').write_bytes(sm_ctrl_full)
            sm_obs.budget.begin_tick()
            self.assertEqual(sm_obs._verify_pid1_prefix_and_state(100), (True, 'ok'))
            sm_obs.budget.end_tick()
            self.assertEqual(s_rem0 - sm_obs.budget.startup_remaining, len(sm_ctrl_full))
            self.assertTrue(sm_obs._full_cmdline_verified)
            # Subsequent controller tick: ZERO additional startup bytes!
            s_rem1 = sm_obs.budget.startup_remaining
            sm_obs.budget.begin_tick()
            self.assertEqual(sm_obs._verify_pid1_prefix_and_state(100), (True, 'ok'))
            sm_obs.budget.end_tick()
            self.assertEqual(sm_obs.budget.startup_remaining, s_rem1)
            # Reversed controller -> bootstrap transition: MUST refuse!
            (sm_proc / '100' / 'cmdline').write_bytes(sm_boot_full)
            sm_obs.budget.begin_tick()
            self.assertEqual(sm_obs._verify_pid1_prefix_and_state(100), (False, 'pid1_reversed_exec_transition'))
            sm_obs.budget.end_tick()
            # Mismatched controller full cmdline: MUST refuse & keep _full_cmdline_verified=False!
            sm_bad = pcg.PhaseBObserver(
                pcg.CANDIDATE_ROOT_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=root,
                expected_shell_prefix=pcg.build_expected_shell_prefix(sm_boot),
                expected_full_cmdline=sm_ctrl_full,
                proc_root=sm_proc,
            )
            (sm_proc / '100' / 'cmdline').write_bytes(pcg.CONTROLLER_PREFIX_4ARGS + b'tampered\x00')
            sm_bad.budget.begin_tick()
            self.assertEqual(sm_bad._verify_pid1_prefix_and_state(100), (False, 'pid1_full_cmdline_mismatch'))
            sm_bad.budget.end_tick()
            self.assertFalse(sm_bad._full_cmdline_verified)
            # Missing controller full cmdline (never exec'd beyond bootstrap): controller_exec_verified stays False!
            sm_miss = pcg.PhaseBObserver(
                pcg.CANDIDATE_ROOT_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=root,
                expected_shell_prefix=pcg.build_expected_shell_prefix(sm_boot),
                expected_full_cmdline=sm_ctrl_full,
                proc_root=sm_proc,
            )
            (sm_proc / '100' / 'cmdline').write_bytes(sm_boot_full)
            sm_miss.budget.begin_tick()
            self.assertEqual(sm_miss._verify_pid1_prefix_and_state(100), (True, 'ok'))
            sm_miss.budget.end_tick()
            self.assertFalse(sm_miss._full_cmdline_verified)
            self.assertEqual(sm_miss._pid1_state, 'bootstrap')

            proc_root = root / 'proc_witness'
            cg_root = root / 'cg_witness'
            cid = 'a' * 64
            cg_dir = cg_root / f'libpod-{cid}.scope' / 'container'
            cg_dir.mkdir(parents=True, mode=0o700)
            init_pid, init_start = 100, 1234
            w_names = ['test_w4.py', 'test_w2.py', 'test_w1.py', 'test_w3.py']
            jobs = [('tests', 'tests', n) for n in [*w_names, pcg.GOOGLE_SERIAL_BASENAME]]
            boot = 'trap "exit 143" TERM\nexec /measure/venv/bin/python -IB /inputs/root-controller.py controller "$@"\n'
            for fn, raw in (
                ('memory.peak', b'1048576\n'), ('pids.peak', b'5\n'),
                ('memory.current', b'524288\n'), ('pids.current', b'5\n'),
                ('cpu.stat', b'usage_usec 1000\n'), ('cgroup.procs', b'100\n101\n102\n103\n104\n'),
            ):
                (cg_dir / fn).write_bytes(raw)
            (proc_root / '100' / 'ns').mkdir(parents=True, mode=0o700)
            (proc_root / '100' / 'ns' / 'pid').write_bytes(b'')
            (proc_root / '100' / 'stat').write_bytes(_make_proc_stat(100, 'S', 1, 100, init_start).encode('ascii'))
            (proc_root / '100' / 'cmdline').write_bytes(pcg.build_expected_controller_full_cmdline(jobs))
            for idx, wn in enumerate(w_names, start=1):
                pdir = proc_root / str(100 + idx)
                (pdir / 'ns').mkdir(parents=True, mode=0o700)
                os.link(proc_root / '100' / 'ns' / 'pid', pdir / 'ns' / 'pid')
                (pdir / 'stat').write_bytes(_make_proc_stat(100 + idx, 'S', 100, 100 + idx, init_start + idx).encode('ascii'))
                (pdir / 'cmdline').write_bytes(_worker_cmd(wn))
            obs = pcg.PhaseBObserver(
                pcg.CANDIDATE_ROOT_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=root,
                expected_worker_basenames=frozenset([*w_names, pcg.GOOGLE_SERIAL_BASENAME]),
                expected_shell_prefix=pcg.build_expected_shell_prefix(boot),
                expected_full_cmdline=pcg.build_expected_controller_full_cmdline(jobs),
                proc_root=proc_root, cgroup_root=cg_root, clock_ns=lambda: 5_000_000,
            )
            st = {
                'reason': 'ok', 'live_ticks': 0, 'accepted_live_ticks': 0, 'max_pids_seen': 0, 'recensus_count': 0,
                'observed_peaks': None, 'memory_current_max': 0, 'pids_current_max': 0, 'last_live_ns': None,
                'active_parallel_peak': 0, 'four_workers_first_seen_ns': None, 'four_workers_names': None,
                'last_parallel_worker_seen_ns': None, 'google_serial_first_seen_ns': None,
                'unknown_worker_count': 0, 'c1_signal_sent': False, 'orphan_reparented_seen': False, 'orphan_last_seen_ns': None,
            }
            ns_id = pcg._pid_ns_id(proc_root, 100)
            ok, tag = obs.sample_live_tick(cg_dir, 100, init_start, ns_id, st, cid)
            self.assertTrue(ok and tag == 'ok')
            self.assertEqual(st['four_workers_names'], sorted(w_names))

            # Independent test-only event-history / read-stage / gap / K oracle (zero production validator formula imports).
            # Finite check over varied K, no-filler, accepted/partial splits, partial return stages, and timestamp-gap pre-counts;
            # confirms 0 false refusals and 0 impossible accepts on this finite grid (does not claim universal completeness).
            import itertools
            _OR_POLL = 250_000_000
            _OR_CTRL = 125
            _OR_PID = 43
            _OR_R = 44
            _OR_PI = 42
            _OR_PR = 86
            _OR_WF = 154
            _OR_OF = 62

            def _or_ceils(k_val):
                acc_s = 8191 + min(640, 2 * k_val - 1) * 511 + 128 + min(64, k_val - 1) * 511 + 4347
                acc_r = 2 * 8191 + 640 * 511 + 128 + min(64, k_val - 1) * 511 + 4347
                # post_exit_before_cgroup_teardown forbids dir_gone partials -> partial_metrics_max_b == 0.
                p_single = 8191 + min(640, 2 * k_val - 1) * 511 + 128
                p_ip2 = (2 * 8191 + 640 * 511) if k_val >= 2 else 0
                p_r = 2 * 8191 + 640 * 511 + 128
                return acc_s, acc_r, p_single, p_ip2, p_r

            def _or_min_w(acc_slots, p_cnt, r_cnt, k_val, h_val):
                a_cnt = len(acc_slots)
                n_cnt = a_cnt + p_cnt
                acc_s, acc_r, p_single, p_ip2, p_r = _or_ceils(k_val)
                best = None
                for r_pos in itertools.combinations(range(1, n_cnt), r_cnt):
                    rv = [1 if idx in r_pos else 0 for idx in range(n_cnt)]
                    req_c = [max((acc_slots[t][1] if t < a_cnt else 0), 1 if (t + 1 < n_cnt and rv[t + 1]) else 0) for t in range(n_cnt)]
                    for k_i in range(n_cnt):
                        for h_i in range(n_cnt):
                            # Check whether h_i can reach h_val directly or via interrupted Pass-2 partial
                            use_ip2 = False
                            if h_i < a_cnt:
                                if h_val > (acc_r if rv[h_i] else acc_s):
                                    continue
                            elif rv[h_i]:
                                if h_val > p_r:
                                    continue
                            else:
                                if h_val <= p_single:
                                    use_ip2 = False
                                elif k_val >= 2 and h_val <= p_ip2 and h_i != k_i and h_i > 0 and req_c[h_i] == 0:
                                    use_ip2 = True
                                else:
                                    continue
                            cs = []
                            for t in range(n_cnt):
                                c_need = req_c[t]
                                if use_ip2 and t == h_i - 1:
                                    c_need = max(c_need, 1)
                                cv = max(c_need, (k_val - 1) if t == k_i else 0)
                                if t < a_cnt:
                                    cs.append(acc_slots[t][0] + max(0, cv - acc_slots[t][1]) * _OR_PID + rv[t] * _OR_R)
                                elif rv[t]:
                                    cs.append(_OR_PR + cv * _OR_PID)
                                elif use_ip2 and t == h_i:
                                    cs.append(_OR_R)
                                else:
                                    cs.append((_OR_PI + cv * _OR_PID) if cv > 0 else 0)
                            if max(cs) > h_val:
                                continue
                            cand = sum(cs) - cs[h_i] + h_val
                            if best is None or cand < best:
                                best = cand
                return best

            or_enrolled = set(fix['derived']['root_worker_basenames'])
            or_f4_names = base_c['launches']['root']['four_workers_names']
            or_f4_b = _OR_CTRL + sum(_OR_WF + len(w.encode('utf-8')) for w in or_f4_names)
            or_g_b = _OR_CTRL + _OR_WF + len(pcg.GOOGLE_SERIAL_BASENAME)
            or_rem_lens = sorted(len(w.encode('utf-8')) for w in (or_enrolled - {pcg.GOOGLE_SERIAL_BASENAME} - set(or_f4_names)))
            or_ex4_b = _OR_CTRL + sum(_OR_WF + nl for nl in or_rem_lens[:4])
            or_c1_f4 = _OR_CTRL + 4 * (_OR_WF + len('test_c1_worker_1.py'))
            or_c2_w1 = _OR_CTRL + _OR_WF + len('test_c2_worker_a.py')
            or_c2_ol = _OR_CTRL + _OR_WF + len('test_c2_worker_a.py') + _OR_OF

            or_specs = [
                # (role, acc_slot_variants, P, R, K, H, obs_patch, encl_ns)
                ('cand', [[(or_f4_b, 4), (or_g_b, 1)]], 0, 0, 15, 862, {'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000, 'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000, 'container_exit_ns': 1_650_000_000, 'seen_worker_count': 5}, 5_000_000_000),
                ('cand', [[(or_f4_b, 4), (or_g_b, 1)]], 0, 0, 15, 863, {'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000, 'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000, 'container_exit_ns': 1_650_000_000, 'seen_worker_count': 5}, 5_000_000_000),
                ('cand', [[(or_f4_b, 4), (or_g_b, 1)]], 0, 1, 14, 863, {'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000, 'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000, 'container_exit_ns': 1_650_000_000, 'seen_worker_count': 5}, 5_000_000_000),
                ('cand', [[(or_f4_b, 4), (or_g_b, 1)]], 0, 1, 14, 864, {'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000, 'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000, 'container_exit_ns': 1_650_000_000, 'seen_worker_count': 5}, 5_000_000_000),
                ('cand', [[(or_f4_b, 4), (_OR_CTRL, 0), (or_g_b, 1)], [(_OR_CTRL, 0), (or_f4_b, 4), (or_g_b, 1)]], 1, 2, 5, 826, {'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000, 'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000, 'container_exit_ns': 1_900_000_000, 'seen_worker_count': 5}, 5_000_000_000),
                ('cand', [[(_OR_CTRL, 0), (or_f4_b, 4), (or_g_b, 1)]], 0, 2, 5, 869, {'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000, 'google_serial_first_seen_ns': 1_400_000_000, 'last_live_ns': 1_400_000_000, 'container_exit_ns': 1_450_000_000, 'seen_worker_count': 5}, 10_000_000_000),
                ('cand', [[(_OR_CTRL, 0), (or_f4_b, 4), (or_g_b, 1)]], 0, 2, 5, 870, {'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000, 'google_serial_first_seen_ns': 1_400_000_000, 'last_live_ns': 1_400_000_000, 'container_exit_ns': 1_450_000_000, 'seen_worker_count': 5}, 800_000_000),
                ('cand', [[(or_f4_b, 4), (or_ex4_b, 4), (or_g_b, 1)]], 0, 2, 5, 843, {'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_300_000_000, 'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000, 'container_exit_ns': 1_650_000_000, 'seen_worker_count': 9}, 5_000_000_000),
                ('cand', [[(or_f4_b, 4), (or_ex4_b, 4), (or_g_b, 1)]], 0, 2, 5, 844, {'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_300_000_000, 'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000, 'container_exit_ns': 1_650_000_000, 'seen_worker_count': 9}, 5_000_000_000),
                ('c1', [[(or_c1_f4, 4)]], 0, 0, 6, 859, {'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000, 'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_050_000_000}, 5_000_000_000),
                ('c1', [[(or_c1_f4, 4)]], 0, 0, 6, 860, {'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000, 'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_050_000_000}, 5_000_000_000),
                ('c1', [[(or_c1_f4, 4)]], 1, 1, 512, 380601, {'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000, 'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_250_000_000}, 5_000_000_000),
                ('c1', [[(or_c1_f4, 4)]], 1, 1, 512, 372410, {'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000, 'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_250_000_000}, 5_000_000_000),
                ('c2', [[(or_c2_w1, 1), (or_c2_ol, 2), (or_g_b, 1)]], 0, 0, 4, 383, {'active_parallel_peak': 1, 'seen_worker_count': 3, 'last_parallel_worker_seen_ns': 1_500_000_000, 'orphan_last_seen_ns': 1_500_000_000, 'google_serial_first_seen_ns': 2_000_000_000, 'last_live_ns': 2_000_000_000, 'container_exit_ns': 2_600_000_000}, 5_000_000_000),
                ('c2', [[(or_c2_w1, 1), (or_c2_ol, 2), (or_g_b, 1)]], 0, 0, 4, 384, {'active_parallel_peak': 1, 'seen_worker_count': 3, 'last_parallel_worker_seen_ns': 1_500_000_000, 'orphan_last_seen_ns': 1_500_000_000, 'google_serial_first_seen_ns': 2_000_000_000, 'last_live_ns': 2_000_000_000, 'container_exit_ns': 2_600_000_000}, 5_000_000_000),
            ]
            for or_role, or_variants, or_p, or_r, or_k, or_h, or_patch, or_encl in or_specs:
                or_mins = [m for m in (_or_min_w(v, or_p, or_r, or_k, or_h) for v in or_variants) if m is not None]
                if or_role == 'cand':
                    or_base, or_prof, or_clen, or_smin, or_ew = base_c['launches']['root'], pcg.CANDIDATE_ROOT_PROFILE, l_cand, s_min_cand, or_enrolled
                elif or_role == 'c1':
                    or_base, or_prof, or_clen, or_smin, or_ew = base_c['controls']['c1']['observer'], pcg.CONTROL_C1_PROFILE, l_c1, s_min_c1, None
                else:
                    or_base, or_prof, or_clen, or_smin, or_ew = base_c['controls']['c2']['observer'], pcg.CONTROL_C2_PROFILE, l_c2, s_min_c2, None
                or_a = len(or_variants[0])
                or_obs = copy.deepcopy(or_base)
                or_obs.update(or_patch)
                or_obs.update({
                    'live_ticks': or_a + or_p, 'accepted_live_ticks': or_a, 'recensus_count': or_r,
                    'observed_peaks': {'memory.peak': '761856', 'pids.peak': str(or_k), 'cpu.stat': 'usage_usec 4371'},
                    'max_pids_seen': or_k, 'pids_current_max': or_k, 'memory_current_max': 5,
                    'observer_max_tick_bytes': or_h,
                })
                or_fmin = max(16, len('761856') + len(str(or_k)) + len('usage_usec 4371') + 2)
                if not or_mins:
                    or_obs['observer_bytes_read'] = or_smin + or_fmin + max(or_h, 5000)
                    with self.assertRaises(ValueError):
                        pcg._validate_observer_record(or_obs, or_prof, f'or.{or_role}', expected_full_cmdline_bytes=or_clen, expected_enrolled_workers=or_ew, enclosing_launch_ns=or_encl)
                else:
                    or_true_min = min(or_mins)
                    or_obs['observer_bytes_read'] = or_smin + or_fmin + or_true_min + (len(str(or_k)) - 1)
                    pcg._validate_observer_record(or_obs, or_prof, f'or.{or_role}', expected_full_cmdline_bytes=or_clen, expected_enrolled_workers=or_ew, enclosing_launch_ns=or_encl)
                    or_obs['observer_bytes_read'] = or_smin + or_fmin + or_true_min - 1
                    with self.assertRaises(ValueError):
                        pcg._validate_observer_record(or_obs, or_prof, f'or.{or_role}', expected_full_cmdline_bytes=or_clen, expected_enrolled_workers=or_ew, enclosing_launch_ns=or_encl)

    def test_v8_g3_per_call_deadline_terminal_timeout_and_15s_discovery_wall(self):
        """G3 (v7-RED -> v8-GREEN): per-call post-readiness/completion deadline, capped wait, terminal timeout, 15s wall."""
        # 1. Reconciled A1:92 15s discovery wall
        self.assertEqual(pcg.DISCOVERY_DEADLINE_S, 15.0)
        cid = 'b' * 64

        # 2. _run_bounded_command rejects late readiness AND late already-reaped completion WITHOUT signaling reused PID
        ticks_late_ready = iter([100.0, 100.1, 105.5, 105.6])
        cust_lr = pcg.new_custody_record()
        rc_lr, out_lr, err_lr = pcg._run_bounded_command(
            [sys.executable, '-c', 'print("ok")'],
            env={'PATH': '/usr/bin:/bin'}, cwd='/tmp', timeout=5.0, limit=1024,
            custody=cust_lr, clock=lambda: next(ticks_late_ready, 106.0),
        )
        self.assertEqual((rc_lr, out_lr, err_lr), (-1, b'', b'timeout'))
        self.assertFalse(pcg.custody_is_unsettled(cust_lr))

        # Already-reaped late completion after EOF: MUST return -1 timeout, cap sleep to remaining time, NEVER killpg!
        sleep_args = []
        class FakePipe:
            def fileno(self):
                return 0
            def close(self):
                pass
        class FakeProc:
            pid = 999999
            def __init__(self, polls):
                self.stdout = FakePipe()
                self.stderr = FakePipe()
                self._polls = iter(polls)
            def poll(self):
                return next(self._polls, 0)
        class EmptySel:
            def register(self, *a, **k):
                pass
            def get_map(self):
                return {}
            def close(self):
                pass
        reaped_clk = iter([10.0, 10.998, 15.0])  # deadline=11.0 -> rem=0.002 -> sleep(0.002) -> reaped at 15.0 >= 11.0!
        reaped_killpg = []
        cust_poll = pcg.new_custody_record()
        with mock.patch.object(pcg.subprocess, 'Popen', return_value=FakeProc([None, 0])), \
             mock.patch.object(pcg.os, 'set_blocking'), \
             mock.patch.object(pcg.selectors, 'DefaultSelector', return_value=EmptySel()), \
             mock.patch.object(os, 'killpg', side_effect=lambda *a: reaped_killpg.append(a)):
            rc_p, out_p, err_p = pcg._run_bounded_command(
                ['/bin/true'], env={}, cwd='/tmp', timeout=1.0, limit=1024,
                custody=cust_poll,
                clock=lambda: next(reaped_clk, 15.0),
                sleep=lambda d: sleep_args.append(d),
            )
        self.assertEqual((rc_p, out_p, err_p), (-1, b'', b'timeout'))
        self.assertEqual(reaped_killpg, [], 'Already-reaped late child MUST NOT be signaled via killpg')
        self.assertEqual(len(sleep_args), 1)
        self.assertAlmostEqual(sleep_args[0], 0.002, places=6, msg='Exit-poll wait MUST cap to remaining deadline')
        self.assertFalse(pcg.custody_is_unsettled(cust_poll))

        # 3. Discovery timeout (-1) is TERMINAL (never retried into subsequent good inspect!)
        seq_to = iter([(-1, b'', b'timeout'), (0, f'{cid}|true|1234\n'.encode('ascii'), b'')])
        calls_to = {'n': 0}

        def runner_to(cmd, *, env, cwd, timeout, limit, charge_fn=None):
            calls_to['n'] += 1
            if charge_fn:
                charge_fn(64)
            return next(seq_to)

        obs_to = pcg.PhaseBObserver(
            pcg.SERIAL_ROOT_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=Path('/tmp'),
            clock_ns=lambda: 1_000_000, inspect_runner=runner_to,
        )
        obs_to._run_loop()
        self.assertEqual(calls_to['n'], 1, 'Timeout on inspect #1 MUST be terminal with ZERO second attempt')
        self.assertFalse(obs_to.result['passed'])
        self.assertEqual(obs_to.result['reason'], 'inspect_timeout')
        self.assertEqual(obs_to.result['discovery_attempts'], 1)
        self.assertEqual(obs_to.result['inspect_calls_total'], 1)
        self.assertEqual(obs_to.result['discovery_bytes_read'], 64)
        self.assertTrue(pcg.observer_settled(obs_to, require_result=True))

        # 4. Ordinary transient miss (125) followed by good inspect STILL succeeds; 15s+1ns wall rejected
        seq_miss = iter([(125, b'', b'no such object'), (0, f'{cid}|true|4321\n'.encode('ascii'), b'')])
        obs_miss = pcg.PhaseBObserver(
            pcg.SERIAL_ROOT_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=Path('/tmp'),
            clock_ns=lambda: 1_000_000, inspect_runner=lambda *a, **k: next(seq_miss),
        )
        got = obs_miss._discover_container()
        self.assertEqual(got[:3], (cid, 4321, 2))

        clk_over15 = iter([0, 1_000_000, 15_000_000_001])
        obs_over15 = pcg.PhaseBObserver(
            pcg.SERIAL_ROOT_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=Path('/tmp'),
            clock_ns=lambda: next(clk_over15, 15_000_000_001),
            inspect_runner=lambda *a, **k: (0, f'{cid}|true|4321\n'.encode('ascii'), b''),
        )
        self.assertIsNone(obs_over15._discover_container()[0], 'Discovery completing at 15s+1ns MUST be rejected')

        # 5. Reserved post-pidfd_open recheck timeout (-1) fails closed as inspect_timeout with inspect_calls_total=2
        with tempfile.TemporaryDirectory() as td:
            p_root = Path(td) / 'proc'
            (p_root / '4321' / 'ns').mkdir(parents=True, mode=0o700)
            (p_root / '4321' / 'ns' / 'pid').write_bytes(b'')
            (p_root / '4321' / 'stat').write_bytes(_make_proc_stat(4321, 'S', 1, 4321, 555).encode('ascii'))
            seq_recheck = iter([(0, f'{cid}|true|4321\n'.encode('ascii'), b''), (-1, b'', b'timeout')])
            obs_rc = pcg.PhaseBObserver(
                pcg.SERIAL_ROOT_PROFILE, podman_flags=['/usr/bin/podman'], podman_env={}, cwd=Path(td),
                proc_root=p_root, clock_ns=lambda: 1_000_000,
                inspect_runner=lambda *a, **k: next(seq_recheck),
                pidfd_opener=lambda pid: 77, close_fn=lambda fd: None,
            )
            obs_rc._run_loop()
            self.assertFalse(obs_rc.result['passed'])
            self.assertEqual(obs_rc.result['reason'], 'inspect_timeout')
            self.assertEqual(obs_rc.result['discovery_attempts'], 1)
            self.assertEqual(obs_rc.result['inspect_calls_total'], 2)
            self.assertTrue(pcg.observer_settled(obs_rc, require_result=True))

    def test_v8_g4_independent_settled_disk_fact_retention_across_removal_cleanup_and_require(self):
        """G4 (v7-RED -> v8-GREEN): settled nonzero ENOSPC fact survives removal/scope/require/control loss without losing custody primacy."""
        fix = _get_real_9faf_xml_fixture()
        wf_sha = '4' * 64
        sentinel_secret = '/secret/workstation/private-path-g4'

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve(strict=True)

            def run_g4_scenario(mode: str):
                sub = root / mode
                sub.mkdir(mode=0o700)
                scratch = sub / 'scratch'
                out_dir = sub / 'arm-out'
                scratch.mkdir(mode=0o700)
                out_dir.mkdir(mode=0o700)
                pulls_seen = []

                class G4Store:
                    def __init__(self, sr: Path):
                        self.root = sr
                        self.runtime = sr / 'rt'
                        self.root.mkdir(mode=0o700)
                        self.runtime.mkdir(mode=0o700)
                        (self.runtime / 'xdg').mkdir(mode=0o700)
                        conf = self.root / 'containers.conf'
                        conf.write_text(pcg.EXPECTED_CONTAINERS_CONF, encoding='ascii')
                        stor = self.root / 'storage.conf'
                        stor.write_text('[storage]\ndriver="vfs"\n', encoding='ascii')
                        self.flags = [pcg.PODMAN, '--root', str(self.root), '--runroot', str(self.runtime), '--tmpdir', str(self.runtime), '--storage-driver=vfs', '--events-backend=file']
                        self.env = {k: 'v' for k in pcg.EXPECTED_STORE_ENV_KEYS}
                        self.env['CONTAINERS_CONF'] = str(conf)
                        self.env['CONTAINERS_STORAGE_CONF'] = str(stor)
                        self.env['DBUS_SESSION_BUS_ADDRESS'] = 'unix:path=/run/user/1000/bus'
                        self.env['PATH'] = '/usr/bin:/bin'
                        self.env['LANG'] = 'C'
                        self.env['XDG_CONFIG_HOME'] = str(self.runtime / 'cfg')
                        self.env['XDG_RUNTIME_DIR'] = str(self.runtime / 'xdg')
                        self.retired = False

                    def verify(self):
                        pass

                    def invoke(self, *args, **kwargs):
                        if args and args[0] == 'pull':
                            pulls_seen.append(args[-1])
                            return 0, b'', b''
                        if args[:2] == ('image', 'inspect'):
                            if mode == 'require_enospc':
                                return 125, b'', f'Error: overlay copy {sentinel_secret}: No space left on device\n'.encode('utf-8')
                            if mode == 'require_timeout_uncertain':
                                raise TimeoutError('podman image inspect timed out before settling')
                            role = 'dashboard' if pcg.SNAPSHOT_OWN_IMAGE_REF in args else 'root'
                            leaf, cfg = measure.IMAGE_PROOF[role]
                            return 0, f'sha256:{cfg}|sha256:{leaf}|linux|amd64|7|x'.encode('ascii'), b''
                        if args and args[0] == 'run':
                            if mode == 'run_enospc_plus_blocked_scope':
                                return 125, b'', f'Error: container create {sentinel_secret}: No space left on device\n'.encode('utf-8')
                            if mode == 'run_nondisk_plus_blocked_scope':
                                return 125, b'', b'Error: oci runtime error: exec failed\n'
                            if mode == 'control_enospc_failed' and 'c1-scratch' in str(self.root):
                                return 125, b'', f'Error: tmpfs write {sentinel_secret}: No space left on device\n'.encode('utf-8')
                            return 0, fix['root.xml'], b''
                        if args[:2] == ('ps', '--all'):
                            return 0, b'', b''
                        if args[:2] == ('images', '--all'):
                            return 0, f'sha256:{pcg.SNAPSHOT_ROOT_IMAGE_CONFIG}\nsha256:{pcg.SNAPSHOT_OWN_IMAGE_CONFIG}\n'.encode('ascii'), b''
                        return 0, b'', b''

                    def require(self, *args, **kwargs):
                        # Mirror real sonar_sandbox.Store.require: calls self.invoke() and discards err on nonzero!
                        st, out, _err = self.invoke(*args, **kwargs)
                        if st != 0:
                            raise RuntimeError(f'Private Podman {args[0]} failed (exit {st})')
                        return out

                    def remove_container(self):
                        if mode in ('run_enospc_plus_blocked_scope', 'run_nondisk_plus_blocked_scope'):
                            raise RuntimeError('remove_container failed after pre-ID run failure')

                    def run(self, image, options, entry, **kwargs):
                        try:
                            return self.invoke('run', '--rm', image)
                        finally:
                            self.remove_container()

                    def cleanup(self):
                        shutil.rmtree(self.runtime)
                        shutil.rmtree(self.root)
                        self.retired = True

                @contextmanager
                def store_ctx(sr):
                    s = G4Store(sr)
                    try:
                        yield s
                    finally:
                        s.cleanup()

                class G4Slot:
                    def __init__(self, sd: Path):
                        self.p = sd / 'copy-slot'
                    def __enter__(self):
                        return self
                    def __exit__(self, *a):
                        pass
                    def stage(self):
                        self.p.mkdir(mode=0o700, exist_ok=True)
                        (self.p / 'ok.py').write_bytes(b'x = 1\n')
                        return self.p
                    def recheck(self):
                        pass
                    def present(self):
                        return self.p.exists()
                    def retire(self):
                        if self.p.exists():
                            shutil.rmtree(self.p)

                class G4Obs:
                    def __init__(self, prof):
                        self._custody = pcg.new_custody_record()
                        self._thread = None
                        self._started = True
                        self._start_pending = False
                        self.dispatch_never_occurred = False
                        self.error = None
                        if mode in ('run_enospc_plus_blocked_scope', 'run_nondisk_plus_blocked_scope'):
                            self.result = {'passed': False, 'reason': 'discovery_failed', 'dedicated_cgroup': False}
                        else:
                            self.result = _valid_observer_record(prof)
                    def start(self):
                        pass
                    def is_alive(self):
                        return False
                    def is_settled(self):
                        return True
                    def stop_and_join(self, timeout=5.0):
                        pass

                arm_kind = 'candidate' if mode == 'control_enospc_failed' else 'serial'
                with mock.patch.object(pcg, 'configure_systemd_cgroup_store', return_value={'cgroup_manager': 'systemd'}), \
                     self.assertRaises(BaseException):
                    measure.run_arm(
                        arm_kind,
                        git_dir=fix['git_dir'],
                        scratch_dir=scratch,
                        out_dir=out_dir,
                        candidate_sandbox_path=(CANDIDATE_SANDBOX_PATH if arm_kind == 'candidate' else None),
                        workflow_sha256=wf_sha,
                        hosted_override=_make_hosted(wf_sha),
                        store_ctx_factory=store_ctx,
                        observer_factory=lambda prof, st, **kw: G4Obs(prof),
                        tooling_builder=lambda sd, sb: sd / 'tooling',
                        jobs_provider=lambda gd: ([('tests', 'tests', 't_a.py')], [('tools/dashboard/tests', '.', 'test_d.py')]),
                        report_merger=lambda r, o: fix['report.xml'],
                        checkout_verifier=lambda gd: None,
                        source_copy_slot_factory=lambda gd, sd: G4Slot(sd),
                        cgroup_retire_fn=lambda p, **k: (mode not in ('run_enospc_plus_blocked_scope', 'run_nondisk_plus_blocked_scope')),
                    )
                raw = (out_dir / 'receipt.json').read_text(encoding='ascii')
                self.assertNotIn(sentinel_secret, raw, 'Raw host path/stderr MUST NEVER leak into public receipt')
                return json.loads(raw), pulls_seen

            # (a) Pre-ID settled run ENOSPC + removal/scope failure: custody stays PRIMARY, disk fact survives independently!
            rec_a, pulls_a = run_g4_scenario('run_enospc_plus_blocked_scope')
            self.assertFalse(rec_a['passed'])
            self.assertEqual(rec_a['refusal_reason'], 'custody_unsettled')
            self.assertEqual(rec_a['cleanup_state'], 'unretired_uncertain')
            self.assertEqual(rec_a['stderr_category'], 'disk_space')
            self.assertEqual(rec_a['two_image_vfs_fit_verdict'], {'passed': False, 'reason': 'disk_space_enospc'})
            self.assertEqual(pulls_a, [pcg.SNAPSHOT_ROOT_IMAGE_REF], 'No next acquisition (dashboard pull) after blocked scope')
            self.assertTrue(any(p['label'] == 'pre_root_pull' for p in rec_a['statvfs_checkpoints']))

            # (b) Settled Store.require ENOSPC (stderr discarded by PublishError/RuntimeError): disk fact still captured!
            rec_b, _ = run_g4_scenario('require_enospc')
            self.assertEqual(rec_b['refusal_reason'], 'disk_space_enospc')
            self.assertEqual(rec_b['stderr_category'], 'disk_space')
            self.assertEqual(rec_b['two_image_vfs_fit_verdict'], {'passed': False, 'reason': 'disk_space_enospc'})

            # (c) Actually failed control C1 with settled ENOSPC: disk fact survives to arm fit verdict!
            rec_c, pulls_c = run_g4_scenario('control_enospc_failed')
            self.assertEqual(rec_c['two_image_vfs_fit_verdict'], {'passed': False, 'reason': 'disk_space_enospc'})
            self.assertTrue(rec_c['controls']['c1'].get('settled_disk_space_observed'))
            self.assertEqual(len(pulls_c), 3, 'C2 must NOT start after failed C1')

            # (d) Non-disk & uncertain/timeout negatives: fit verdict stays incomplete (NEVER guesses disk_space)!
            rec_nd, _ = run_g4_scenario('run_nondisk_plus_blocked_scope')
            self.assertEqual(rec_nd['refusal_reason'], 'custody_unsettled')
            self.assertEqual(rec_nd['two_image_vfs_fit_verdict'], {'passed': False, 'reason': 'incomplete'})

            rec_to, _ = run_g4_scenario('require_timeout_uncertain')
            self.assertEqual(rec_to['refusal_reason'], 'custody_unsettled')
            self.assertEqual(rec_to['two_image_vfs_fit_verdict'], {'passed': False, 'reason': 'incomplete'})

            # (e) Paired expected C1 exit 1: clean C1 exit 1 passes vs SAME C1 exit 1 + settled disk stderr disqualifies BEFORE C2!
            c2_stub_xml = (
                b'OC-COVERAGE-XML\n'
                b'<coverage><packages><package><classes>'
                b'<class filename="oc_bridge_merge.py"><lines>'
                b'<line number="1" hits="3"/><line number="2" hits="3"/>'
                b'</lines></class></classes></package></packages></coverage>\n'
            )

            def run_c1_paired(label: str, *, c1_disk_stderr: bool, main_latch_survives: bool = False):
                sub = root / label
                sub.mkdir(mode=0o700)
                scratch = sub / 'scratch'
                out_dir = sub / 'arm-out'
                scratch.mkdir(mode=0o700)
                out_dir.mkdir(mode=0o700)
                pulls = []

                class PairedStore:
                    def __init__(self, sr: Path):
                        self.root = sr
                        self.runtime = sr / 'rt'
                        self.root.mkdir(mode=0o700)
                        self.runtime.mkdir(mode=0o700)
                        (self.runtime / 'xdg').mkdir(mode=0o700)
                        conf = self.root / 'containers.conf'
                        conf.write_text(pcg.EXPECTED_CONTAINERS_CONF, encoding='ascii')
                        stor = self.root / 'storage.conf'
                        stor.write_text('[storage]\ndriver="vfs"\n', encoding='ascii')
                        self.flags = [pcg.PODMAN, '--root', str(self.root), '--runroot', str(self.runtime), '--tmpdir', str(self.runtime), '--storage-driver=vfs', '--events-backend=file']
                        self.env = {k: 'v' for k in pcg.EXPECTED_STORE_ENV_KEYS}
                        self.env['CONTAINERS_CONF'] = str(conf)
                        self.env['CONTAINERS_STORAGE_CONF'] = str(stor)
                        self.env['DBUS_SESSION_BUS_ADDRESS'] = 'unix:path=/run/user/1000/bus'
                        self.env['PATH'] = '/usr/bin:/bin'
                        self.env['LANG'] = 'C'
                        self.env['XDG_CONFIG_HOME'] = str(self.runtime / 'cfg')
                        self.env['XDG_RUNTIME_DIR'] = str(self.runtime / 'xdg')
                        self.retired = False

                    def verify(self):
                        pass

                    def invoke(self, *args, **kwargs):
                        if args and args[0] == 'pull':
                            pulls.append((self.root.parent.name, args[-1]))
                            return 0, b'', b''
                        if args[:2] == ('image', 'inspect'):
                            role = 'dashboard' if pcg.SNAPSHOT_OWN_IMAGE_REF in args else 'root'
                            leaf, cfg = measure.IMAGE_PROOF[role]
                            return 0, f'sha256:{cfg}|sha256:{leaf}|linux|amd64|7|x'.encode('ascii'), b''
                        if args and args[0] == 'run':
                            if 'c1-scratch' in str(self.root):
                                if c1_disk_stderr:
                                    return 1, b'', f'Error: tmpfs {sentinel_secret}: No space left on device\n'.encode('utf-8')
                                return 1, b'', b''
                            if 'c2-scratch' in str(self.root):
                                return 0, c2_stub_xml, b''
                            return 0, fix['root.xml'], b''
                        if args and args[0] == 'rm' and '--probe-settled-enospc' in args:
                            return 125, b'', f'Error: {sentinel_secret}: No space left on device\n'.encode('utf-8')
                        if args[:2] == ('ps', '--all'):
                            return 0, b'', b''
                        if args[:2] == ('images', '--all'):
                            return 0, f'sha256:{pcg.SNAPSHOT_ROOT_IMAGE_CONFIG}\nsha256:{pcg.SNAPSHOT_OWN_IMAGE_CONFIG}\n'.encode('ascii'), b''
                        return 0, b'', b''

                    def require(self, *args, **kwargs):
                        st, out, _ = self.invoke(*args, **kwargs)
                        if st != 0:
                            raise RuntimeError(f'Private Podman {args[0]} failed (exit {st})')
                        return out

                    def remove_container(self):
                        if main_latch_survives and 'main-store' in str(self.root):
                            # Non-reentrant settled nonzero ENOSPC during container rm, followed by a clean invoke
                            self.invoke('rm', '--probe-settled-enospc')
                            self.invoke('info', '--clean-after-latch')

                    def run(self, image, options, entry, **kwargs):
                        try:
                            return self.invoke('run', '--rm', image)
                        finally:
                            self.remove_container()

                    def cleanup(self):
                        shutil.rmtree(self.runtime)
                        shutil.rmtree(self.root)
                        self.retired = True

                @contextmanager
                def p_ctx(sr):
                    s = PairedStore(sr)
                    try:
                        yield s
                    finally:
                        s.cleanup()

                class PSlot:
                    def __init__(self, sd: Path):
                        self.p = sd / 'copy-slot'
                    def __enter__(self):
                        return self
                    def __exit__(self, *a):
                        pass
                    def stage(self):
                        self.p.mkdir(mode=0o700, exist_ok=True)
                        (self.p / 'ok.py').write_bytes(b'x = 1\n')
                        return self.p
                    def recheck(self):
                        pass
                    def present(self):
                        return self.p.exists()
                    def retire(self):
                        if self.p.exists():
                            shutil.rmtree(self.p)

                class PObs:
                    def __init__(self, prof):
                        self._custody = pcg.new_custody_record()
                        self._thread = None
                        self._started = True
                        self._start_pending = False
                        self.dispatch_never_occurred = False
                        self.error = None
                        self.result = _valid_observer_record(prof)
                    def start(self):
                        pass
                    def is_alive(self):
                        return False
                    def is_settled(self):
                        return True
                    def stop_and_join(self, timeout=5.0):
                        pass

                expect_fail = c1_disk_stderr or main_latch_survives
                with mock.patch.object(pcg, 'configure_systemd_cgroup_store', return_value={'cgroup_manager': 'systemd'}):
                    if expect_fail:
                        with self.assertRaises(measure.RefusalError):
                            measure.run_arm(
                                'candidate',
                                git_dir=fix['git_dir'], scratch_dir=scratch, out_dir=out_dir,
                                candidate_sandbox_path=CANDIDATE_SANDBOX_PATH,
                                workflow_sha256=wf_sha, hosted_override=_make_hosted(wf_sha),
                                store_ctx_factory=p_ctx,
                                observer_factory=lambda prof, st, **kw: PObs(prof),
                                tooling_builder=lambda sd, sb: sd / 'tooling',
                                jobs_provider=lambda gd: ([('tests', 'tests', 't_a.py')], [('tools/dashboard/tests', '.', 'test_d.py')]),
                                report_merger=lambda r, o: fix['report.xml'],
                                checkout_verifier=lambda gd: None,
                                source_copy_slot_factory=lambda gd, sd: PSlot(sd),
                                cgroup_retire_fn=lambda p, **k: True,
                            )
                    else:
                        measure.run_arm(
                            'candidate',
                            git_dir=fix['git_dir'], scratch_dir=scratch, out_dir=out_dir,
                            candidate_sandbox_path=CANDIDATE_SANDBOX_PATH,
                            workflow_sha256=wf_sha, hosted_override=_make_hosted(wf_sha),
                            store_ctx_factory=p_ctx,
                            observer_factory=lambda prof, st, **kw: PObs(prof),
                            tooling_builder=lambda sd, sb: sd / 'tooling',
                            jobs_provider=lambda gd: ([('tests', 'tests', 't_a.py')], [('tools/dashboard/tests', '.', 'test_d.py')]),
                            report_merger=lambda r, o: fix['report.xml'],
                            checkout_verifier=lambda gd: None,
                            source_copy_slot_factory=lambda gd, sd: PSlot(sd),
                            cgroup_retire_fn=lambda p, **k: True,
                        )
                raw = (out_dir / 'receipt.json').read_text(encoding='ascii')
                self.assertNotIn(sentinel_secret, raw)
                return json.loads(raw), pulls

            rec_c1_ok, pulls_c1_ok = run_c1_paired('c1_exit1_clean', c1_disk_stderr=False)
            self.assertTrue(rec_c1_ok['passed'])
            self.assertTrue(rec_c1_ok['controls']['c1']['passed'])
            self.assertIs(rec_c1_ok['controls']['c1']['settled_disk_space_observed'], False)
            self.assertEqual(rec_c1_ok['controls']['c1']['stderr_category'], 'none')
            self.assertTrue(rec_c1_ok['controls']['c2']['passed'])
            self.assertEqual(len(pulls_c1_ok), 4)

            rec_c1_disk, pulls_c1_disk = run_c1_paired('c1_exit1_disk_stderr', c1_disk_stderr=True)
            self.assertFalse(rec_c1_disk['passed'])
            self.assertFalse(rec_c1_disk['controls']['c1']['passed'], 'C1 exit 1 + settled disk stderr MUST disqualify C1')
            self.assertIs(rec_c1_disk['controls']['c1']['settled_disk_space_observed'], True)
            self.assertEqual(rec_c1_disk['controls']['c1']['stderr_category'], 'disk_space')
            self.assertEqual(rec_c1_disk['controls']['c1']['cleanup_state'], 'retired_clean')
            self.assertEqual(rec_c1_disk['cleanup_state'], 'retired_clean', 'Safe retirement must still complete')
            self.assertEqual(rec_c1_disk['refusal_reason'], 'disk_space_enospc')
            self.assertEqual(rec_c1_disk['two_image_vfs_fit_verdict'], {'passed': False, 'reason': 'disk_space_enospc'})
            self.assertEqual(len(pulls_c1_disk), 3, 'C2 MUST NOT be acquired after C1 settled disk evidence')
            self.assertNotIn('c2', rec_c1_disk['controls'])
            self.assertTrue(any(p['label'] == 'post_c1_cleanup' for p in rec_c1_disk['statvfs_checkpoints']))

            rec_prior, pulls_prior = run_c1_paired('prior_main_latch_survives', c1_disk_stderr=False, main_latch_survives=True)
            self.assertFalse(rec_prior['passed'])
            self.assertEqual(rec_prior['refusal_reason'], 'disk_space_enospc')
            self.assertEqual(rec_prior['two_image_vfs_fit_verdict'], {'passed': False, 'reason': 'disk_space_enospc'})
            self.assertEqual(len(pulls_prior), 1, 'Dashboard pull MUST NOT start after prior main-store settled disk latch')

    def test_v8_g5_binding_a6_151_stream_file_final_census_and_zip_evidence(self):
        """G5 (A6:151 binding evidence): instrumented read-size traces, short-read/reduced-limit, final-census settlement, ZIP XML/symlink."""
        orig_os_read = os.read

        # 1. Instrumented _run_bounded_command: real-pipe (fd, requested, actual_len) trace + deterministic short-return fixture
        overcap_trace = []  # list of (fd, requested_n, actual_return_len_or_None_for_EAGAIN)
        charged_over = {'n': 0}
        tracked_fds: set[int] = set()
        orig_popen = subprocess.Popen

        def spy_popen(*a, **k):
            p = orig_popen(*a, **k)
            if p.stdout is not None:
                tracked_fds.add(p.stdout.fileno())
            if p.stderr is not None:
                tracked_fds.add(p.stderr.fileno())
            return p

        def spy_over_read(fd, n):
            if fd not in tracked_fds:
                return orig_os_read(fd, n)
            try:
                data = orig_os_read(fd, n)
            except BlockingIOError:
                overcap_trace.append((fd, n, None))
                raise
            overcap_trace.append((fd, n, len(data)))
            return data

        cust_over = pcg.new_custody_record()
        with mock.patch.object(pcg.subprocess, 'Popen', side_effect=spy_popen), \
             mock.patch.object(os, 'read', side_effect=spy_over_read):
            rc, out, err = pcg._run_bounded_command(
                [sys.executable, '-c', 'import sys; sys.stdout.buffer.write(b"a"*9000); sys.stderr.buffer.write(b"b"*9000); sys.stdout.flush(); sys.stderr.flush()'],
                env={'PATH': '/usr/bin:/bin'}, cwd='/tmp', timeout=5.0, limit=pcg.INSPECT_LIMIT_B,
                custody=cust_over, charge_fn=lambda k: charged_over.__setitem__('n', charged_over['n'] + k),
            )
        self.assertEqual((rc, out, err), (-2, b'', b'output_limit'))
        prior_actual = 0
        self.assertTrue(overcap_trace)
        for fd_i, req_n, ret_len in overcap_trace:
            self.assertLess(prior_actual, pcg.INSPECT_LIMIT_B, f'ZERO read permitted after exhaustion: {overcap_trace}')
            expected_max_req = min(4096, pcg.INSPECT_LIMIT_B - prior_actual)
            self.assertTrue(1 <= req_n <= expected_max_req, f'Request {req_n} exceeded {expected_max_req} at prior={prior_actual}')
            if ret_len is not None:
                prior_actual += ret_len
        self.assertEqual(prior_actual, pcg.INSPECT_LIMIT_B, 'Actual consumed bytes must equal cap 16,384 B')
        self.assertEqual(charged_over['n'], pcg.INSPECT_LIMIT_B, 'charge_fn must match exact consumed 16,384 B')
        self.assertFalse(pcg.custody_is_unsettled(cust_over))

        # Deterministic positive short-return helper/selector/process fixture (limit=5000):
        # Call 1 req<=4096 returns 1000B -> Call 2 req<=4000 returns 4000B (exact 5000B) -> Call 3 sentinel MUST NOT fire!
        det_trace = []
        det_charged = {'n': 0}
        det_cust = pcg.new_custody_record()

        class DetPipe:
            def __init__(self, fd_num: int):
                self._fd = fd_num
            def fileno(self):
                return self._fd
            def close(self):
                pass

        class DetProc:
            pid = 888888
            def __init__(self):
                self.stdout = DetPipe(101)
                self.stderr = DetPipe(102)
                self._killed = False
            def poll(self):
                return -9 if self._killed else None

        class DetSel:
            def __init__(self):
                self._map = {}
            def register(self, fileobj, events, data=None):
                self._map[fileobj] = pcg.selectors.SelectorKey(fileobj, fileobj.fileno(), events, data)
            def unregister(self, fileobj):
                self._map.pop(fileobj, None)
            def get_map(self):
                return self._map
            def select(self, timeout=None):
                for key in self._map.values():
                    if key.data == 'out':
                        return [(key, pcg.selectors.EVENT_READ)]
                return []
            def close(self):
                self._map.clear()

        det_proc = DetProc()
        det_returns = iter([b'a' * 1000, b'b' * 4000])

        def det_os_read(fd, n):
            try:
                chunk = next(det_returns)
            except StopIteration as stop_exc:
                raise AssertionError(f'Sentinel 3rd read after exhaustion MUST NEVER happen (fd={fd}, n={n})') from stop_exc
            det_trace.append((fd, n, len(chunk)))
            return chunk

        def det_killpg(pid, sig):
            det_proc._killed = True

        with mock.patch.object(pcg.subprocess, 'Popen', return_value=det_proc), \
             mock.patch.object(pcg.os, 'set_blocking'), \
             mock.patch.object(pcg.selectors, 'DefaultSelector', return_value=DetSel()), \
             mock.patch.object(pcg.os, 'read', side_effect=det_os_read), \
             mock.patch.object(pcg.os, 'killpg', side_effect=det_killpg):
            rc_u, _, err_u = pcg._run_bounded_command(
                ['/bin/true'], env={}, cwd='/tmp', timeout=5.0, limit=5000,
                custody=det_cust, charge_fn=lambda k: det_charged.__setitem__('n', det_charged['n'] + k),
            )
        self.assertEqual((rc_u, err_u), (-2, b'output_limit'))
        self.assertEqual(det_trace, [(101, 4096, 1000), (101, 4000, 4000)])
        self.assertEqual(det_charged['n'], 5000)
        self.assertFalse(pcg.custody_is_unsettled(det_cust))

        # Partial-timeout combined stdout+stderr charging
        charged_to = {'n': 0}
        cust_to = pcg.new_custody_record()
        rc_to, _, err_to = pcg._run_bounded_command(
            [sys.executable, '-c', 'import sys, time; sys.stdout.buffer.write(b"x"*300); sys.stderr.buffer.write(b"y"*200); sys.stdout.flush(); sys.stderr.flush(); time.sleep(10)'],
            env={'PATH': '/usr/bin:/bin'}, cwd='/tmp', timeout=0.25, limit=pcg.INSPECT_LIMIT_B,
            custody=cust_to, charge_fn=lambda k: charged_to.__setitem__('n', charged_to['n'] + k),
        )
        self.assertEqual((rc_to, err_to), (-1, b'timeout'))
        self.assertEqual(charged_to['n'], 500, 'Partial stdout+stderr before timeout MUST be charged exactly')
        self.assertFalse(pcg.custody_is_unsettled(cust_to))

        # Failed-child combined stdout+stderr charging
        charged_fail = {'n': 0}
        cust_fail = pcg.new_custody_record()
        rc_f, _, _ = pcg._run_bounded_command(
            [sys.executable, '-c', 'import sys; sys.stdout.buffer.write(b"p"*123); sys.stderr.buffer.write(b"q"*45); sys.exit(125)'],
            env={'PATH': '/usr/bin:/bin'}, cwd='/tmp', timeout=5.0, limit=pcg.INSPECT_LIMIT_B,
            custody=cust_fail, charge_fn=lambda k: charged_fail.__setitem__('n', charged_fail['n'] + k),
        )
        self.assertEqual(rc_f, 125)
        self.assertEqual(charged_fail['n'], 168)
        self.assertFalse(pcg.custody_is_unsettled(cust_fail))

        # 2. Instrumented _read_complete_bounded_file: short-read accumulation, full-buffer zero-+1 refusal, reduced-eff-limit refusal
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            f_short = root / 'short.txt'
            f_short.write_bytes(b'abcdef')
            short_sizes = []
            chunks_short = iter([b'abc', b'def', b''])
            b_short = pcg.ObserverBudget(pcg.SERIAL_ROOT_PROFILE)
            b_short.begin_tick()
            with mock.patch.object(os, 'read', side_effect=lambda fd, n: (short_sizes.append(n), next(chunks_short))[1]):
                got_short = pcg._read_complete_bounded_file(f_short, 64, budget=b_short, pool='live')
            self.assertEqual(got_short, b'abcdef')
            self.assertEqual(short_sizes, [64, 61, 58], 'Must accumulate short reads with strictly positive sizes until genuine EOF')
            self.assertEqual(b_short.bytes_read, 6)

            f_exact = root / 'exact64.txt'
            f_exact.write_bytes(b'z' * 64)
            exact_sizes = []
            b_exact = pcg.ObserverBudget(pcg.SERIAL_ROOT_PROFILE)
            b_exact.begin_tick()
            with mock.patch.object(os, 'read', side_effect=lambda fd, n: (exact_sizes.append(n), orig_os_read(fd, n))[1]):
                with self.assertRaises(pcg.FileReadLimitError):
                    pcg._read_complete_bounded_file(f_exact, 64, budget=b_exact, pool='live')
            self.assertEqual(exact_sizes, [64], 'Must refuse at exact allowance with ZERO +1 sentinel read and ZERO 0-byte read')
            self.assertEqual(b_exact.bytes_read, 64)

            b_red = pcg.ObserverBudget(pcg.SERIAL_ROOT_PROFILE)
            b_red.begin_tick()
            b_red.live_remaining = 10
            red_sizes = []
            with mock.patch.object(os, 'read', side_effect=lambda fd, n: (red_sizes.append(n), orig_os_read(fd, n))[1]):
                with self.assertRaises(pcg.BudgetExceededError):
                    pcg._read_complete_bounded_file(f_exact, 64, budget=b_red, pool='live')
            self.assertEqual(red_sizes, [10], 'Reduced effective limit must issue exactly eff_limit=10 and refuse BudgetExceededError')
            self.assertEqual(b_red.bytes_read, 10)

            # 3. Final census overflow through REAL default _run_bounded_command + owned ChildProcessRegistry + install_remove_guard
            cid = 'c' * 64
            p_root = root / 'proc_fc'
            cg_root = root / 'cg_fc'
            obs_cg = cg_root / 'host.slice'
            cont_cg = cg_root / f'libpod-{cid}.scope' / 'container'
            obs_cg.mkdir(parents=True, mode=0o700)
            cont_cg.mkdir(parents=True, mode=0o700)
            (p_root / 'self').mkdir(parents=True, mode=0o700)
            (p_root / 'self' / 'cgroup').write_bytes(b'0::/host.slice\n')
            (p_root / '200' / 'ns').mkdir(parents=True, mode=0o700)
            (p_root / '200' / 'ns' / 'pid').write_bytes(b'')
            (p_root / '200' / 'stat').write_bytes(_make_proc_stat(200, 'S', 1, 200, 999).encode('ascii'))
            (p_root / '200' / 'cgroup').write_bytes(f'0::/libpod-{cid}.scope/container\n'.encode('ascii'))
            script = 'echo hi\n'
            jobs = [('tests', 'tests', 't_a.py')]
            (p_root / '200' / 'cmdline').write_bytes(pcg.build_expected_shell_full_cmdline(script, jobs))
            fake_inspect_py = root / 'inert_inspect_helper.py'
            fake_inspect_py.write_text(f'print("{cid}|true|200")\n', encoding='ascii')

            def _reset_fc_cgroup():
                for fn, raw in (
                    ('cgroup.controllers', b'cpu memory pids\n'),
                    ('cpu.max', pcg.SERIAL_ROOT_PROFILE.cpu_max.encode('ascii') + b'\n'),
                    ('memory.max', pcg.SERIAL_ROOT_PROFILE.memory_max.encode('ascii') + b'\n'),
                    ('pids.max', pcg.SERIAL_ROOT_PROFILE.pids_max.encode('ascii') + b'\n'),
                    ('memory.peak', b'1048576\n'), ('pids.peak', b'2\n'),
                    ('memory.current', b'524288\n'), ('pids.current', b'2\n'),
                    ('cpu.stat', b'usage_usec 1000\n'), ('cgroup.procs', b'200\n'),
                ):
                    (cont_cg / fn).write_bytes(raw)

            class OverflowOnExitPoller:
                def __init__(self):
                    self.fd = None
                def register(self, fd, mask):
                    self.fd = fd
                def poll(self, timeout_ms=None):
                    (cont_cg / 'cgroup.procs').write_bytes(b'200\n' * 1200)
                    return [(self.fd, select.POLLIN)]

            # (3a) Positive owned-child settlement through real _run_bounded_command + final overflow + install_remove_guard
            _reset_fc_cgroup()
            obs_fc = pcg.PhaseBObserver(
                pcg.SERIAL_ROOT_PROFILE,
                podman_flags=[sys.executable, str(fake_inspect_py)],
                podman_env={'PATH': '/usr/bin:/bin'},
                cwd=root,
                expected_shell_prefix=pcg.build_expected_shell_prefix(script),
                expected_full_cmdline=pcg.build_expected_shell_full_cmdline(script, jobs),
                proc_root=p_root, cgroup_root=cg_root, clock_ns=lambda: 10_000_000,
                inspect_runner=None,  # exercises REAL default _run_bounded_command + ChildProcessRegistry + _custody!
                pidfd_opener=lambda pid: 88, poller_factory=OverflowOnExitPoller, close_fn=lambda fd: None,
            )
            reg_pids = []
            reaped_pids = []
            orig_reg = obs_fc._child_registry.register
            orig_poll_clear = obs_fc._child_registry.poll_and_clear_if_reaped

            def spy_reg(proc, token=None):
                reg_pids.append(proc.pid)
                return orig_reg(proc, token)

            def spy_poll_clear(proc, *, reap_token=None, custody_records=None):
                rc_val = orig_poll_clear(proc, reap_token=reap_token, custody_records=custody_records)
                if rc_val is not None:
                    reaped_pids.append(proc.pid)
                return rc_val

            obs_fc._child_registry.register = spy_reg
            obs_fc._child_registry.poll_and_clear_if_reaped = spy_poll_clear

            removed = {'ok': False}
            class StubStore:
                def remove_container(self):
                    removed['ok'] = True
            gate = {'blocked': False, 'reason': None, 'client_blocked': False, 'client_reason': None, 'scope_blocked': False, 'scope_reason': None}
            stub_store = StubStore()
            pcg.install_remove_guard(stub_store, obs_fc, teardown_gate=gate)
            obs_fc.start()
            try:
                # Bounded event rendezvous (no sleep): confirm discovery, recheck, live tick, and final overflow finished BEFORE guarded removal
                self.assertTrue(
                    obs_fc._run_exited.wait(timeout=5.0),
                    'Observer must complete owned inspect calls and final-census overflow before guarded removal',
                )
                self.assertIsNotNone(obs_fc.result)
                self.assertFalse(obs_fc.result['passed'])
                self.assertEqual(obs_fc.result['reason'], 'file_read_limit_exceeded')
                self.assertEqual(obs_fc.result['exit_tail_scope'], 'unobserved')
                self.assertEqual(len(reg_pids), 2, f'Expected 2 real owned inspect children (discover + recheck), got {reg_pids}')
                self.assertEqual(reaped_pids, reg_pids, 'Both owned inspect children must be affirmatively reaped & cleared')
                self.assertGreater(obs_fc.discovery_bytes, 0)
                self.assertFalse(obs_fc._child_registry.has_active())
                self.assertFalse(pcg.custody_is_unsettled(obs_fc._custody))

                stub_store.remove_container()
                self.assertTrue(removed['ok'], 'Final census overflow with affirmatively settled owned children MUST allow removal')
                self.assertTrue(pcg.observer_settled(obs_fc, require_result=True))
            finally:
                obs_fc.stop_and_join(timeout=pcg.OBSERVER_JOIN_TIMEOUT_S)

            # (3b) Negative custody control on SAME composed final-overflow path: unretired owned child custody BLOCKS removal!
            _reset_fc_cgroup()
            obs_unc = pcg.PhaseBObserver(
                pcg.SERIAL_ROOT_PROFILE,
                podman_flags=[sys.executable, str(fake_inspect_py)],
                podman_env={'PATH': '/usr/bin:/bin'},
                cwd=root,
                expected_shell_prefix=pcg.build_expected_shell_prefix(script),
                expected_full_cmdline=pcg.build_expected_shell_full_cmdline(script, jobs),
                proc_root=p_root, cgroup_root=cg_root, clock_ns=lambda: 10_000_000,
                inspect_runner=None,
                pidfd_opener=lambda pid: 88, poller_factory=OverflowOnExitPoller, close_fn=lambda fd: None,
            )
            reg_pids_unc = []
            reaped_pids_unc = []
            orig_reg_unc = obs_unc._child_registry.register
            orig_poll_clear_unc = obs_unc._child_registry.poll_and_clear_if_reaped

            def spy_reg_unc(proc, token=None):
                reg_pids_unc.append(proc.pid)
                return orig_reg_unc(proc, token)

            def spy_poll_clear_unc(proc, *, reap_token=None, custody_records=None):
                rc_val = orig_poll_clear_unc(proc, reap_token=reap_token, custody_records=custody_records)
                if rc_val is not None:
                    reaped_pids_unc.append(proc.pid)
                return rc_val

            obs_unc._child_registry.register = spy_reg_unc
            obs_unc._child_registry.poll_and_clear_if_reaped = spy_poll_clear_unc
            # Simulate a lost pending inspect-child custody token on the owned observer custody record
            obs_unc._custody['pending_tokens'].add(object())
            removed_unc = {'ok': False}
            class StubStoreUnc:
                def remove_container(self):
                    removed_unc['ok'] = True
            gate_unc = {'blocked': False, 'reason': None, 'client_blocked': False, 'client_reason': None, 'scope_blocked': False, 'scope_reason': None}
            stub_unc = StubStoreUnc()
            pcg.install_remove_guard(stub_unc, obs_unc, teardown_gate=gate_unc)
            obs_unc.start()
            try:
                self.assertTrue(
                    obs_unc._run_exited.wait(timeout=5.0),
                    'Negative custody observer must complete owned inspect calls and final-census overflow before guarded removal',
                )
                self.assertIsNotNone(obs_unc.result)
                self.assertFalse(obs_unc.result['passed'])
                self.assertEqual(obs_unc.result['reason'], 'file_read_limit_exceeded')
                self.assertEqual(obs_unc.result['exit_tail_scope'], 'unobserved')
                self.assertEqual(len(reg_pids_unc), 2)
                self.assertEqual(reaped_pids_unc, reg_pids_unc)

                with self.assertRaises(RuntimeError, msg='Unsettled owned child custody MUST block destructive removal on final-overflow path'):
                    stub_unc.remove_container()
                self.assertFalse(removed_unc['ok'])
                self.assertTrue(gate_unc['blocked'])
                self.assertFalse(pcg.observer_settled(obs_unc, require_result=True))
            finally:
                obs_unc.stop_and_join(timeout=pcg.OBSERVER_JOIN_TIMEOUT_S)

            # 4. Original-ZIP XML-size overflow and symlink-mode refusals through actual verify_phase_b_external_readback
            fix = _get_real_9faf_xml_fixture()
            wf_bytes = OFFLINE_WORKFLOW_PATH.read_bytes()
            wf_sha = hashlib.sha256(wf_bytes).hexdigest()
            s_rec = _make_complete_arm_receipt('serial', wf_sha, fix['root.xml'], fix['dashboard.xml'], fix['report.xml'])
            c_rec = _make_complete_arm_receipt('candidate', wf_sha, fix['root.xml'], fix['dashboard.xml'], fix['report.xml'])
            s_comp = s_rec['timings']['arm_comparable_ns']
            c_comp = c_rec['timings']['arm_comparable_ns']
            m_rec = {
                'schema_version': 'phase-b-compare-v1', 'hosted': _make_hosted(wf_sha),
                'serial_sandbox_sha256': SERIAL_SANDBOX_SHA256, 'candidate_sandbox_sha256': EXPECTED_CAND_SHA,
                'root_controller_sha256': EXPECTED_RC_SHA, 'root_bootstrap_sha256': EXPECTED_RB_SHA,
                'ast_systemd_dbus_verified': True, 'canonical_report_sha256': hashlib.sha256(fix['report.xml']).hexdigest(),
                'benchmark_parity_and_timing_verdict': {
                    'passed': True, 'canonical_xml_byte_identical': True,
                    'serial_arm_comparable_ns': s_comp, 'candidate_arm_comparable_ns': c_comp,
                    'serial_timings': dict(s_rec['timings']), 'candidate_timings': dict(c_rec['timings']),
                    'signed_deltas_ns': {
                        'arm_comparable_ns': c_comp - s_comp,
                        'root_only_ns': c_rec['timings']['root_only_ns'] - s_rec['timings']['root_only_ns'],
                        'dashboard_only_ns': c_rec['timings']['dashboard_only_ns'] - s_rec['timings']['dashboard_only_ns'],
                    },
                },
                'two_image_vfs_fit_verdict': {'passed': True, 'serial_checkpoints': 5, 'candidate_checkpoints': 9},
                'production_transfer_verdict': {
                    'status': 'open_pending_root_transfer_disposition',
                    'material_differences_carried': list(pcg.REQUIRED_TRANSFER_DIFFERENCES),
                    'production_saving_attributed': False,
                },
                'current_qualified_production_saving_seconds': None,
            }
            good_sz = _zip_bytes([
                ('receipt.json', measure.json_bytes(s_rec) + b'\n', 0o100644),
                ('root.xml', fix['root.xml'], 0o100644), ('dashboard.xml', fix['dashboard.xml'], 0o100644), ('report.xml', fix['report.xml'], 0o100644),
            ])
            good_cz = _zip_bytes([
                ('receipt.json', measure.json_bytes(c_rec) + b'\n', 0o100644),
                ('root.xml', fix['root.xml'], 0o100644), ('dashboard.xml', fix['dashboard.xml'], 0o100644), ('report.xml', fix['report.xml'], 0o100644),
            ])
            good_mz = _zip_bytes([('compare-receipt.json', measure.json_bytes(m_rec) + b'\n', 0o100644)])

            # (a) Oversize root.xml (> REPORT_LIMIT) inside original serial ZIP
            oversize_sz = _zip_bytes([
                ('receipt.json', measure.json_bytes(s_rec) + b'\n', 0o100644),
                ('root.xml', b'x' * (pcg.REPORT_LIMIT + 1), 0o100644),
                ('dashboard.xml', fix['dashboard.xml'], 0o100644), ('report.xml', fix['report.xml'], 0o100644),
            ])
            with self.assertRaises(ValueError, msg='External readback must refuse oversize XML in original ZIP'):
                pcg.verify_phase_b_external_readback(
                    serial_zip_bytes=oversize_sz, candidate_zip_bytes=good_cz, compare_zip_bytes=good_mz,
                    serial_zip_sha256=hashlib.sha256(oversize_sz).hexdigest(),
                    candidate_zip_sha256=hashlib.sha256(good_cz).hexdigest(),
                    compare_zip_sha256=hashlib.sha256(good_mz).hexdigest(),
                    run_id='50001', run_attempt='1', head_sha='f' * 40,
                    workflow_path=pcg.PUBLIC_WORKFLOW_PATH,
                    workflow_bytes_at_head=wf_bytes, expected_workflow_sha256=wf_sha,
                    canonicalizer=fix['canonicalizer'],
                )

            # (b) Symlink mode (S_IFLNK) on report.xml inside original candidate ZIP
            symlink_cz = _zip_bytes([
                ('receipt.json', measure.json_bytes(c_rec) + b'\n', 0o100644),
                ('root.xml', fix['root.xml'], 0o100644), ('dashboard.xml', fix['dashboard.xml'], 0o100644),
                ('report.xml', fix['report.xml'], stat.S_IFLNK | 0o777),
            ])
            with self.assertRaises(ValueError, msg='External readback must refuse symlink member in original ZIP'):
                pcg.verify_phase_b_external_readback(
                    serial_zip_bytes=good_sz, candidate_zip_bytes=symlink_cz, compare_zip_bytes=good_mz,
                    serial_zip_sha256=hashlib.sha256(good_sz).hexdigest(),
                    candidate_zip_sha256=hashlib.sha256(symlink_cz).hexdigest(),
                    compare_zip_sha256=hashlib.sha256(good_mz).hexdigest(),
                    run_id='50001', run_attempt='1', head_sha='f' * 40,
                    workflow_path=pcg.PUBLIC_WORKFLOW_PATH,
                    workflow_bytes_at_head=wf_bytes, expected_workflow_sha256=wf_sha,
                    canonicalizer=fix['canonicalizer'],
                )

    def test_v12_g6_enclosing_launch_timing_containment_and_c3_equality(self):
        """G6 (v11-RED -> v12-GREEN): enclosing launch duration contains rounding-safe discovery + live span across root/own/C1/C2, plus C3 equality."""
        import copy
        wf_bytes = OFFLINE_WORKFLOW_PATH.read_bytes()
        wf_sha = hashlib.sha256(wf_bytes).hexdigest()
        fix = _get_real_9faf_xml_fixture()
        r_xml, d_xml, rep_xml = fix['root.xml'], fix['dashboard.xml'], fix['report.xml']
        base_s = _make_complete_arm_receipt('serial', wf_sha, r_xml, d_xml, rep_xml)
        base_c = _make_complete_arm_receipt('candidate', wf_sha, r_xml, d_xml, rep_xml)
        expected_run = {k: v for k, v in _make_hosted(wf_sha).items() if k not in ('image_os', 'image_version', 'cpu_count', 'sched_affinity_count')}

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve(strict=True)

            def check_both(label: str, s_rec: dict, c_rec: dict, *, expect_pass: bool):
                d = root / label
                s_dir = d / 'arm-serial'
                c_dir = d / 'arm-candidate'
                s_dir.mkdir(parents=True, mode=0o700)
                c_dir.mkdir(parents=True, mode=0o700)
                for arm_dir, rec in ((s_dir, s_rec), (c_dir, c_rec)):
                    (arm_dir / 'receipt.json').write_bytes(measure.json_bytes(rec) + b'\n')
                    (arm_dir / 'root.xml').write_bytes(r_xml)
                    (arm_dir / 'dashboard.xml').write_bytes(d_xml)
                    (arm_dir / 'report.xml').write_bytes(rep_xml)
                sz = _zip_bytes([
                    ('receipt.json', (s_dir / 'receipt.json').read_bytes(), None),
                    ('root.xml', r_xml, None), ('dashboard.xml', d_xml, None), ('report.xml', rep_xml, None),
                ])
                cz = _zip_bytes([
                    ('receipt.json', (c_dir / 'receipt.json').read_bytes(), None),
                    ('root.xml', r_xml, None), ('dashboard.xml', d_xml, None), ('report.xml', rep_xml, None),
                ])
                s_t, c_t = s_rec['timings'], c_rec['timings']
                m_rec = {
                    'schema_version': 'phase-b-compare-v1',
                    'hosted': _make_hosted(wf_sha),
                    'serial_sandbox_sha256': SERIAL_SANDBOX_SHA256,
                    'candidate_sandbox_sha256': EXPECTED_CAND_SHA,
                    'root_controller_sha256': EXPECTED_RC_SHA,
                    'root_bootstrap_sha256': EXPECTED_RB_SHA,
                    'ast_systemd_dbus_verified': True,
                    'canonical_report_sha256': hashlib.sha256(rep_xml).hexdigest(),
                    'benchmark_parity_and_timing_verdict': {
                        'passed': True, 'canonical_xml_byte_identical': True,
                        'signed_deltas_ns': {
                            'arm_comparable_ns': c_t['arm_comparable_ns'] - s_t['arm_comparable_ns'],
                            'root_only_ns': c_t['root_only_ns'] - s_t['root_only_ns'],
                            'dashboard_only_ns': c_t['dashboard_only_ns'] - s_t['dashboard_only_ns'],
                        },
                        'serial_arm_comparable_ns': s_t['arm_comparable_ns'],
                        'candidate_arm_comparable_ns': c_t['arm_comparable_ns'],
                        'serial_timings': dict(s_t), 'candidate_timings': dict(c_t),
                    },
                    'two_image_vfs_fit_verdict': {'passed': True, 'serial_checkpoints': 5, 'candidate_checkpoints': 9},
                    'production_transfer_verdict': {
                        'status': 'open_pending_root_transfer_disposition',
                        'material_differences_carried': list(pcg.REQUIRED_TRANSFER_DIFFERENCES),
                        'production_saving_attributed': False,
                    },
                    'current_qualified_production_saving_seconds': None,
                }
                mz = _zip_bytes([('compare-receipt.json', measure.json_bytes(m_rec), None)])
                if expect_pass:
                    res = fanin.compare_arms(
                        serial_dir=s_dir, candidate_dir=c_dir,
                        candidate_sandbox_path=CANDIDATE_SANDBOX_PATH,
                        serial_sandbox_sha256=SERIAL_SANDBOX_SHA256,
                        expected_run=expected_run, canonicalizer=fix['canonicalizer'],
                    )
                    self.assertTrue(res['benchmark_parity_and_timing_verdict']['passed'])
                    ext = pcg.verify_phase_b_external_readback(
                        serial_zip_bytes=sz, candidate_zip_bytes=cz, compare_zip_bytes=mz,
                        serial_zip_sha256=hashlib.sha256(sz).hexdigest(),
                        candidate_zip_sha256=hashlib.sha256(cz).hexdigest(),
                        compare_zip_sha256=hashlib.sha256(mz).hexdigest(),
                        run_id='50001', run_attempt='1', head_sha='f' * 40,
                        workflow_path=pcg.PUBLIC_WORKFLOW_PATH,
                        workflow_bytes_at_head=wf_bytes, expected_workflow_sha256=wf_sha,
                        canonicalizer=fix['canonicalizer'],
                    )
                    self.assertTrue(ext['verified'])
                else:
                    with self.assertRaises(fanin.Refused, msg=f'compare_arms must refuse G6 mutation {label}'):
                        fanin.compare_arms(
                            serial_dir=s_dir, candidate_dir=c_dir,
                            candidate_sandbox_path=CANDIDATE_SANDBOX_PATH,
                            serial_sandbox_sha256=SERIAL_SANDBOX_SHA256,
                            expected_run=expected_run, canonicalizer=fix['canonicalizer'],
                        )
                    with self.assertRaises(ValueError, msg=f'external_readback must refuse G6 mutation {label}'):
                        pcg.verify_phase_b_external_readback(
                            serial_zip_bytes=sz, candidate_zip_bytes=cz, compare_zip_bytes=mz,
                            serial_zip_sha256=hashlib.sha256(sz).hexdigest(),
                            candidate_zip_sha256=hashlib.sha256(cz).hexdigest(),
                            compare_zip_sha256=hashlib.sha256(mz).hexdigest(),
                            run_id='50001', run_attempt='1', head_sha='f' * 40,
                            workflow_path=pcg.PUBLIC_WORKFLOW_PATH,
                            workflow_bytes_at_head=wf_bytes, expected_workflow_sha256=wf_sha,
                            canonicalizer=fix['canonicalizer'],
                        )

            def shift_obs_origin(obs: dict, delta_ns: int):
                for k in (
                    'four_workers_first_seen_ns', 'last_parallel_worker_seen_ns',
                    'orphan_last_seen_ns', 'google_serial_first_seen_ns',
                    'last_live_ns', 'container_exit_ns',
                ):
                    if obs.get(k) is not None:
                        obs[k] += delta_ns

            # 1. G6 positives: 1-attempt exact 500ns rounding boundaries, continuation poll floor, final partial N=A+1,
            #    prompt exit, coincident events & exact 250ms spacing, oversleep/shifted local origins, max-overlap (not summed),
            #    C2 exact 2.5s fixed workload with shorter retained event span, and 1s exit tail inside coherent launch
            poll_p = getattr(pcg, 'CONTINUATION_POLL_MIN_NS', 250_000_000)
            c2_min_ns = getattr(pcg, 'C2_FIXED_WORKLOAD_MIN_NS', 2_500_000_000)
            g6_positives = [
                ('g6_one_attempt_exact_500ns_rounding_boundary', lambda s, c: (
                    c['launches']['dashboard'].update({
                        'live_ticks': 1, 'accepted_live_ticks': 1,
                        'discovery_ms': 1.001, 'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_000_000_000,
                    }),
                    # N=1 -> wait_floor=0, span=0, D=1_000_500 -> exact 1_000_500
                    c['timings'].__setitem__('own_measure_ns', 1_000_500),
                    _recompute_arm_timings(c),
                )),
                ('g6_one_attempt_sub_500ns_discovery_boundary', lambda s, c: (
                    c['launches']['dashboard'].update({
                        'live_ticks': 1, 'accepted_live_ticks': 1,
                        'discovery_ms': 0.001, 'last_live_ns': 1000, 'container_exit_ns': 1000,
                    }),
                    c['timings'].__setitem__('own_measure_ns', 500),
                    _recompute_arm_timings(c),
                )),
                ('g6_one_attempt_zero_discovery_zero_span', lambda s, c: (
                    s['launches']['dashboard'].update({
                        'live_ticks': 1, 'accepted_live_ticks': 1,
                        'discovery_ms': 0.0, 'last_live_ns': 5000, 'container_exit_ns': 5000,
                    }),
                    s['timings'].__setitem__('own_measure_ns', 0),
                    _recompute_arm_timings(s),
                )),
                ('g6_exact_prefix_plus_tail_N4_A4_50ms_800999500', lambda s, c: (
                    # N=A=4 -> (4-1)*250ms=750ms prefix waits + 50ms exit tail (E-T) + D=999_500 -> exact 800_999_500
                    s['timings'].__setitem__('root_measure_ns', 999_500 + 3 * poll_p + 50_000_000),
                    _recompute_arm_timings(s),
                    c['timings'].__setitem__('own_measure_ns', 999_500 + 3 * poll_p + 50_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_final_partial_N5_A4_exact_250ms_tail', lambda s, c: (
                    # N=5, A=4 -> 1 trailing partial requires E-T >= 250ms; D + 3*250ms + 250ms = 1_000_999_500
                    c['launches']['dashboard'].update({
                        'live_ticks': 5, 'accepted_live_ticks': 4,
                        'last_live_ns': 2_200_000_000, 'container_exit_ns': 2_200_000_000 + poll_p,
                    }),
                    c['timings'].__setitem__('own_measure_ns', 999_500 + 4 * poll_p),
                    _recompute_arm_timings(c),
                )),
                ('g6_two_partials_N6_A4_exact_500ms_tail', lambda s, c: (
                    # N=6, A=4 -> 2 trailing partials require E-T >= 500ms; D + 3*250ms + 500ms = 1_250_999_500
                    c['launches']['dashboard'].update({
                        'live_ticks': 6, 'accepted_live_ticks': 4,
                        'last_live_ns': 2_200_000_000, 'container_exit_ns': 2_200_000_000 + 2 * poll_p,
                    }),
                    c['timings'].__setitem__('own_measure_ns', 999_500 + 5 * poll_p),
                    _recompute_arm_timings(c),
                )),
                ('g6_c2_O_eq_L_reserved_earlier_A_exact', lambda s, c: (
                    # O=L=1.0s, G=T=2.0s, E=3.4s, A=3: capacity_between=4 >= 2, but C2 O<=L forces >=1 pre-O transition
                    # -> D + 250ms + (3.4s - 1.0s) = 2_650_999_500 (strictly > 2.5s and > prefix_plus_tail 1_900_999_500)
                    c['controls']['c2']['observer'].update({
                        'last_parallel_worker_seen_ns': 1_000_000_000, 'orphan_last_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 2_000_000_000, 'last_live_ns': 2_000_000_000,
                        'container_exit_ns': 3_400_000_000,
                        'accepted_live_ticks': 3, 'live_ticks': 3, 'active_parallel_peak': 1, 'seen_worker_count': 3,
                        'max_pids_seen': 3, 'pids_current_max': 2,
                    }),
                    c['controls']['c2'].__setitem__('container_ns', 999_500 + poll_p + 2_400_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_v17_cand_seen6_F4_eq_L_forced_pre_F4_exact_900999500', lambda s, c: (
                    # N=A=3, F4=L=1.0s, G=T=1.6s, E=1.65s, seen=6: 6th worker forced before F4 -> D+250ms+650ms=900_999_500
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                        'container_exit_ns': 1_650_000_000,
                        'accepted_live_ticks': 3, 'live_ticks': 3, 'seen_worker_count': 6,
                        'observer_max_tick_bytes': 4096, 'observer_bytes_read': 24000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 999_500 + poll_p + 650_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_v17_cand_seen6_L_gt_F4_extra_fits_later_800ms_valid', lambda s, c: (
                    # Same span/counts, but L=1.25s > F4=1.0s so 6th worker fits at L after F4 -> 800ms valid!
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_250_000_000,
                        'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                        'container_exit_ns': 1_650_000_000,
                        'accepted_live_ticks': 3, 'live_ticks': 3, 'seen_worker_count': 6,
                        'observer_max_tick_bytes': 4096, 'observer_bytes_read': 24000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 800_000_000),
                    _recompute_arm_timings(c),
                )),
                # G6 v20 joint byte+time ordering counterparts: W=4568 requires pre-F4 tick (900_999_500 ns); W=4569 allows F4-first (800ms)
                ('g6_v20_cand_N3_A3_R1_seen5_W4568_exact_900999500_valid', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                        'container_exit_ns': 1_650_000_000,
                        'accepted_live_ticks': 3, 'live_ticks': 3, 'recensus_count': 1, 'seen_worker_count': 5,
                        'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                        'observer_max_tick_bytes': 4096,
                        'observer_bytes_read': 4681 + 4568,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 999_500 + poll_p + 650_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_v20_cand_N3_A3_R1_seen5_W4569_F4_first_800ms_valid', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                        'container_exit_ns': 1_650_000_000,
                        'accepted_live_ticks': 3, 'live_ticks': 3, 'recensus_count': 1, 'seen_worker_count': 5,
                        'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                        'observer_max_tick_bytes': 4096,
                        'observer_bytes_read': 4681 + 4569,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 800_000_000),
                    _recompute_arm_timings(c),
                )),
                # G6 v21 joint timestamp-gap -> byte-branch ordering counterparts (400ms forces pre-F4 tick -> H>=870 or R=1; 600ms allows F4-first)
                ('g6_v21_cand_N3_A3_R2_H870_400ms_800ms_exact_valid', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 1_400_000_000, 'last_live_ns': 1_400_000_000,
                        'container_exit_ns': 1_450_000_000,
                        'accepted_live_ticks': 3, 'live_ticks': 3, 'recensus_count': 2, 'seen_worker_count': 5,
                        'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                        'observer_max_tick_bytes': 870, 'observer_bytes_read': 24000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 800_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_v21_cand_N3_A3_R1_H826_400ms_800ms_counterpart_valid', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 1_400_000_000, 'last_live_ns': 1_400_000_000,
                        'container_exit_ns': 1_450_000_000,
                        'accepted_live_ticks': 3, 'live_ticks': 3, 'recensus_count': 1, 'seen_worker_count': 5,
                        'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                        'observer_max_tick_bytes': 826, 'observer_bytes_read': 24000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 800_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_v21_cand_N3_A3_R2_H826_600ms_800ms_F4_first_valid', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                        'container_exit_ns': 1_650_000_000,
                        'accepted_live_ticks': 3, 'live_ticks': 3, 'recensus_count': 2, 'seen_worker_count': 5,
                        'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                        'observer_max_tick_bytes': 826, 'observer_bytes_read': 24000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 800_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_v17_c2_L_lt_O_peak1_seen3_forced_pre_L_exact_2900999500', lambda s, c: (
                    # N=A=4, L=10s, O=10.5s, G=T=12.5s, E=12.65s, peak=1, seen=3 -> 1 tick before L -> D+250ms+2.65s=2_900_999_500
                    c['controls']['c2']['observer'].update({
                        'last_parallel_worker_seen_ns': 10_000_000_000, 'orphan_last_seen_ns': 10_500_000_000,
                        'google_serial_first_seen_ns': 12_500_000_000, 'last_live_ns': 12_500_000_000,
                        'container_exit_ns': 12_650_000_000,
                        'accepted_live_ticks': 4, 'live_ticks': 4, 'active_parallel_peak': 1, 'seen_worker_count': 3,
                        'max_pids_seen': 3, 'pids_current_max': 2,
                    }),
                    c['controls']['c2'].__setitem__('container_ns', 999_500 + poll_p + 2_650_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_v17_c2_L_lt_O_peak2_seen3_2_8s_counterpart_valid', lambda s, c: (
                    # Same timestamps, peak=2 -> both A & B fit on L, zero forced pre-L tick -> 2.8s valid!
                    c['controls']['c2']['observer'].update({
                        'last_parallel_worker_seen_ns': 10_000_000_000, 'orphan_last_seen_ns': 10_500_000_000,
                        'google_serial_first_seen_ns': 12_500_000_000, 'last_live_ns': 12_500_000_000,
                        'container_exit_ns': 12_650_000_000,
                        'accepted_live_ticks': 4, 'live_ticks': 4, 'active_parallel_peak': 2, 'seen_worker_count': 3,
                        'max_pids_seen': 3, 'pids_current_max': 3,
                    }),
                    c['controls']['c2'].__setitem__('container_ns', 2_800_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_cand_pre_event_capacity_reservation_exact', lambda s, c: (
                    # A=5, F=L=1.0s, G=T=1.3s, E=1.35s: capacity_between=1, pre_needed=3 -> D+750ms+350ms=1_100_999_500
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                        'container_exit_ns': 1_350_000_000,
                        'accepted_live_ticks': 5, 'live_ticks': 5, 'seen_worker_count': 6,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 999_500 + 3 * poll_p + 350_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_prompt_exit_0ns_and_exact_250ms_coincident_spacing', lambda s, c: (
                    c['launches']['root'].update({
                        'discovery_ms': 1.0,
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 1_000_000_000 + poll_p, 'last_live_ns': 1_000_000_000 + poll_p,
                        'container_exit_ns': 1_000_000_000 + poll_p,
                        'accepted_live_ticks': 2, 'live_ticks': 2, 'seen_worker_count': 5,
                    }),
                    # D=999_500 + max(250ms, 250ms) = 250_999_500 (exact prompt exit 0ns after last_live!)
                    c['timings'].__setitem__('root_measure_ns', 999_500 + poll_p),
                    _recompute_arm_timings(c),
                )),
                ('g6_max_overlap_not_summed_cand_root', lambda s, c: (
                    # N=4 (wait_floor=750ms) overlaps E-L=1.25s -> D + max(750ms, 1.25s) = 1_250_999_500 (NOT 2.0s!)
                    c['timings'].__setitem__('root_measure_ns', 999_500 + 1_250_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_oversleep_and_shifted_independent_local_origins', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 2_200_000_000,
                        'google_serial_first_seen_ns': 4_700_000_000, 'last_live_ns': 6_000_000_000,
                        'container_exit_ns': 6_100_000_000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 7_000_000_000),
                    _recompute_arm_timings(c),
                    shift_obs_origin(s['launches']['root'], 90_000_000_000_000),
                    shift_obs_origin(c['launches']['root'], 50_000_000_000_000),
                    shift_obs_origin(c['controls']['c1']['observer'], 12_345_678_900_000),
                    shift_obs_origin(c['controls']['c2']['observer'], 77_777_777_700_000),
                )),
                ('g6_c2_exact_2_5s_workload_with_shorter_event_span', lambda s, c: (
                    # discovery=100ms + span=1.4s = 1.5s < 2.5s; E-O=1.1s>=1s; C2 container_ns == 2.5s passes without double-counting discovery!
                    c['controls']['c2']['observer'].__setitem__('discovery_ms', 100.0),
                    c['controls']['c2'].__setitem__('container_ns', c2_min_ns),
                    _recompute_arm_timings(c),
                )),
                ('g6_c2_exact_1_0s_after_O_google_mid_sleep_prompt_exit', lambda s, c: (
                    # L=1.0s, O=1.3s, G=2.0s, T=E=2.3s: E-O=1.0s exact, E-G=0.3s<1s (Google mid-sleep), prompt exit E==T, outer 2.5s overlap!
                    c['controls']['c2']['observer'].update({
                        'last_parallel_worker_seen_ns': 1_000_000_000, 'orphan_last_seen_ns': 1_300_000_000,
                        'google_serial_first_seen_ns': 2_000_000_000, 'last_live_ns': 2_300_000_000,
                        'container_exit_ns': 2_300_000_000,
                    }),
                    c['controls']['c2'].__setitem__('container_ns', c2_min_ns),
                    _recompute_arm_timings(c),
                )),
                ('g6_c2_exact_1_0s_after_L_when_O_lt_L', lambda s, c: (
                    # O=1.0s, L=1.3s, G=2.0s, T=E=2.3s: E-L=1.0s exact (L > O), A=5 (earlier A + O + L + G + T)
                    c['controls']['c2']['observer'].update({
                        'orphan_last_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_300_000_000,
                        'google_serial_first_seen_ns': 2_000_000_000, 'last_live_ns': 2_300_000_000,
                        'container_exit_ns': 2_300_000_000, 'accepted_live_ticks': 5, 'live_ticks': 5,
                    }),
                )),
                ('g6_1s_exit_tail_inside_sufficient_launch', lambda s, c: (
                    c['launches']['root'].update({
                        'exit_tail_scope': 'through_last_live_sample_before_exit',
                        'last_live_ns': 3_000_000_000, 'container_exit_ns': 4_000_000_000,
                        'exit_tail_gap_ms': 1000.0, 'final_procs_empty': None,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 5_000_000_000),
                    _recompute_arm_timings(c),
                )),
            ]
            for tag, mut in g6_positives:
                ps, pc = copy.deepcopy(base_s), copy.deepcopy(base_c)
                mut(ps, pc)
                check_both(tag, ps, pc, expect_pass=True)

            # 2. G6 isolated refusals: C2 local E - max(L, O) < 1s, count-wait floor, distinct-event spacing, C2 2.5s fixed workload,
            #    discovery-too-long, span-too-long, SUM-too-long (root/own/C1/C2), and C3 mismatch in BOTH directions
            c2_g_sleep_ns = getattr(pcg, 'C2_GOOGLE_SERIAL_SLEEP_MIN_NS', 1_000_000_000)
            g6_negatives = [
                # C2 local sequential workload ordering: E - max(L, O) >= 1.0s (Google sleep strictly after parallel+orphan barrier)
                ('g6_c2_E_minus_L_950ms_violates_google_1s_sleep', lambda s, c: (
                    c['controls']['c2']['observer'].update({
                        'last_parallel_worker_seen_ns': 1_300_000_000, 'orphan_last_seen_ns': 1_600_000_000,
                        'google_serial_first_seen_ns': 1_900_000_000, 'last_live_ns': 2_200_000_000,
                        'container_exit_ns': 2_250_000_000,
                    }),
                )),
                ('g6_c2_E_minus_O_1ns_below_1s_when_L_lt_O', lambda s, c: (
                    # L=1.0s (E-L=1.3s>=1s), O=1.3s (E-O=999_999_999ns<1s) -> isolates O strictly after L!
                    c['controls']['c2']['observer'].update({
                        'last_parallel_worker_seen_ns': 1_000_000_000, 'orphan_last_seen_ns': 1_300_000_000,
                        'google_serial_first_seen_ns': 1_900_000_000, 'last_live_ns': 2_250_000_000,
                        'container_exit_ns': 1_300_000_000 + c2_g_sleep_ns - 1,
                    }),
                    c['controls']['c2'].__setitem__('container_ns', 10_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_c2_E_minus_L_1ns_below_1s_when_O_lt_L', lambda s, c: (
                    # O=1.0s (E-O=1.3s>=1s), L=1.3s (E-L=999_999_999ns<1s), A=5 -> isolates ONLY E-L < 1s!
                    c['controls']['c2']['observer'].update({
                        'orphan_last_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_300_000_000,
                        'google_serial_first_seen_ns': 1_900_000_000, 'last_live_ns': 2_250_000_000,
                        'container_exit_ns': 1_300_000_000 + c2_g_sleep_ns - 1,
                        'accepted_live_ticks': 5, 'live_ticks': 5,
                    }),
                    c['controls']['c2'].__setitem__('container_ns', 10_000_000_000),
                    _recompute_arm_timings(c),
                )),
                # Attempted-count continuation wait floor violated (each with coherent tail & ample bytes)
                ('g6_count_wait_floor_violated_by_1ns_cand_root', lambda s, c: (
                    # N=20, A=4 -> 16 trailing partials require 4.0s tail; D + 3*250ms + 4.0s = 4_750_999_500
                    c['launches']['root'].update({
                        'live_ticks': 20, 'accepted_live_ticks': 4,
                        'container_exit_ns': 2_200_000_000 + 16 * poll_p,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 999_500 + 19 * poll_p - 1),
                    _recompute_arm_timings(c),
                )),
                ('g6_count_wait_floor_final_partial_N5_A4_uses_N_not_A', lambda s, c: (
                    # N=5, A=4 with valid 250ms tail -> D + 3*250ms + 250ms = 1_000_999_500; 999ms fails enclosing!
                    c['launches']['dashboard'].update({
                        'live_ticks': 5, 'accepted_live_ticks': 4,
                        'last_live_ns': 2_200_000_000, 'container_exit_ns': 2_200_000_000 + poll_p,
                    }),
                    c['timings'].__setitem__('own_measure_ns', 999_000_000),
                    _recompute_arm_timings(c),
                )),
                # G6 v15 isolated prefix+tail, trailing partial tail, C2 earliest-O prior-A, and pre-event capacity refusals
                ('g6_v15_prefix_plus_tail_N4_A4_50ms_old_750999500_refused', lambda s, c: (
                    s['timings'].__setitem__('root_measure_ns', 999_500 + 3 * poll_p),
                    _recompute_arm_timings(s),
                )),
                ('g6_v15_prefix_plus_tail_N4_A4_50ms_800999499_short_1ns', lambda s, c: (
                    s['timings'].__setitem__('root_measure_ns', 999_500 + 3 * poll_p + 50_000_000 - 1),
                    _recompute_arm_timings(s),
                )),
                ('g6_v15_one_partial_N5_A4_50ms_tail_ample_enclosing_refused', lambda s, c: (
                    c['launches']['dashboard'].update({
                        'live_ticks': 5, 'accepted_live_ticks': 4,
                        'last_live_ns': 2_200_000_000, 'container_exit_ns': 2_250_000_000,
                    }),
                    c['timings'].__setitem__('own_measure_ns', 20_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_v15_one_partial_N5_A4_tail_1ns_short_ample_enclosing', lambda s, c: (
                    c['launches']['dashboard'].update({
                        'live_ticks': 5, 'accepted_live_ticks': 4,
                        'last_live_ns': 2_200_000_000, 'container_exit_ns': 2_200_000_000 + poll_p - 1,
                    }),
                    c['timings'].__setitem__('own_measure_ns', 20_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_v15_two_partials_N6_A4_tail_1ns_short_ample_enclosing', lambda s, c: (
                    c['launches']['dashboard'].update({
                        'live_ticks': 6, 'accepted_live_ticks': 4,
                        'last_live_ns': 2_200_000_000, 'container_exit_ns': 2_200_000_000 + 2 * poll_p - 1,
                    }),
                    c['timings'].__setitem__('own_measure_ns', 20_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_v15_c2_O_eq_L_prior_A_reservation_short_by_1ns', lambda s, c: (
                    c['controls']['c2']['observer'].update({
                        'last_parallel_worker_seen_ns': 1_000_000_000, 'orphan_last_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 2_000_000_000, 'last_live_ns': 2_000_000_000,
                        'container_exit_ns': 3_400_000_000,
                        'accepted_live_ticks': 3, 'live_ticks': 3, 'active_parallel_peak': 1, 'seen_worker_count': 3,
                        'max_pids_seen': 3, 'pids_current_max': 2,
                    }),
                    c['controls']['c2'].__setitem__('container_ns', 999_500 + poll_p + 2_400_000_000 - 1),
                    _recompute_arm_timings(c),
                )),
                # G6 v17 isolated forced earlier worker ticks before F4 (candidate) and before L (C2 L<O, peak=1, seen=3)
                ('g6_v17_cand_seen6_F4_eq_L_800ms_refused', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                        'container_exit_ns': 1_650_000_000,
                        'accepted_live_ticks': 3, 'live_ticks': 3, 'seen_worker_count': 6,
                        'observer_max_tick_bytes': 4096, 'observer_bytes_read': 24000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 800_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_v17_cand_seen6_F4_eq_L_900999499_short_by_1ns_refused', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                        'container_exit_ns': 1_650_000_000,
                        'accepted_live_ticks': 3, 'live_ticks': 3, 'seen_worker_count': 6,
                        'observer_max_tick_bytes': 4096, 'observer_bytes_read': 24000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 999_500 + poll_p + 650_000_000 - 1),
                    _recompute_arm_timings(c),
                )),
                # G6 v20 isolated joint byte+time ordering refusals (W=4568 excludes F4-first -> forces pre-F4 poll -> 900_999_500 ns)
                ('g6_v20_cand_N3_A3_R1_seen5_W4568_800ms_refused', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                        'container_exit_ns': 1_650_000_000,
                        'accepted_live_ticks': 3, 'live_ticks': 3, 'recensus_count': 1, 'seen_worker_count': 5,
                        'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                        'observer_max_tick_bytes': 4096,
                        'observer_bytes_read': 4681 + 4568,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 800_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_v20_cand_N3_A3_R1_seen5_W4568_900999499_short_by_1ns_refused', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                        'container_exit_ns': 1_650_000_000,
                        'accepted_live_ticks': 3, 'live_ticks': 3, 'recensus_count': 1, 'seen_worker_count': 5,
                        'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                        'observer_max_tick_bytes': 4096,
                        'observer_bytes_read': 4681 + 4568,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 999_500 + poll_p + 650_000_000 - 1),
                    _recompute_arm_timings(c),
                )),
                ('g6_v20_cand_N3_A3_R1_seen5_W4567_900999500_missing_child_refused', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 1_600_000_000, 'last_live_ns': 1_600_000_000,
                        'container_exit_ns': 1_650_000_000,
                        'accepted_live_ticks': 3, 'live_ticks': 3, 'recensus_count': 1, 'seen_worker_count': 5,
                        'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                        'observer_max_tick_bytes': 4096,
                        'observer_bytes_read': 4681 + 4567,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 999_500 + poll_p + 650_000_000),
                    _recompute_arm_timings(c),
                )),
                # G6 v21 joint timestamp-gap -> byte-branch ordering refusals (400ms gap excludes F4-first; H<=869 excludes pre-F4 F4-retry even at 10s!)
                ('g6_v21_cand_N3_A3_R2_H826_400ms_800ms_refused', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 1_400_000_000, 'last_live_ns': 1_400_000_000,
                        'container_exit_ns': 1_450_000_000,
                        'accepted_live_ticks': 3, 'live_ticks': 3, 'recensus_count': 2, 'seen_worker_count': 5,
                        'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                        'observer_max_tick_bytes': 826, 'observer_bytes_read': 24000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 800_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_v21_cand_N3_A3_R2_H869_400ms_800ms_short1_refused', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 1_400_000_000, 'last_live_ns': 1_400_000_000,
                        'container_exit_ns': 1_450_000_000,
                        'accepted_live_ticks': 3, 'live_ticks': 3, 'recensus_count': 2, 'seen_worker_count': 5,
                        'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                        'observer_max_tick_bytes': 869, 'observer_bytes_read': 24000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 800_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_v21_cand_N3_A3_R2_H869_400ms_10s_outer_never_rescues_refused', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 1_400_000_000, 'last_live_ns': 1_400_000_000,
                        'container_exit_ns': 1_450_000_000,
                        'accepted_live_ticks': 3, 'live_ticks': 3, 'recensus_count': 2, 'seen_worker_count': 5,
                        'max_pids_seen': 5, 'pids_current_max': 5, 'memory_current_max': 5,
                        'observer_max_tick_bytes': 869, 'observer_bytes_read': 24000,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 10_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_v17_c2_L_lt_O_peak1_seen3_2_8s_refused', lambda s, c: (
                    c['controls']['c2']['observer'].update({
                        'last_parallel_worker_seen_ns': 10_000_000_000, 'orphan_last_seen_ns': 10_500_000_000,
                        'google_serial_first_seen_ns': 12_500_000_000, 'last_live_ns': 12_500_000_000,
                        'container_exit_ns': 12_650_000_000,
                        'accepted_live_ticks': 4, 'live_ticks': 4, 'active_parallel_peak': 1, 'seen_worker_count': 3,
                        'max_pids_seen': 3, 'pids_current_max': 2,
                    }),
                    c['controls']['c2'].__setitem__('container_ns', 2_800_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_v17_c2_L_lt_O_peak1_seen3_2900999499_short_by_1ns_refused', lambda s, c: (
                    c['controls']['c2']['observer'].update({
                        'last_parallel_worker_seen_ns': 10_000_000_000, 'orphan_last_seen_ns': 10_500_000_000,
                        'google_serial_first_seen_ns': 12_500_000_000, 'last_live_ns': 12_500_000_000,
                        'container_exit_ns': 12_650_000_000,
                        'accepted_live_ticks': 4, 'live_ticks': 4, 'active_parallel_peak': 1, 'seen_worker_count': 3,
                        'max_pids_seen': 3, 'pids_current_max': 2,
                    }),
                    c['controls']['c2'].__setitem__('container_ns', 999_500 + poll_p + 2_650_000_000 - 1),
                    _recompute_arm_timings(c),
                )),
                ('g6_v15_cand_pre_event_capacity_reservation_short_by_1ns', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 1_300_000_000, 'last_live_ns': 1_300_000_000,
                        'container_exit_ns': 1_350_000_000,
                        'accepted_live_ticks': 5, 'live_ticks': 5, 'seen_worker_count': 6,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 999_500 + 3 * poll_p + 350_000_000 - 1),
                    _recompute_arm_timings(c),
                )),
                ('g6_4_attempts_in_0ns_rejected', lambda s, c: (
                    s['launches']['dashboard'].update({
                        'live_ticks': 4, 'accepted_live_ticks': 4,
                        'discovery_ms': 0.0, 'last_live_ns': 5000, 'container_exit_ns': 5000,
                    }),
                    s['timings'].__setitem__('own_measure_ns', 0),
                    _recompute_arm_timings(s),
                )),
                # Distinct retained live-event spacing < 250ms despite ample enclosing duration
                ('g6_distinct_event_spacing_1ms_ample_enclosing_cand', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 1_001_000_000, 'last_live_ns': 1_001_000_000,
                        'container_exit_ns': 1_002_000_000,
                        'accepted_live_ticks': 2, 'live_ticks': 2, 'seen_worker_count': 5,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 20_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_distinct_event_spacing_1ns_below_250ms_cand', lambda s, c: (
                    c['launches']['root'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_000_000_000,
                        'google_serial_first_seen_ns': 1_000_000_000 + poll_p - 1, 'last_live_ns': 1_000_000_000 + poll_p - 1,
                        'container_exit_ns': 1_000_000_000 + poll_p,
                        'accepted_live_ticks': 2, 'live_ticks': 2, 'seen_worker_count': 5,
                    }),
                    c['timings'].__setitem__('root_measure_ns', 20_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_distinct_event_spacing_too_close_c1', lambda s, c: (
                    c['controls']['c1']['observer'].update({
                        'four_workers_first_seen_ns': 1_000_000_000, 'last_parallel_worker_seen_ns': 1_100_000_000,
                    }),
                    c['controls']['c1'].__setitem__('container_ns', 10_000_000_000),
                    _recompute_arm_timings(c),
                )),
                ('g6_distinct_event_spacing_too_close_c2', lambda s, c: (
                    c['controls']['c2']['observer'].update({
                        'last_parallel_worker_seen_ns': 1_300_000_000, 'orphan_last_seen_ns': 1_400_000_000,
                    }),
                    c['controls']['c2'].__setitem__('container_ns', 10_000_000_000),
                    _recompute_arm_timings(c),
                )),
                # C2 fixed sequential 2.5s workload (B 1.5s + Google 1.0s) violated by 1 ns
                ('g6_c2_below_2_5s_fixed_workload_by_1ns', lambda s, c: (
                    c['controls']['c2'].__setitem__('container_ns', c2_min_ns - 1),
                    _recompute_arm_timings(c),
                )),
                # Discovery too long alone (root / own / C1 / C2)
                ('g6_disc_too_long_cand_root', lambda s, c: (
                    c['launches']['root'].update({'discovery_attempts': 150, 'inspect_calls_total': 151, 'discovery_ms': 15000.0, 'discovery_bytes_read': 151 * 16383}),
                )),
                ('g6_disc_too_long_serial_root', lambda s, c: (
                    s['launches']['root'].__setitem__('discovery_ms', 6000.0),
                )),
                ('g6_disc_too_long_cand_own', lambda s, c: (
                    c['launches']['dashboard'].__setitem__('discovery_ms', 2500.0),
                )),
                ('g6_disc_too_long_serial_own', lambda s, c: (
                    s['launches']['dashboard'].__setitem__('discovery_ms', 2500.0),
                )),
                ('g6_disc_too_long_c1', lambda s, c: (
                    c['controls']['c1']['observer'].__setitem__('discovery_ms', 3500.0),
                )),
                ('g6_disc_too_long_c2', lambda s, c: (
                    c['controls']['c2']['observer'].__setitem__('discovery_ms', 4500.0),
                )),
                # Observed live span too long alone (root / own / C1 / C2)
                ('g6_span_too_long_cand_root', lambda s, c: (
                    c['launches']['root'].update({
                        'exit_tail_scope': 'through_last_live_sample_before_exit',
                        'last_live_ns': 6_000_000_000, 'container_exit_ns': 7_000_000_000,
                        'exit_tail_gap_ms': 1000.0, 'final_procs_empty': None,
                    }),
                )),
                ('g6_span_too_long_serial_root_last_live', lambda s, c: (
                    s['launches']['root'].update({'last_live_ns': 1_000_000_000, 'container_exit_ns': 7_000_000_000}),
                )),
                ('g6_span_too_long_cand_own_last_live', lambda s, c: (
                    c['launches']['dashboard'].update({'last_live_ns': 1_000_000_000, 'container_exit_ns': 3_500_000_000}),
                )),
                ('g6_span_too_long_c1', lambda s, c: (
                    c['controls']['c1']['observer'].update({'last_live_ns': 4_500_000_000, 'container_exit_ns': 4_550_000_000}),
                )),
                ('g6_span_too_long_c2', lambda s, c: (
                    c['controls']['c2']['observer'].update({'last_live_ns': 5_500_000_000, 'container_exit_ns': 5_550_000_000}),
                )),
                # SUM too long where EACH term alone fits (< measured), including exact 1ns below boundary!
                ('g6_sum_too_long_1ns_below_cand_root', lambda s, c: (
                    c['launches']['root'].__setitem__('discovery_ms', 1.001),
                    # D=1_000_500, max(750ms, 1.25s)=1_250_000_000 -> sum=1_251_000_500 > 1_251_000_499
                    c['timings'].__setitem__('root_measure_ns', 1_251_000_499),
                    _recompute_arm_timings(c),
                )),
                ('g6_sum_too_long_serial_root', lambda s, c: (
                    # D=999_500, max(750ms, 50ms)=750_000_000 -> sum=750_999_500 > 750_999_499
                    s['timings'].__setitem__('root_measure_ns', 999_500 + 3 * poll_p - 1),
                    _recompute_arm_timings(s),
                )),
                ('g6_sum_too_long_cand_own', lambda s, c: (
                    c['launches']['dashboard'].update({'discovery_ms': 1200.0, 'last_live_ns': 1_000_000_000, 'container_exit_ns': 1_900_000_000}),
                    # D=1_199_999_500 (< 2s) AND span=900ms (< 2s), sum=2_099_999_500 > 2_000_000_000
                )),
                ('g6_sum_too_long_c1_each_fits_alone', lambda s, c: (
                    c['controls']['c1']['observer'].update({'discovery_ms': 1800.0, 'last_live_ns': 2_400_000_000, 'container_exit_ns': 2_500_000_000}),
                    # D=1_799_999_500 (< 3s) AND span=1.5s (< 3s), sum=3_299_999_500 > 3_000_000_000 (container_ns)
                    # Note total_ns is 3_700_000_000 > 3_299_999_500, proving container_ns (NOT total_ns) is paired!
                )),
                ('g6_sum_too_long_c2_each_fits_alone', lambda s, c: (
                    c['controls']['c2']['observer'].update({'discovery_ms': 2500.0, 'last_live_ns': 3_100_000_000, 'container_exit_ns': 3_200_000_000}),
                    # D=2_499_999_500 (< 4s) AND span=1.9s (< 4s), sum=4_399_999_500 > 4_000_000_000 (container_ns)
                )),
                # C3 equality mismatch in BOTH directions and non-int/missing types
                ('g6_c3_less_than_timings_cand', lambda s, c: c['c3'].__setitem__('c3_ns', c['timings']['c3_ns'] - 1)),
                ('g6_c3_greater_than_timings_cand', lambda s, c: c['c3'].__setitem__('c3_ns', c['timings']['c3_ns'] + 1)),
                ('g6_c3_less_than_timings_serial', lambda s, c: s['c3'].__setitem__('c3_ns', s['timings']['c3_ns'] - 1)),
                ('g6_c3_greater_than_timings_serial', lambda s, c: s['c3'].__setitem__('c3_ns', s['timings']['c3_ns'] + 1)),
                ('g6_c3_bool_type_rejected', lambda s, c: (
                    c['c3'].__setitem__('c3_ns', True),
                    c['timings'].__setitem__('c3_ns', 1),
                    _recompute_arm_timings(c),
                )),
                ('g6_c3_missing_rejected', lambda s, c: c['c3'].pop('c3_ns', None)),
            ]
            for label, mut in g6_negatives:
                ns, nc = copy.deepcopy(base_s), copy.deepcopy(base_c)
                mut(ns, nc)
                check_both(label, ns, nc, expect_pass=False)


if __name__ == '__main__':
    unittest.main()
