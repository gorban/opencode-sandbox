"""Phase B unified public 4-vCPU paired arm runner (serial and candidate) with C1/C2/C3 and statvfs fit checks."""

import argparse
import ast
from contextlib import contextmanager, suppress
from dataclasses import dataclass
import errno
from functools import partial
from hashlib import sha256
import importlib.machinery
import importlib.util
import inspect
import json
import os
from pathlib import Path
import pwd
import shutil
import stat
import sys
import tempfile
from time import monotonic_ns
import types
import xml.etree.ElementTree as ET


PREFLIGHT_CGROUP_SHA256 = '253aa3af26e9e3eb83ea8a5bf5cc6afbd7e9a6da305e9137a249e3206fb5fee4'
PREFLIGHT_CGROUP_MAX_BYTES = 1_048_576


def _load_sibling_preflight_cgroup():
    """Load exact co-located preflight_cgroup.py under python3 -IB without sys.path/CWD/PYTHONPATH."""
    self_path = Path(__file__).absolute()
    try:
        self_st = os.lstat(self_path)
    except OSError as exc:
        raise ImportError(f'Cannot lstat measure.py entrypoint: {exc}') from exc
    if not stat.S_ISREG(self_st.st_mode) or self_st.st_uid != os.getuid():
        raise ImportError('measure.py entrypoint must be a regular file owned by current user')

    dir_flags = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0) | getattr(os, 'O_CLOEXEC', 0)
    file_flags = (
        os.O_RDONLY
        | getattr(os, 'O_NOFOLLOW', 0)
        | getattr(os, 'O_NONBLOCK', 0)
        | getattr(os, 'O_CLOEXEC', 0)
    )
    sibling = self_path.parent / 'preflight_cgroup.py'
    try:
        dir_fd = os.open(self_path.parent, dir_flags)
    except OSError as exc:
        raise ImportError(f'Cannot open measure.py directory: {exc}') from exc
    try:
        try:
            fd = os.open('preflight_cgroup.py', file_flags, dir_fd=dir_fd)
        except OSError as exc:
            raise ImportError(f'Cannot safely open co-located preflight_cgroup.py: {exc}') from exc
    finally:
        os.close(dir_fd)

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ImportError('Co-located preflight_cgroup.py must be a regular file')
        if st.st_uid != os.getuid():
            raise ImportError('Co-located preflight_cgroup.py owner mismatch')
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > PREFLIGHT_CGROUP_MAX_BYTES:
                raise ImportError('Co-located preflight_cgroup.py exceeds size bound')
            chunks.append(chunk)
        source_bytes = b''.join(chunks)
    finally:
        os.close(fd)

    if sha256(source_bytes).hexdigest() != PREFLIGHT_CGROUP_SHA256:
        raise ImportError('Co-located preflight_cgroup.py digest mismatch')

    existing = sys.modules.get('preflight_cgroup')
    if isinstance(existing, types.ModuleType):
        ex_file = getattr(existing, '__file__', None)
        if isinstance(ex_file, str):
            try:
                ex_st = os.lstat(ex_file)
                if stat.S_ISREG(ex_st.st_mode) and (ex_st.st_dev, ex_st.st_ino) == (st.st_dev, st.st_ino):
                    return existing
            except OSError:
                pass

    module = types.ModuleType('preflight_cgroup')
    module.__file__ = str(sibling)
    module.__package__ = ''
    spec = importlib.machinery.ModuleSpec('preflight_cgroup', None, origin=str(sibling))
    spec.has_location = True
    module.__spec__ = spec
    prev = sys.modules.get('preflight_cgroup')
    sys.modules['preflight_cgroup'] = module
    try:
        code = compile(source_bytes, str(sibling), 'exec')
        exec(code, module.__dict__)
    except BaseException:
        if prev is None:
            sys.modules.pop('preflight_cgroup', None)
        else:
            sys.modules['preflight_cgroup'] = prev
        raise
    return module


try:
    pcg = _load_sibling_preflight_cgroup()
except BaseException:
    if __name__ == '__main__':
        with suppress(OSError):
            sys.stderr.write('measure_error: loader_failed\n')
        sys.exit(1)
    raise


MAX_CANDIDATE_FILE_BYTES = 131_072
CONTROL_TIMEOUT_S = 90
EXPECTED_CANDIDATE_SANDBOX_SHA256 = pcg.EXPECTED_CANDIDATE_SANDBOX_SHA256
EXPECTED_ROOT_CONTROLLER_SHA256 = pcg.EXPECTED_ROOT_CONTROLLER_SHA256
EXPECTED_ROOT_BOOTSTRAP_SHA256 = pcg.EXPECTED_ROOT_BOOTSTRAP_SHA256
BOUNDS = {
    'pull_timeout_s': 600,
    'container_timeout_s': 1200,
    'output_bytes': pcg.REPORT_LIMIT,
}
IMAGE_PROOF = {
    'root': (pcg.SNAPSHOT_ROOT_LEAF_MANIFEST, pcg.SNAPSHOT_ROOT_IMAGE_CONFIG),
    'dashboard': (pcg.SNAPSHOT_OWN_LEAF_MANIFEST, pcg.SNAPSHOT_OWN_IMAGE_CONFIG),
}

REFUSAL_CODES = frozenset({
    'hosted_identity_mismatch',
    'source_pin_mismatch',
    'source_copy_failed',
    'candidate_pin_mismatch',
    'tooling_setup_failed',
    'store_setup_failed',
    'disk_space_enospc',
    'root_pull_failed',
    'root_launch_failed',
    'own_pull_failed',
    'own_launch_failed',
    'inputs_mutated',
    'c3_inventory_failed',
    'retirement_failed',
    'control_c1_failed',
    'control_c2_failed',
    'coverage_merge_failed',
    'custody_unsettled',
    'receipt_write_failed',
    'unexpected_error',
})

CLEANUP_STATES = frozenset({'retired_clean', 'unretired_uncertain', 'not_entered'})


class RefusalError(RuntimeError):
    """Typed refusal carrying ONLY a closed public-safe refusal code and stderr category."""

    def __init__(self, code: str, detail: str = '', *, stderr_cat: str = 'none'):
        if code not in REFUSAL_CODES:
            raise ValueError(f'Unknown refusal code: {code}')
        if stderr_cat not in pcg.STDERR_CATEGORIES:
            stderr_cat = 'unclassified'
        self.code = code
        self.stderr_cat = stderr_cat
        super().__init__(detail or code)


def digest(data: bytes) -> str:
    return sha256(data).hexdigest()


def json_bytes(payload) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def check(condition: bool, code: str, detail: str = '', *, stderr_cat: str = 'none'):
    if not condition:
        raise RefusalError(code, detail or code, stderr_cat=stderr_cat)


def stderr_category(data: bytes) -> str:
    """Return only a fixed category label. Never retain or print native stderr."""
    return pcg.classify_bounded_stderr_category(data)


def _is_enospc_exc(exc: BaseException) -> bool:
    seen = set()
    stack = [exc]
    while stack:
        cur = stack.pop()
        if cur is None or id(cur) in seen:
            continue
        seen.add(id(cur))
        if isinstance(cur, OSError) and cur.errno in (errno.ENOSPC, errno.EDQUOT):
            return True
        if isinstance(cur, RefusalError) and (cur.code == 'disk_space_enospc' or cur.stderr_cat == 'disk_space'):
            return True
        for attr in ('__cause__', '__context__'):
            nxt = getattr(cur, attr, None)
            if nxt is not None:
                stack.append(nxt)
    return False


def _settled_disk_fact_observed(
    exc: BaseException | None, *, teardown_gate=None, extra_gates=(), controls_receipt=None
) -> bool:
    """Return True iff a settled nonzero engine ENOSPC or OSError(ENOSPC/EDQUOT) fact was observed."""
    if teardown_gate is not None and teardown_gate.get('settled_disk_space_observed') is True:
        return True
    if any(g is not None and g.get('settled_disk_space_observed') is True for g in extra_gates):
        return True
    if isinstance(controls_receipt, dict) and any(
        isinstance(c, dict)
        and (c.get('settled_disk_space_observed') is True or c.get('stderr_category') == 'disk_space')
        for c in controls_receipt.values()
    ):
        return True
    return _is_enospc_exc(exc) if exc is not None else False


def _classify_refusal(
    exc: BaseException, fallback_code: str, *, teardown_gate=None, extra_gates=(), controls_receipt=None
) -> tuple[str, str]:
    """Return strictly allowlisted (refusal_code, stderr_category) without ever serializing raw str(exc)."""
    settled_disk = _settled_disk_fact_observed(
        exc, teardown_gate=teardown_gate, extra_gates=extra_gates, controls_receipt=controls_receipt,
    )
    any_blocked = pcg.teardown_gate_blocked(teardown_gate) or any(pcg.teardown_gate_blocked(g) for g in extra_gates)
    if any_blocked or pcg.has_unsettled_child_reap(exc) or isinstance(exc, pcg.ChildReapError):
        return 'custody_unsettled', ('disk_space' if settled_disk else 'none')
    if settled_disk:
        return 'disk_space_enospc', 'disk_space'
    if isinstance(exc, RefusalError) and exc.code in REFUSAL_CODES:
        return exc.code, exc.stderr_cat
    cat = stderr_category(str(exc).encode('utf-8', errors='replace'))
    if cat == 'disk_space':
        return 'disk_space_enospc', 'disk_space'
    code = fallback_code if fallback_code in REFUSAL_CODES else 'unexpected_error'
    return code, cat if cat in pcg.STDERR_CATEGORIES else 'unclassified'


def _pull_image_bounded(store, image: str, *, phase_code: str, teardown_gate: dict, timeout: int):
    """Pull image through guarded store.invoke while enforcing full custody gate and bounded ENOSPC stderr classification."""
    if pcg.teardown_gate_blocked(teardown_gate):
        raise RuntimeError(pcg._teardown_gate_reason(teardown_gate))
    status, out, err = store.invoke('pull', '--quiet', image, timeout=timeout)
    if status != 0:
        raw_err = err if isinstance(err, (bytes, bytearray)) else b''
        cat = stderr_category(raw_err)
        if cat == 'disk_space':
            raise RefusalError('disk_space_enospc', 'Private Podman pull failed due to disk space', stderr_cat='disk_space')
        raise RefusalError(phase_code, f'Private Podman pull failed (exit {status})', stderr_cat=cat)
    return out


def _observer_alive(observer) -> bool:
    fn = getattr(observer, 'is_alive', None)
    return bool(fn()) if callable(fn) else False


@contextmanager
def _preserve_primary_context(cm, note):
    """Run an entered context manager's normal __exit__ once while preserving any active primary exception."""
    entered = cm.__enter__()
    exc_info = (None, None, None)
    try:
        yield entered
    except BaseException:
        exc_info = sys.exc_info()
        raise
    finally:
        primary = exc_info[1]
        if primary is not None:
            try:
                cm.__exit__(*exc_info)
            except BaseException as exit_err:
                pcg._best_effort_add_note(primary, f'{note} ({type(exit_err).__name__})')
        else:
            cm.__exit__(None, None, None)
        exc_info = (None, None, None)


def _write_all_checked(fd: int, payload: bytes):
    """Write complete payload checking every short/zero write and confirming exact written file size."""
    view = memoryview(payload)
    total = 0
    while total < len(view):
        written = os.write(fd, view[total:])
        if written <= 0:
            raise OSError(errno.EIO, 'Zero-byte write while writing private/public artifact')
        total += written
    st = os.fstat(fd)
    if st.st_size != len(payload):
        raise OSError(errno.EIO, 'Written file size does not match intended payload length')


def _read_exact_regular_file(path: Path, *, limit: int) -> bytes:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > limit:
            raise OSError(errno.EIO, 'Written file failed regular/nlink/size readback check')
        chunks = bytearray()
        while len(chunks) <= limit:
            part = os.read(fd, limit + 1 - len(chunks))
            if not part:
                break
            chunks.extend(part)
        if len(chunks) != st.st_size:
            raise OSError(errno.EIO, 'Written file size changed during verification readback')
        return bytes(chunks)
    finally:
        os.close(fd)


def descriptor_safe_copy_candidate(
    candidate_path: Path,
    scratch_dir: Path,
    *,
    expected_sha256: str = EXPECTED_CANDIDATE_SANDBOX_SHA256,
    expected_root_controller_sha256: str = EXPECTED_ROOT_CONTROLLER_SHA256,
    expected_root_bootstrap_sha256: str = EXPECTED_ROOT_BOOTSTRAP_SHA256,
):
    """Open candidate_sonar_sandbox.py with O_NOFOLLOW, verify pins, write checked 0600 copy, and verify copy BEFORE load."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0)
    fd = os.open(candidate_path, flags)
    try:
        st = os.fstat(fd)
        check(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, 'candidate_pin_mismatch', 'Candidate file must be regular single-link file')
        check(0 < st.st_size <= MAX_CANDIDATE_FILE_BYTES, 'candidate_pin_mismatch', 'Candidate file size out of bounds')
        chunks = bytearray()
        while len(chunks) <= MAX_CANDIDATE_FILE_BYTES:
            part = os.read(fd, MAX_CANDIDATE_FILE_BYTES + 1 - len(chunks))
            if not part:
                break
            chunks.extend(part)
        check(len(chunks) == st.st_size, 'candidate_pin_mismatch', 'Candidate file changed during read')
        raw = bytes(chunks)
    finally:
        os.close(fd)

    actual_sha = digest(raw)
    check(actual_sha == expected_sha256, 'candidate_pin_mismatch', 'Candidate SHA-256 mismatch')
    tree = ast.parse(raw.decode('utf-8'))
    consts = {}
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            consts[node.targets[0].id] = node.value.value
    check('ROOT_CONTROLLER' in consts and 'ROOT_BOOTSTRAP' in consts, 'candidate_pin_mismatch', 'Candidate missing ROOT_CONTROLLER/ROOT_BOOTSTRAP')
    rc_sha = digest(consts['ROOT_CONTROLLER'].encode('ascii'))
    rb_sha = digest(consts['ROOT_BOOTSTRAP'].encode('ascii'))
    check(rc_sha == expected_root_controller_sha256, 'candidate_pin_mismatch', 'Candidate ROOT_CONTROLLER SHA-256 mismatch')
    check(rb_sha == expected_root_bootstrap_sha256, 'candidate_pin_mismatch', 'Candidate ROOT_BOOTSTRAP SHA-256 mismatch')

    dst = scratch_dir / 'candidate_sandbox_copy.py'
    out_fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0), 0o600)
    try:
        _write_all_checked(out_fd, raw)
    except BaseException:
        os.close(out_fd)
        with suppress(OSError):
            os.unlink(dst)
        raise
    else:
        os.close(out_fd)
    # Authenticate completed scratch copy bytes on disk BEFORE returning path for module load (Named G1)
    recheck_copied_candidate(dst, expected_sha256=expected_sha256)
    return dst, actual_sha, rc_sha, rb_sha


def recheck_copied_candidate(copy_path: Path, expected_sha256: str = EXPECTED_CANDIDATE_SANDBOX_SHA256):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0)
    fd = os.open(copy_path, flags)
    try:
        st = os.fstat(fd)
        check(
            stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and (st.st_mode & 0o777) == 0o600,
            'candidate_pin_mismatch',
            'Candidate scratch copy mode/type altered',
        )
        data = os.read(fd, MAX_CANDIDATE_FILE_BYTES + 1)
    finally:
        os.close(fd)
    check(digest(data) == expected_sha256, 'candidate_pin_mismatch', 'Candidate scratch copy bytes altered during execution')


def load_module_from_path(module_name: str, path: Path):
    spec = importlib.util.spec_from_file_location(module_name, path)
    check(spec is not None and spec.loader is not None, 'candidate_pin_mismatch', 'Unable to load candidate module spec')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def verify_command(role: str, command, jobs, coverage, sandbox, mounted: Path, tooling: Path, *, cpus=2, pids=256, memory='2g'):
    code = 'root_launch_failed' if role == 'root' else 'own_launch_failed'
    check(
        command.entry[0] == '-ec'
        and command.entry[2] == 'measure'
        and command.entry[3:] == tuple(item for job in jobs for item in job)
        and len(jobs) > 0
        and (role != 'dashboard' or len(jobs) == 1),
        code,
        'Role discovery roster differs',
    )
    expected_opts = pcg.expected_closed_options(role, mounted, tooling, cpus=cpus, pids=pids, memory=memory)
    pcg.verify_no_dbus_in_container_options(command.options)
    check(
        command.limit == coverage.REPORT_LIMIT == BOUNDS['output_bytes']
        and command.timeout == sandbox.MEASURE_TIMEOUT == BOUNDS['container_timeout_s']
        and sandbox.PULL_TIMEOUT == BOUNDS['pull_timeout_s']
        and command.user == f'{sandbox.MEASURE_USER}:{sandbox.MEASURE_USER}'
        and tuple(command.options) == expected_opts,
        code,
        'Role isolation envelope differs',
    )
    return {
        'jobs': len(jobs),
        'roster_sha256': digest(json_bytes(jobs)),
        'script_sha256': digest(command.entry[1].encode('utf-8')),
    }


def inspect_image(store, role: str, image: str):
    code = 'root_pull_failed' if role == 'root' else 'own_pull_failed'
    template = '{{.Id}}|{{.Digest}}|{{.Os}}|{{.Architecture}}|{{len .RootFS.Layers}}|{{join .RepoDigests ","}}'
    observed = store.require('image', 'inspect', '--format', template, image, timeout=30, limit=16_384)
    identity, manifest, os_name, arch, layer_count, digests = observed.decode('ascii').strip().split('|')
    leaf, config = IMAGE_PROOF[role]
    index = image.split('@', 1)[1]
    check(
        identity.removeprefix('sha256:') == config
        and (os_name, arch, layer_count) == ('linux', 'amd64', '7')
        and (
            manifest == 'sha256:' + leaf
            or (manifest == index and any(item.endswith('@sha256:' + leaf) for item in digests.split(',')))
        ),
        code,
        f'Pulled image config/manifest differs for {role}',
    )
    return {'ref': image, 'leaf_manifest': leaf, 'config_digest': config, 'os': os_name, 'arch': arch, 'layers': 7}


def verify_c3_two_image_inventory(store) -> dict:
    """C3 pre-teardown verification: zero containers + exact 2-element full 64-hex config digest set."""
    t0 = monotonic_ns()
    ps_out = store.require('ps', '--all', '--quiet', timeout=30, limit=16_384).strip()
    check(not ps_out, 'c3_inventory_failed', 'C3 pre-teardown found lingering containers in main measurement store')
    raw_imgs = store.require('images', '--all', '--quiet', '--no-trunc', timeout=30, limit=16_384).decode('ascii')
    observed = {line.strip().removeprefix('sha256:') for line in raw_imgs.splitlines() if line.strip()}
    expected = {pcg.SNAPSHOT_ROOT_IMAGE_CONFIG, pcg.SNAPSHOT_OWN_IMAGE_CONFIG}
    check(observed == expected, 'c3_inventory_failed', 'C3 pre-teardown image set mismatch')
    return {
        'passed': True,
        'pre_teardown_containers_empty': True,
        'observed_image_configs': sorted(observed),
        'expected_image_configs': sorted(expected),
        'c3_ns': monotonic_ns() - t0,
    }


def verify_paths_retired_enoent(paths) -> dict:
    """Host-only post-teardown os.lstat ENOENT check (zero Store/podman calls on retired roots)."""
    results = {}
    for label, path in paths:
        if path is None:
            results[label] = False
            continue
        try:
            os.lstat(path)
            results[label] = False
        except FileNotFoundError:
            results[label] = True
    return results


def build_c2_synthetic_tree(scratch_dir: Path) -> Path:
    """Create isolated 0700 synthetic tree for C2 (setsid orphan + 1-byte post-exec readiness pipe + Google serial)."""
    tree = scratch_dir / 'c2-synthetic-tree'
    tests_dir = tree / 'tests'
    tests_dir.mkdir(parents=True, mode=0o700)
    (tree / 'oc_bridge_merge.py').write_text('def stub_hit(x):\n    return x + 1\n', encoding='ascii')
    (tests_dir / 'test_c2_worker_a.py').write_text(
        'import os, subprocess, sys, time, unittest\n'
        'import oc_bridge_merge\n'
        'class TestC2WorkerA(unittest.TestCase):\n'
        '    def test_spawn_orphan(self):\n'
        '        self.assertEqual(oc_bridge_merge.stub_hit(1), 2)\n'
        '        r_fd, w_fd = os.pipe()\n'
        '        child_code = (\n'
        '            "import os, sys, time; "\n'
        '            "os.setsid(); "\n'
        '            "assert os.getsid(0) == os.getpid(); "\n'
        '            "w = int(sys.argv[1]); os.write(w, b\'R\'); os.close(w); "\n'
        '            "time.sleep(30)"\n'
        '        )\n'
        '        subprocess.Popen(\n'
        '            [sys.executable, "-c", child_code, str(w_fd), "--c2-setsid-orphan"],\n'
        '            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,\n'
        '            pass_fds=(w_fd,),\n'
        '        )\n'
        '        os.close(w_fd)\n'
        '        ready = os.read(r_fd, 1)\n'
        '        os.close(r_fd)\n'
        '        self.assertEqual(ready, b"R")\n'
        '        time.sleep(0.5)\n',
        encoding='ascii',
    )
    (tests_dir / 'test_c2_worker_b.py').write_text(
        'import time, unittest\n'
        'import oc_bridge_merge\n'
        'class TestC2WorkerB(unittest.TestCase):\n'
        '    def test_window(self):\n'
        '        self.assertEqual(oc_bridge_merge.stub_hit(2), 3)\n'
        '        time.sleep(1.5)\n',
        encoding='ascii',
    )
    (tests_dir / 'test_google_text_relay.py').write_text(
        'import time, unittest\n'
        'import oc_bridge_merge\n'
        'class TestGoogleSerial(unittest.TestCase):\n'
        '    def test_serial_lane(self):\n'
        '        self.assertEqual(oc_bridge_merge.stub_hit(3), 4)\n'
        '        time.sleep(1.0)\n',
        encoding='ascii',
    )
    return tree


def build_c1_synthetic_tree(scratch_dir: Path) -> Path:
    """Create isolated 0700 synthetic tree with 4 sleeping parallel workers for C1 mid-parallel SIGTERM."""
    tree = scratch_dir / 'c1-synthetic-tree'
    tests_dir = tree / 'tests'
    tests_dir.mkdir(parents=True, mode=0o700)
    (tree / 'oc_bridge_merge.py').write_text('def stub_hit(x):\n    return x + 1\n', encoding='ascii')
    for idx in range(1, 5):
        (tests_dir / f'test_c1_worker_{idx}.py').write_text(
            'import time, unittest\n'
            'import oc_bridge_merge\n'
            f'class TestC1Worker{idx}(unittest.TestCase):\n'
            '    def test_sleep(self):\n'
            '        self.assertEqual(oc_bridge_merge.stub_hit(1), 2)\n'
            '        time.sleep(30)\n',
            encoding='ascii',
        )
    return tree


def compute_arm_comparable_ns(timings: dict) -> int:
    """Signed comparable interval excluding C1, C2, and C3 (retire_ns = 0 under retained two-image VFS)."""
    return (
        timings['root_pull_ns']
        + timings['root_measure_ns']
        + timings['own_pull_ns']
        + timings['own_measure_ns']
        + timings['store_cleanup_ns']
    )


def verify_c2_stub_coverage_xml(out: bytes) -> dict:
    """Strictly verify C2 stdout carries exactly one complete OC-COVERAGE-XML frame with oc_bridge_merge.py stub hits."""
    header = b'OC-COVERAGE-XML\n'
    if not isinstance(out, (bytes, bytearray)) or not out.startswith(header) or out.count(header) != 1:
        return {'xml_verified': False, 'reason': 'invalid_frame'}
    body = bytes(out[len(header):])
    if not body.strip():
        return {'xml_verified': False, 'reason': 'empty_xml'}
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return {'xml_verified': False, 'reason': 'malformed_xml'}
    if root.tag != 'coverage':
        return {'xml_verified': False, 'reason': 'wrong_root_tag'}
    classes = root.findall('.//class')
    if not classes:
        return {'xml_verified': False, 'reason': 'missing_classes'}
    stub_found = False
    line2_hits = 0
    for cls in classes:
        fname = cls.attrib.get('filename', '')
        if fname != 'oc_bridge_merge.py':
            return {'xml_verified': False, 'reason': 'unexpected_class_filename'}
        stub_found = True
        lines = cls.findall('./lines/line')
        if not lines:
            return {'xml_verified': False, 'reason': 'missing_lines'}
        for line in lines:
            num = line.attrib.get('number', '')
            hits_s = line.attrib.get('hits', '')
            if num not in ('1', '2') or not hits_s.isdigit():
                return {'xml_verified': False, 'reason': 'invalid_stub_line'}
            hits_n = int(hits_s)
            if hits_n < 1:
                return {'xml_verified': False, 'reason': 'zero_stub_hits'}
            if num == '2':
                line2_hits = hits_n
    if not stub_found or line2_hits < 1:
        return {'xml_verified': False, 'reason': 'missing_stub_line2_hits'}
    return {'xml_verified': True, 'stub_file': 'oc_bridge_merge.py', 'stub_line2_hits': line2_hits}


def write_regular_output_file(out_dir: Path, name: str, payload: bytes, *, limit: int):
    """Write complete verified bytes via temp file + readback verification + atomic os.replace (never leaves partial final file)."""
    check(len(payload) <= limit, 'receipt_write_failed', f'Output {name} size exceeds limit')
    out_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    tmp_path = out_dir / f'.tmp-{name}-{os.getpid()}'
    target = out_dir / name
    expected_sha = digest(payload)
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0), 0o600)
    try:
        _write_all_checked(fd, payload)
    except BaseException:
        os.close(fd)
        with suppress(OSError):
            os.unlink(tmp_path)
        raise
    else:
        os.close(fd)
    try:
        actual_bytes = _read_exact_regular_file(tmp_path, limit=limit)
        if len(actual_bytes) != len(payload) or digest(actual_bytes) != expected_sha:
            raise OSError(errno.EIO, f'Readback verification mismatch for {name}')
        os.replace(tmp_path, target)
    except BaseException:
        with suppress(OSError):
            os.unlink(tmp_path)
        raise
    return {'size': len(actual_bytes), 'sha256': expected_sha}


def _prepare_private_stage_dir(out_dir: Path, label: str) -> Path:
    """Validate out_dir is absent or an empty non-symlink directory and create a private 0700 sibling stage dir."""
    out_abs = out_dir.absolute()
    if out_abs.name in ('', '.', '..') or out_abs.parent == out_abs:
        raise RefusalError('receipt_write_failed', 'Output directory path is invalid for atomic publication')
    try:
        st = os.lstat(out_abs)
    except FileNotFoundError:
        out_abs.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    else:
        if not stat.S_ISDIR(st.st_mode):
            raise RefusalError('receipt_write_failed', 'Output target must be a private directory, not a symlink or file')
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0)
        dir_fd = os.open(out_abs, dir_flags)
        try:
            with os.scandir(dir_fd) as it:
                for _ in it:
                    raise RefusalError('receipt_write_failed', 'Output directory must be empty before atomic publication')
        finally:
            os.close(dir_fd)
    stage_dir = Path(tempfile.mkdtemp(prefix=f'.{label}-{out_abs.name}-', dir=out_abs.parent))
    os.chmod(stage_dir, 0o700)
    return stage_dir


def _verify_stage_roster(stage_dir: Path, expected_names: frozenset[str]):
    """Confirm private stage directory contains ONLY the exact expected regular files before atomic exposure."""
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0)
    dir_fd = os.open(stage_dir, dir_flags)
    try:
        entries = set()
        with os.scandir(dir_fd) as it:
            for entry in it:
                if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                    raise RefusalError('receipt_write_failed', 'Private publish stage contains non-regular or symlink entry')
                entries.add(entry.name)
        if frozenset(entries) != expected_names:
            raise RefusalError('receipt_write_failed', 'Private publish stage roster mismatch before atomic exposure')
    finally:
        os.close(dir_fd)


def _cleanup_private_stage_dir(stage_dir: Path, primary_exc: BaseException | None):
    """Remove unexposed private stage directory; never silently assert cleanup succeeded on error."""
    try:
        shutil.rmtree(stage_dir)
    except OSError as cleanup_err:
        if primary_exc is not None:
            pcg._best_effort_add_note(
                primary_exc,
                f'Private publish stage cleanup failed ({type(cleanup_err).__name__})',
            )
        else:
            raise


def write_public_safe_receipt(out_dir: Path, payload: dict):
    """Write duplicate-free bounded ASCII JSON receipt (<= 65,536 B) atomically without leaking host paths or raw stderr."""
    raw = json_bytes(payload) + b'\n'
    meta = write_regular_output_file(out_dir, 'receipt.json', raw, limit=pcg.MAX_PHASE_B_RECEIPT_BYTES)
    return out_dir / 'receipt.json', meta['size'], meta['sha256']


def publish_complete_success_set(out_dir: Path, scratch_dir: Path, xml_files: dict[str, bytes], receipt_payload: dict):
    """Assemble and verify complete 4-member set in a private sibling stage and expose atomically via os.replace."""
    stage_dir = _prepare_private_stage_dir(out_dir, 'publish-stage')
    exposed = False
    try:
        report_meta = {}
        for xml_name in ('root.xml', 'dashboard.xml', 'report.xml'):
            report_meta[xml_name] = write_regular_output_file(stage_dir, xml_name, xml_files[xml_name], limit=pcg.REPORT_LIMIT)
        receipt_payload['reports'] = report_meta
        receipt_payload['passed'] = True
        write_public_safe_receipt(stage_dir, receipt_payload)
        _verify_stage_roster(stage_dir, pcg.ARM_ARTIFACT_MEMBERS)
        os.replace(stage_dir, out_dir)
        exposed = True
    except BaseException as exc:
        if not exposed:
            receipt_payload['passed'] = False
            receipt_payload['reports'] = {}
            _cleanup_private_stage_dir(stage_dir, exc)
        raise


def publish_refusal_receipt_atomic(out_dir: Path, receipt_payload: dict):
    """Stage a complete sanitized refusal receipt privately and expose atomically via os.replace."""
    stage_dir = _prepare_private_stage_dir(out_dir, 'refusal-stage')
    exposed = False
    try:
        write_public_safe_receipt(stage_dir, receipt_payload)
        _verify_stage_roster(stage_dir, frozenset({'receipt.json'}))
        os.replace(stage_dir, out_dir)
        exposed = True
    except BaseException as exc:
        if not exposed:
            _cleanup_private_stage_dir(stage_dir, exc)
        raise


def collect_hosted_identity(*, workflow_sha256: str) -> dict:
    return {
        'run_id': os.environ.get('GITHUB_RUN_ID', ''),
        'run_attempt': os.environ.get('GITHUB_RUN_ATTEMPT', ''),
        'github_sha': os.environ.get('GITHUB_SHA', ''),
        'workflow_path': pcg.PUBLIC_WORKFLOW_PATH,
        'workflow_sha256': workflow_sha256,
        'github_repository': os.environ.get('GITHUB_REPOSITORY', ''),
        'github_event_name': os.environ.get('GITHUB_EVENT_NAME', ''),
        'github_ref': os.environ.get('GITHUB_REF', ''),
        'runner_environment': os.environ.get('RUNNER_ENVIRONMENT', ''),
        'image_os': os.environ.get('ImageOS', ''),
        'image_version': os.environ.get('ImageVersion', ''),
        'cpu_count': os.cpu_count(),
        'sched_affinity_count': len(os.sched_getaffinity(0)) if hasattr(os, 'sched_getaffinity') else None,
    }


def make_default_observer_factory():
    """Default Phase B observer factory binding exact pinned shell prefix, full cmdline, and role worker roster."""
    def _factory(
        profile: pcg.RoleProfile,
        store,
        *,
        expected_worker_basenames=frozenset(),
        expected_shell_prefix: bytes | None = None,
        expected_full_cmdline: bytes | None = None,
    ):
        return pcg.PhaseBObserver(
            profile,
            podman_flags=store.flags,
            podman_env=store.env,
            cwd=store.root,
            expected_worker_basenames=expected_worker_basenames,
            expected_shell_prefix=expected_shell_prefix,
            expected_full_cmdline=expected_full_cmdline,
            c1_signal_enabled=(profile.name == 'control_c1'),
            c2_orphan_check=(profile.name == 'control_c2'),
        )
    return _factory


def _invoke_observer_factory(observer_factory, profile, store, *, expected_worker_basenames, expected_shell_prefix, expected_full_cmdline):
    """Invoke default or test-injected observer_factory, always supplying exact bindings when accepted."""
    sig = inspect.signature(observer_factory)
    params = sig.parameters
    accepts_kwargs = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    kwargs = {}
    if accepts_kwargs or 'expected_worker_basenames' in params:
        kwargs['expected_worker_basenames'] = expected_worker_basenames
    if accepts_kwargs or 'expected_shell_prefix' in params:
        kwargs['expected_shell_prefix'] = expected_shell_prefix
    if accepts_kwargs or 'expected_full_cmdline' in params:
        kwargs['expected_full_cmdline'] = expected_full_cmdline
    return observer_factory(profile, store, **kwargs)


@contextmanager
def _open_store(
    sandbox_mod,
    store_root: Path,
    teardown_gate: dict,
    *,
    configure_systemd: bool,
    store_ctx_factory=None,
    owned_paths: dict | None = None,
):
    """Open private Podman Store with pre-setup owned-path registration, pre-verify client custody, and outer teardown gating."""
    if owned_paths is not None:
        owned_paths['store_root'] = Path(store_root)
        owned_paths.setdefault('store_runtime', None)
    if store_ctx_factory is None:
        with pcg.open_guarded_private_store(
            sandbox_mod, store_root, teardown_gate,
            generic_measurement=True, configure_systemd=configure_systemd,
            owned_paths=owned_paths,
        ) as store:
            yield store
        return

    with store_ctx_factory(store_root) as store:
        if owned_paths is not None:
            owned_paths['store_runtime'] = getattr(store, 'runtime', None)
        pcg.install_store_teardown_guard(store, teardown_gate)
        if configure_systemd:
            pcg.configure_systemd_cgroup_store(store)
        yield store


def _probe_cgroup_scope_and_leaf_retired(cgroup_retire_fn, scope_rel: str, leaf_rel: str | None) -> bool:
    """Verify timely ENOENT of bound libpod-<id>.scope and optional .../container leaf."""
    cg_root = Path('/sys/fs/cgroup')
    scope_path = cg_root / scope_rel.lstrip('/')
    leaf_path = (cg_root / leaf_rel.lstrip('/')) if leaf_rel else None
    try:
        params = inspect.signature(cgroup_retire_fn).parameters
        accepts_extra = 'extra_paths' in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    except (TypeError, ValueError):
        accepts_extra = False
    if accepts_extra:
        extra = (leaf_path,) if leaf_path is not None else ()
        return bool(cgroup_retire_fn(scope_path, extra_paths=extra))
    # Fallback for simple single-path callables in unit tests: check BOTH leaf (if any) AND bound scope!
    if leaf_path is not None and not bool(cgroup_retire_fn(leaf_path)):
        return False
    return bool(cgroup_retire_fn(scope_path))


def run_observed_launch(
    store,
    profile: pcg.RoleProfile,
    image: str,
    options,
    entry,
    *,
    timeout: int,
    user: str,
    observer_factory,
    teardown_gate: dict,
    expected_worker_basenames=frozenset(),
    expected_shell_prefix: bytes | None = None,
    expected_full_cmdline: bytes | None = None,
    cgroup_retire_fn=pcg.verify_cgroup_retired,
):
    """Execute one container launch guarded by observer/client settlement AND separate outer scope-retirement barrier."""
    pcg.verify_no_dbus_in_container_options(options)
    observer = _invoke_observer_factory(
        observer_factory, profile, store,
        expected_worker_basenames=expected_worker_basenames,
        expected_shell_prefix=expected_shell_prefix,
        expected_full_cmdline=expected_full_cmdline,
    )
    default_gate_reason = (
        f'Observer/inspect-child barrier did not settle for {profile.name}; '
        'refusing destructive store cleanup and pin release'
    )
    default_scope_reason = (
        f'Dedicated container scope retirement not confirmed for {profile.name}; '
        'refusing store cleanup, pin release, and next acquisition'
    )
    teardown_gate['blocked'] = True
    teardown_gate['reason'] = default_gate_reason
    teardown_gate['scope_blocked'] = True
    teardown_gate['scope_reason'] = default_scope_reason

    orig_remove = None
    guard_state = {'ran': False, 'observer_error': None, 'remove_blocked': False}
    start_pending = False
    observer_started = False
    store_run_entered = False
    started_box = [False]
    t0 = monotonic_ns()
    obs_err = None
    obs_child_unsettled = True
    settled_ok = False
    stop_failed = False
    obs_res_final = None
    scope_retire_failed = False

    try:
        orig_remove, guard_state = pcg.install_remove_guard(
            store, observer, teardown_gate=teardown_gate, started_box=started_box,
        )
        start_pending = True
        started_box[0] = True
        observer.start()
        observer_started = True
        store_run_entered = True
        status, out, err = store.run(image, list(options), list(entry), limit=pcg.REPORT_LIMIT, timeout=timeout, user=user)
    finally:
        primary = sys.exc_info()[1]
        teardown_gate['blocked'] = True
        if teardown_gate.get('reason') is None:
            teardown_gate['reason'] = default_gate_reason
        teardown_gate['scope_blocked'] = True
        if teardown_gate.get('scope_reason') is None:
            teardown_gate['scope_reason'] = default_scope_reason

        stop_exc = guard_state.get('observer_error')
        stop_failed = (stop_exc is not None) or bool(guard_state.get('remove_blocked'))
        raise_secondary = None
        if not guard_state['ran']:
            try:
                observer.stop_and_join(timeout=pcg.OBSERVER_JOIN_TIMEOUT_S)
            except BaseException as secondary:
                stop_failed = True
                stop_exc = secondary
                if primary is not None:
                    try:
                        secondary_unsettled = pcg.has_unsettled_child_reap(secondary)
                    except BaseException:
                        secondary_unsettled = True
                    if secondary_unsettled:
                        pcg._best_effort_mark_unsettled(primary, secondary)
                    else:
                        pcg._best_effort_add_note(primary, f'Observer teardown failed ({type(secondary).__name__})')
                else:
                    raise_secondary = secondary

        started_any = True
        try:
            thread_obj = getattr(observer, '_thread', None)
            obs_start_pending = bool(getattr(observer, '_start_pending', False))
            obs_started_attr = bool(getattr(observer, '_started', False))
            thread_has_ident = getattr(thread_obj, 'ident', None) is not None
            never_dispatched_flag = getattr(observer, 'dispatch_never_occurred', False) is True
            unstarted_proven = bool(
                not observer_started
                and not obs_start_pending
                and not obs_started_attr
                and not thread_has_ident
                and (not start_pending or never_dispatched_flag)
            )
            started_any = not unstarted_proven
        except BaseException as query_err:
            started_any = True
            stop_failed = True
            if primary is not None:
                pcg._best_effort_add_note(primary, f'Observer start-state query failed ({type(query_err).__name__})')
            elif raise_secondary is None:
                raise_secondary = query_err

        try:
            obs_err = getattr(observer, 'error', None)
        except BaseException:
            obs_err = None

        obs_alive = True
        settled_ok = False
        query_secondary = None
        try:
            obs_alive = _observer_alive(observer)
            settled_ok = pcg.observer_settled(observer, require_result=started_any) and not obs_alive
        except BaseException as query_err:
            obs_alive = True
            settled_ok = False
            stop_failed = True
            if primary is not None:
                pcg._best_effort_add_note(primary, f'Observer settlement check failed ({type(query_err).__name__})')
            elif raise_secondary is not None:
                pcg._best_effort_add_note(raise_secondary, f'Observer settlement check failed ({type(query_err).__name__})')
            elif query_secondary is None:
                query_secondary = query_err

        obs_child_unsettled = True
        try:
            obs_child_unsettled = bool(
                teardown_gate.get('client_blocked')
                or pcg.custody_is_unsettled(getattr(observer, '_custody', None))
                or pcg.has_unsettled_child_reap(obs_err)
                or pcg.has_unsettled_child_reap(stop_exc)
                or (primary is not None and pcg.has_unsettled_child_reap(primary))
                or (callable(getattr(observer, 'is_settled', None)) and not observer.is_settled() and not obs_alive)
            )
        except BaseException as query_err:
            obs_child_unsettled = True
            settled_ok = False
            stop_failed = True
            if primary is not None:
                pcg._best_effort_add_note(primary, f'Observer child-retirement check failed ({type(query_err).__name__})')
            elif raise_secondary is not None:
                pcg._best_effort_add_note(raise_secondary, f'Observer child-retirement check failed ({type(query_err).__name__})')
            elif query_secondary is None:
                query_secondary = query_err

        if obs_child_unsettled and primary is not None:
            try:
                already_marked = pcg.has_unsettled_child_reap(primary)
            except BaseException:
                already_marked = False
            if not already_marked:
                unsettled_cause = (
                    obs_err if obs_err is not None
                    else (stop_exc if stop_exc is not None else pcg.ChildReapError('Observer/client child pending retirement'))
                )
                pcg._best_effort_mark_unsettled(primary, unsettled_cause)

        if not stop_failed and settled_ok and not obs_child_unsettled and not teardown_gate.get('client_blocked'):
            if orig_remove is not None:
                store.remove_container = orig_remove
            teardown_gate['blocked'] = False
            teardown_gate['reason'] = None

            # Verify timely scope + optional leaf retirement INSIDE finally on EVERY applicable exit (Named S1)
            if not store_run_entered:
                teardown_gate['scope_blocked'] = False
                teardown_gate['scope_reason'] = None
            else:
                raw_res = getattr(observer, 'result', None)
                obs_res_final = dict(raw_res) if isinstance(raw_res, dict) else {'passed': False, 'reason': 'observer_result_missing'}
                scope_rel = obs_res_final.get('container_cgroup_scope')
                leaf_rel = obs_res_final.get('container_cgroup_leaf')
                cg_rel = obs_res_final.get('container_cgroup')
                if scope_rel is None and isinstance(cg_rel, str) and isinstance(obs_res_final.get('container_id'), str):
                    with suppress(ValueError):
                        scope_rel, leaf_rel, _ = pcg.extract_bound_cgroup_scope_and_leaf(cg_rel, obs_res_final['container_id'])
                        obs_res_final['container_cgroup_scope'] = scope_rel
                        obs_res_final['container_cgroup_leaf'] = leaf_rel
                if obs_res_final.get('dedicated_cgroup') is True and isinstance(scope_rel, str) and scope_rel:
                    try:
                        cg_retired = _probe_cgroup_scope_and_leaf_retired(cgroup_retire_fn, scope_rel, leaf_rel)
                    except BaseException as probe_err:
                        cg_retired = False
                        scope_retire_failed = True
                        if primary is not None:
                            pcg._best_effort_add_note(primary, f'Scope retirement probe failed ({type(probe_err).__name__})')
                    obs_res_final['container_cgroup_retired'] = bool(cg_retired)
                    if cg_retired:
                        teardown_gate['scope_blocked'] = False
                        teardown_gate['scope_reason'] = None
                    else:
                        scope_retire_failed = True
                else:
                    obs_res_final['container_cgroup_retired'] = False
                    scope_retire_failed = True

        if raise_secondary is not None:
            raise raise_secondary
        if query_secondary is not None and primary is None:
            if obs_child_unsettled and obs_err is not None:
                pcg._best_effort_add_note(obs_err, f'Observer custody query also failed ({type(query_secondary).__name__})')
            else:
                raise query_secondary

    if obs_child_unsettled or pcg.teardown_gate_removal_blocked(teardown_gate):
        if obs_err is not None:
            raise obs_err
        if stop_exc is not None:
            raise stop_exc
        raise pcg.ChildReapError(
            f'Observer/client custody did not settle for {profile.name}; refusing destructive teardown'
        )
    if not settled_ok:
        raise RuntimeError(f'Observer did not settle cleanly for {profile.name}')
    if scope_retire_failed or teardown_gate.get('scope_blocked'):
        raise RefusalError('custody_unsettled', teardown_gate.get('scope_reason') or default_scope_reason)

    elapsed_ns = monotonic_ns() - t0
    obs_res = obs_res_final if obs_res_final is not None else {'passed': False, 'reason': 'observer_result_missing', 'container_cgroup_retired': False}
    return status, out, err, elapsed_ns, obs_res


def run_isolated_post_measurement_control(
    control_name: str,
    profile: pcg.RoleProfile,
    sandbox_mod,
    tooling: Path,
    scratch_root: Path,
    backing_parent: Path,
    statvfs_points: list,
    *,
    store_ctx_factory,
    observer_factory,
    worker_basenames,
    cgroup_retire_fn=pcg.verify_cgroup_retired,
    control_gates: dict | None = None,
    control_states: dict | None = None,
    controls_receipt: dict | None = None,
):
    """Run C1 or C2 in its own fresh ephemeral Store strictly AFTER main measurement store retirement."""
    ctrl_scratch = scratch_root / f'{control_name}-scratch'
    synth_tree = ctrl_scratch / f'{control_name}-synthetic-tree'
    ctrl_store_root = ctrl_scratch / 'store'
    ctrl_owned_paths = {'store_root': ctrl_store_root, 'store_runtime': None}
    ctrl_teardown_gate = {
        'blocked': False, 'reason': None,
        'client_blocked': False, 'client_reason': None,
        'scope_blocked': False, 'scope_reason': None,
        'settled_disk_space_observed': False,
    }
    if control_gates is not None:
        control_gates[control_name] = ctrl_teardown_gate
    ctrl_state = {'entered': True, 'retired_clean': False}
    if control_states is not None:
        control_states[control_name] = ctrl_state
    if controls_receipt is not None:
        controls_receipt[control_name] = {
            'passed': False,
            'cleanup_state': 'unretired_uncertain',
            'store_retired_enoent': False,
            'settled_disk_space_observed': False,
        }
    statvfs_points.append(pcg.sample_backing_statvfs(backing_parent, f'pre_{control_name}_store'))
    t_ctrl_start = monotonic_ns()
    pull_ns = 0
    cleanup_ns = 0
    store_runtime_path = None
    store_obj = None
    t_clean = None
    setup_complete = False
    post_ctrl_statvfs_ok = False
    try:
        try:
            ctrl_scratch.mkdir(mode=0o700)
            synth_tree = build_c1_synthetic_tree(ctrl_scratch) if control_name == 'c1' else build_c2_synthetic_tree(ctrl_scratch)
            setup_complete = True
        except BaseException as setup_exc:
            if isinstance(setup_exc, (KeyboardInterrupt, InterruptedError)):
                ctrl_teardown_gate['blocked'] = True
                ctrl_teardown_gate['reason'] = f'Control {control_name} setup interrupted; retaining partial synthetic scratch'
            raise
        with _open_store(
            sandbox_mod, ctrl_store_root, ctrl_teardown_gate,
            configure_systemd=False, store_ctx_factory=store_ctx_factory,
            owned_paths=ctrl_owned_paths,
        ) as store:
            store_obj = store
            store_runtime_path = store.runtime
            if store_ctx_factory is not None:
                store.verify()
            t_pull = monotonic_ns()
            _pull_image_bounded(
                store,
                sandbox_mod.PYTHON,
                phase_code=f'control_{control_name}_failed',
                teardown_gate=ctrl_teardown_gate,
                timeout=BOUNDS['pull_timeout_s'],
            )
            pull_ns = monotonic_ns() - t_pull
            inspect_image(store, 'root', sandbox_mod.PYTHON)
            opts = pcg.expected_closed_options('root', synth_tree, tooling, cpus=4, pids=512, memory='4g')
            jobs = sorted([('tests', 'tests', p.name) for p in (synth_tree / 'tests').glob('test_*.py')])
            entry = ('-ec', sandbox_mod.ROOT_BOOTSTRAP, 'measure', *(item for job in jobs for item in job))
            shell_prefix = pcg.build_expected_shell_prefix(sandbox_mod.ROOT_BOOTSTRAP)
            full_cmdline = pcg.build_expected_controller_full_cmdline(jobs)
            status, out, err, container_ns, obs_res = run_observed_launch(
                store, profile, sandbox_mod.PYTHON, opts, entry,
                timeout=CONTROL_TIMEOUT_S, user=f'{sandbox_mod.MEASURE_USER}:{sandbox_mod.MEASURE_USER}',
                observer_factory=observer_factory,
                teardown_gate=ctrl_teardown_gate,
                expected_worker_basenames=frozenset(worker_basenames),
                expected_shell_prefix=shell_prefix,
                expected_full_cmdline=full_cmdline,
                cgroup_retire_fn=cgroup_retire_fn,
            )
            t_clean = monotonic_ns()
        cleanup_ns = (monotonic_ns() - t_clean) if t_clean is not None else 0
    finally:
        if store_runtime_path is None:
            store_runtime_path = ctrl_owned_paths.get('store_runtime')
        runtime_absent = (
            store_runtime_path is None
            or (not Path(store_runtime_path).exists() and not Path(store_runtime_path).is_symlink())
        )
        store_retired = (
            store_obj is None
            and not ctrl_store_root.exists()
            and not ctrl_store_root.is_symlink()
            and runtime_absent
            and not pcg.teardown_gate_blocked(ctrl_teardown_gate)
        ) or (
            store_obj is not None
            and getattr(store_obj, 'retired', False) is True
            and not pcg.teardown_gate_blocked(ctrl_teardown_gate)
        )
        if setup_complete and store_retired and not pcg.teardown_gate_blocked(ctrl_teardown_gate):
            with suppress(OSError):
                shutil.rmtree(synth_tree)
            with suppress(OSError):
                shutil.rmtree(ctrl_scratch)
            ret_now = verify_paths_retired_enoent([
                ('store_root', ctrl_store_root),
                ('store_runtime', store_runtime_path) if store_runtime_path is not None else ('store_root_check', ctrl_store_root),
                ('synth_tree', synth_tree),
                ('ctrl_scratch', ctrl_scratch),
            ])
            if all(ret_now.values()):
                try:
                    sv_entry = pcg.sample_backing_statvfs(backing_parent, f'post_{control_name}_cleanup')
                    statvfs_points.append(sv_entry)
                    post_ctrl_statvfs_ok = True
                except OSError:
                    post_ctrl_statvfs_ok = False
                if post_ctrl_statvfs_ok:
                    ctrl_state['retired_clean'] = True
                    if controls_receipt is not None:
                        controls_receipt[control_name]['cleanup_state'] = 'retired_clean'
                        controls_receipt[control_name]['store_retired_enoent'] = True
                elif controls_receipt is not None:
                    controls_receipt[control_name]['cleanup_state'] = 'unretired_uncertain'
                    controls_receipt[control_name]['store_retired_enoent'] = False
            elif controls_receipt is not None:
                controls_receipt[control_name]['cleanup_state'] = 'unretired_uncertain'
                controls_receipt[control_name]['store_retired_enoent'] = False
        elif controls_receipt is not None:
            controls_receipt[control_name]['cleanup_state'] = 'unretired_uncertain'
            controls_receipt[control_name]['store_retired_enoent'] = False
        if controls_receipt is not None and ctrl_teardown_gate.get('settled_disk_space_observed') is True:
            controls_receipt[control_name]['settled_disk_space_observed'] = True

    ret_map = verify_paths_retired_enoent([
        ('store_root', ctrl_store_root),
        ('store_runtime', store_runtime_path) if store_runtime_path is not None else ('store_root_check', ctrl_store_root),
        ('synth_tree', synth_tree),
        ('ctrl_scratch', ctrl_scratch),
    ])
    total_ns = monotonic_ns() - t_ctrl_start
    all_retired = bool(ctrl_state['retired_clean'] and post_ctrl_statvfs_ok and all(ret_map.values()))

    ctrl_stderr_cat = stderr_category(err)
    ctrl_disk_observed = bool(
        ctrl_teardown_gate.get('settled_disk_space_observed') is True
        or (type(status) is int and status > 0 and ctrl_stderr_cat == 'disk_space')
    )
    if ctrl_disk_observed:
        ctrl_teardown_gate['settled_disk_space_observed'] = True
        if controls_receipt is not None:
            controls_receipt[control_name]['settled_disk_space_observed'] = True

    c2_xml_proof = None
    if control_name == 'c1':
        passed = (
            status == 1
            and out == b''
            and container_ns < CONTROL_TIMEOUT_S * 1_000_000_000
            and obs_res.get('passed') is True
            and obs_res.get('container_cgroup_retired') is True
            and all_retired
            and not ctrl_disk_observed
            and ctrl_stderr_cat != 'disk_space'
        )
    else:
        c2_xml_proof = verify_c2_stub_coverage_xml(out)
        passed = (
            status == 0
            and c2_xml_proof.get('xml_verified') is True
            and obs_res.get('passed') is True
            and obs_res.get('container_cgroup_retired') is True
            and all_retired
            and not ctrl_disk_observed
            and ctrl_stderr_cat != 'disk_space'
        )
    res_dict = {
        'passed': passed,
        'cleanup_state': 'retired_clean' if all_retired else 'unretired_uncertain',
        'exit_code': status,
        'stdout_empty': out == b'',
        'stderr_category': ctrl_stderr_cat,
        'settled_disk_space_observed': ctrl_disk_observed,
        'pull_ns': pull_ns,
        'container_ns': container_ns,
        'cleanup_ns': cleanup_ns,
        'total_ns': total_ns,
        'store_retired_enoent': all_retired,
        'observer': obs_res,
    }
    if c2_xml_proof is not None:
        res_dict['xml_verified'] = bool(c2_xml_proof.get('xml_verified'))
        if c2_xml_proof.get('xml_verified'):
            res_dict['stub_line2_hits'] = c2_xml_proof['stub_line2_hits']
    return res_dict


def extract_serial_test_script(sandbox_mod) -> str:
    """Extract the exact literal test_script string from sonar_sandbox.measure via AST."""
    definition = ast.parse(inspect.getsource(sandbox_mod.measure)).body[0]
    found = [
        stmt.value.value
        for stmt in definition.body
        if isinstance(stmt, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == 'test_script' for t in stmt.targets)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    ]
    check(len(found) == 1, 'source_pin_mismatch', 'Expected exactly one literal test_script in sonar_sandbox.measure')
    return found[0]


def expected_tooling_hashes(wheel_mod, *, candidate_controller_sha256: str | None = None) -> dict:
    hashes = pcg.derive_expected_common_inputs_manifest(wheel_mod)
    if candidate_controller_sha256 is not None:
        hashes['root-controller.py'] = candidate_controller_sha256
    return hashes


def comparable_inputs_stamp(sandbox_mod, tooling: Path, expected_hashes: dict):
    snapshot = sandbox_mod.scanner_inputs(tooling, expected_hashes)
    return (snapshot['directory'][:-1], {k: v[:-1] for k, v in snapshot['files'].items()})


@dataclass(frozen=True)
class CommandSpec:
    options: tuple
    entry: tuple
    limit: int
    timeout: int
    user: str


@contextmanager
def _default_python_copy_slot(git_dir: Path, scratch_dir: Path, coverage_mod):
    """Open production's verified pinned source-copy custody slot (sonar_r5_roles + sonar_r5_python_copy)."""
    loaded_r5, _ = pcg.authenticate_and_load_tooling(
        git_dir, ('sonar_r5_python_copy', 'sonar_r5_roles'), verify_git_head=False,
    )
    copies = loaded_r5['sonar_r5_python_copy']
    r5_roles = loaded_r5['sonar_r5_roles']

    phys_git = git_dir.resolve(strict=True)
    phys_scratch = scratch_dir.resolve(strict=True)
    props_path = phys_git / 'tools' / 'ci' / 'sonar-project.properties'
    settings = props_path.read_bytes()
    sandbox_home = Path(pwd.getpwuid(os.getuid()).pw_dir) / 'opencode-sandbox'
    with _preserve_primary_context(
        r5_roles.coverage_scope(phys_git, settings, coverage_mod.generic_paths()),
        'Materialized coverage scope exit failed',
    ) as held:
        with _preserve_primary_context(
            copies.python_copy_slot(held, phys_scratch, scanner_inputs=(), sandbox_home=sandbox_home),
            'Private Python copy slot exit failed',
        ) as slot:
            yield slot


def run_arm(
    arm: str,
    *,
    git_dir: Path,
    scratch_dir: Path,
    out_dir: Path,
    workflow_sha256: str,
    candidate_sandbox_path: Path | None = None,
    candidate_sha256: str = EXPECTED_CANDIDATE_SANDBOX_SHA256,
    expected_root_controller_sha256: str = EXPECTED_ROOT_CONTROLLER_SHA256,
    expected_root_bootstrap_sha256: str = EXPECTED_ROOT_BOOTSTRAP_SHA256,
    hosted_override: dict | None = None,
    store_ctx_factory=None,
    observer_factory=None,
    tooling_builder=None,
    jobs_provider=None,
    report_merger=None,
    checkout_verifier=None,
    serial_script_override: str | None = None,
    source_copy_slot_factory=None,
    cgroup_retire_fn=pcg.verify_cgroup_retired,
):
    """Execute one full Phase B arm (serial or candidate), emitting 4-member output on pass or public-safe refusal receipt."""
    backing_parent = scratch_dir.parent
    statvfs_points = []
    job_start_ns = monotonic_ns()
    hosted = hosted_override if hosted_override is not None else collect_hosted_identity(workflow_sha256=workflow_sha256)
    receipt = {
        'schema_version': 'phase-b-arm-v1',
        'arm': arm,
        'passed': False,
        'refusal_reason': None,
        'stderr_category': 'none',
        'cleanup_state': 'not_entered',
        'hosted': hosted,
        'source': {'commit': pcg.SNAPSHOT_COMMIT, 'tree': pcg.SNAPSHOT_TREE},
        'effective_profile': {
            'cgroup_manager': 'systemd',
            'storage_driver': 'vfs',
            'two_image_vfs_retained': True,
            'retire_serial_root_image': False,
            'controls_post_main_isolated': arm == 'candidate',
        },
        'store_config_equivalence': None,
        'role_evidence': {},
        'statvfs_checkpoints': statvfs_points,
        'two_image_vfs_fit_verdict': {'passed': False, 'reason': 'incomplete'},
        'launches': {},
        'c3': {'passed': False},
        'controls': {},
        'timings': {
            'root_pull_ns': 0, 'root_measure_ns': 0, 'root_only_ns': 0,
            'own_pull_ns': 0, 'own_measure_ns': 0, 'dashboard_only_ns': 0,
            'retire_ns': 0, 'store_cleanup_ns': 0,
            'c3_ns': 0, 'c1_ns': 0, 'c2_ns': 0,
            'arm_comparable_ns': 0, 'full_job_elapsed_ns': 0,
        },
        'retirement': {
            'store_retired': False,
            'store_root_lstat_enoent': False,
            'store_runtime_lstat_enoent': False,
            'copy_slot_retired': False,
        },
        'reports': {},
    }

    phase_code = 'hosted_identity_mismatch'
    teardown_gate = {
        'blocked': False, 'reason': None,
        'client_blocked': False, 'client_reason': None,
        'scope_blocked': False, 'scope_reason': None,
        'settled_disk_space_observed': False,
    }
    control_gates: dict[str, dict] = {}
    control_states: dict[str, dict] = {}
    main_store_root = scratch_dir / 'main-store'
    main_owned_paths = {'store_root': main_store_root, 'store_runtime': None}
    main_store = None
    store_runtime_path = None
    main_store_entered = False
    copy_slot_stage_entered = False
    copy_slot_affirmatively_retired = False
    copy_slot_path = None
    cand_copy_path = None

    try:
        check(hosted.get('github_repository') == pcg.PUBLIC_REPO, 'hosted_identity_mismatch', 'Unexpected GITHUB_REPOSITORY')
        check(hosted.get('github_event_name') == 'push', 'hosted_identity_mismatch', 'Unexpected GITHUB_EVENT_NAME')
        check(hosted.get('github_ref') == pcg.PUBLIC_BRANCH_REF, 'hosted_identity_mismatch', 'Unexpected GITHUB_REF')
        check(hosted.get('runner_environment') == pcg.HOST_ENV, 'hosted_identity_mismatch', 'Unexpected RUNNER_ENVIRONMENT')
        check(hosted.get('image_os') == pcg.SNAPSHOT_IMAGE_OS, 'hosted_identity_mismatch', 'Unexpected ImageOS')
        check(
            hosted.get('cpu_count') == 4 and hosted.get('sched_affinity_count') == 4,
            'hosted_identity_mismatch',
            'Runner is not verified 4-vCPU / 4-affinity',
        )

        phase_code = 'source_pin_mismatch'
        if checkout_verifier is not None:
            checkout_verifier(git_dir)
        req_mods = ('core_coverage', 'sonar_coverage') if arm == 'candidate' else ('core_coverage', 'sonar_coverage', 'sonar_sandbox')
        try:
            loaded_mods, verified_digests = pcg.authenticate_and_load_tooling(
                git_dir,
                req_mods,
                expected_commit=pcg.SNAPSHOT_COMMIT,
                expected_tree=pcg.SNAPSHOT_TREE,
                expected_serial_sandbox_sha256=pcg.SNAPSHOT_SERIAL_SANDBOX_SHA256,
                verify_git_head=(checkout_verifier is None),
            )
        except (OSError, ValueError) as auth_err:
            raise RefusalError('source_pin_mismatch', 'Pinned source/tooling authentication failed') from auth_err
        wheel_mod = loaded_mods['core_coverage']
        coverage_mod = loaded_mods['sonar_coverage']

        phase_code = 'candidate_pin_mismatch'
        rc_sha = None
        if arm == 'candidate':
            check(candidate_sandbox_path is not None, 'candidate_pin_mismatch', 'candidate arm requires --candidate-sandbox')
            cand_copy_path, cand_sha, rc_sha, rb_sha = descriptor_safe_copy_candidate(
                candidate_sandbox_path,
                scratch_dir,
                expected_sha256=candidate_sha256,
                expected_root_controller_sha256=expected_root_controller_sha256,
                expected_root_bootstrap_sha256=expected_root_bootstrap_sha256,
            )
            sandbox_mod = load_module_from_path('candidate_sonar_sandbox_copy', cand_copy_path)
            receipt['candidate_sandbox_sha256'] = cand_sha
            receipt['root_controller_sha256'] = rc_sha
            receipt['root_bootstrap_sha256'] = rb_sha
        else:
            sandbox_mod = loaded_mods['sonar_sandbox']
            receipt['serial_sandbox_sha256'] = verified_digests['sonar_sandbox.py']

        phase_code = 'tooling_setup_failed'
        expected_inputs = expected_tooling_hashes(wheel_mod, candidate_controller_sha256=rc_sha)
        receipt['inputs_manifest'] = dict(expected_inputs)
        receipt['inputs_manifest_count'] = len(expected_inputs)
        receipt['inputs_sha256'] = digest(json_bytes(expected_inputs))
        initial_inputs_stamp = None
        if tooling_builder is not None:
            tooling = tooling_builder(scratch_dir, sandbox_mod)
            tooling.mkdir(parents=True, mode=0o700, exist_ok=True)
            expected_inputs = None
        else:
            tooling = scratch_dir / 'tooling'
            sandbox_mod.prepare_tooling(tooling)
            initial_inputs_stamp = comparable_inputs_stamp(sandbox_mod, tooling, expected_inputs)

        phase_code = 'source_pin_mismatch'
        if jobs_provider is not None:
            root_jobs, own_jobs = jobs_provider(git_dir)
        else:
            all_jobs = wheel_mod.suite_jobs(git_dir)
            root_jobs = [job for job in all_jobs if job[1] != '.']
            own_jobs = [job for job in all_jobs if job[1] == '.']
            check(bool(root_jobs) and len(own_jobs) == 1, 'source_pin_mismatch', 'Unexpected discovered root/own job counts')

        serial_script = serial_script_override if serial_script_override is not None else extract_serial_test_script(sandbox_mod)
        root_worker_basenames = frozenset(job[2] for job in root_jobs)
        if observer_factory is None:
            observer_factory = make_default_observer_factory()

        phase_code = 'source_copy_failed'
        copy_cm = (
            source_copy_slot_factory(git_dir, scratch_dir)
            if source_copy_slot_factory is not None
            else _default_python_copy_slot(git_dir, scratch_dir, coverage_mod)
        )

        root_xml = b''
        own_xml = b''
        t_cleanup_start = 0

        with copy_cm as slot:
            def retire_copy():
                nonlocal copy_slot_affirmatively_retired
                known_rt = store_runtime_path if store_runtime_path is not None else main_owned_paths.get('store_runtime')
                runtime_absent = known_rt is None or (not Path(known_rt).exists() and not Path(known_rt).is_symlink())
                never_entered = (
                    main_store is None
                    and not main_store_root.exists()
                    and not main_store_root.is_symlink()
                    and runtime_absent
                )
                check(
                    never_entered or (main_store is not None and getattr(main_store, 'retired', False) is True),
                    'custody_unsettled',
                    'Store retirement is uncertain; retaining private source copy',
                )
                check(
                    not pcg.teardown_gate_blocked(teardown_gate),
                    'custody_unsettled',
                    'Teardown custody barrier remains closed; retaining private source copy',
                )
                if slot.present():
                    slot.retire()
                check(not slot.present(), 'retirement_failed', 'Python coverage source copy remains')
                copy_slot_affirmatively_retired = True

            with sandbox_mod.preserve_failure(retire_copy, 'Private Python source copy retained'):
                copy_slot_stage_entered = True
                mounted = slot.stage()
                copy_slot_path = mounted
                check(mounted.is_dir() and any(mounted.iterdir()), 'source_copy_failed', 'Staged Python source copy is empty')

                statvfs_points.append(pcg.sample_backing_statvfs(backing_parent, 'pre_root_pull'))
                phase_code = 'store_setup_failed'
                with _open_store(
                    sandbox_mod, main_store_root, teardown_gate,
                    configure_systemd=(arm == 'serial'),
                    store_ctx_factory=store_ctx_factory,
                    owned_paths=main_owned_paths,
                ) as store:
                    main_store = store
                    main_store_entered = True
                    store_runtime_path = store.runtime
                    receipt['store_config_equivalence'] = pcg.normalized_store_config_equivalence(store)
                    if store_ctx_factory is not None:
                        store.verify()

                    # 1. Root pull + measure
                    phase_code = 'root_pull_failed'
                    t0 = monotonic_ns()
                    _pull_image_bounded(
                        store,
                        sandbox_mod.PYTHON,
                        phase_code='root_pull_failed',
                        teardown_gate=teardown_gate,
                        timeout=BOUNDS['pull_timeout_s'],
                    )
                    receipt['timings']['root_pull_ns'] = monotonic_ns() - t0
                    root_img_proof = inspect_image(store, 'root', sandbox_mod.PYTHON)

                    phase_code = 'root_launch_failed'
                    root_prof = pcg.CANDIDATE_ROOT_PROFILE if arm == 'candidate' else pcg.SERIAL_ROOT_PROFILE
                    root_opts = pcg.expected_closed_options(
                        'root', mounted, tooling, cpus=root_prof.cpus, pids=root_prof.pids, memory=root_prof.memory_flag
                    )
                    root_script = sandbox_mod.ROOT_BOOTSTRAP if arm == 'candidate' else serial_script
                    root_entry = ('-ec', root_script, 'measure', *(item for job in root_jobs for item in job))
                    root_cmd = CommandSpec(
                        options=root_opts, entry=root_entry, limit=pcg.REPORT_LIMIT,
                        timeout=BOUNDS['container_timeout_s'],
                        user=f'{sandbox_mod.MEASURE_USER}:{sandbox_mod.MEASURE_USER}',
                    )
                    root_cmd_proof = verify_command(
                        'root', root_cmd, root_jobs, coverage_mod, sandbox_mod, mounted, tooling,
                        cpus=root_prof.cpus, pids=root_prof.pids, memory=root_prof.memory_flag,
                    )
                    receipt['role_evidence']['root'] = {
                        'image': root_img_proof,
                        'command': {
                            **root_cmd_proof,
                            'cpus': root_prof.cpus,
                            'pids': root_prof.pids,
                            'memory': root_prof.memory_flag,
                            'timeout': BOUNDS['container_timeout_s'],
                            'pull_timeout': BOUNDS['pull_timeout_s'],
                            'output_limit': BOUNDS['output_bytes'],
                        },
                    }
                    root_shell_prefix = pcg.build_expected_shell_prefix(root_script)
                    root_full_cmdline = (
                        pcg.build_expected_controller_full_cmdline(root_jobs)
                        if arm == 'candidate'
                        else pcg.build_expected_shell_full_cmdline(serial_script, root_jobs)
                    )
                    r_status, r_out, r_err, r_ns, r_obs = run_observed_launch(
                        store, root_prof, sandbox_mod.PYTHON, root_opts, root_entry,
                        timeout=BOUNDS['container_timeout_s'],
                        user=f'{sandbox_mod.MEASURE_USER}:{sandbox_mod.MEASURE_USER}',
                        observer_factory=observer_factory,
                        teardown_gate=teardown_gate,
                        expected_worker_basenames=root_worker_basenames,
                        expected_shell_prefix=root_shell_prefix,
                        expected_full_cmdline=root_full_cmdline,
                        cgroup_retire_fn=cgroup_retire_fn,
                    )
                    receipt['timings']['root_measure_ns'] = r_ns
                    receipt['timings']['root_only_ns'] = receipt['timings']['root_pull_ns'] + r_ns
                    receipt['launches']['root'] = r_obs
                    check(
                        r_status == 0 and r_obs.get('passed') is True and r_obs.get('container_cgroup_retired') is True,
                        'root_launch_failed',
                        'root launch failed',
                        stderr_cat=stderr_category(r_err),
                    )
                    root_xml = r_out
                    phase_code = 'inputs_mutated'
                    slot.recheck()
                    if expected_inputs is not None:
                        check(
                            comparable_inputs_stamp(sandbox_mod, tooling, expected_inputs) == initial_inputs_stamp,
                            'inputs_mutated',
                            'Staged /inputs changed after root measurement',
                        )
                    statvfs_points.append(pcg.sample_backing_statvfs(backing_parent, 'post_root_measure'))

                    # Refuse next acquisition if an earlier settled disk-space failure was latched on main store (G4)
                    check(
                        not _settled_disk_fact_observed(
                            None, teardown_gate=teardown_gate, extra_gates=tuple(control_gates.values()),
                            controls_receipt=receipt.get('controls'),
                        ),
                        'disk_space_enospc',
                        'Earlier settled disk-space failure observed before dashboard acquisition',
                        stderr_cat='disk_space',
                    )

                    # 2. Dashboard pull + measure (retaining BOTH PYTHON and PYTHON_OWN in main Store: retire_ns == 0!)
                    statvfs_points.append(pcg.sample_backing_statvfs(backing_parent, 'pre_own_pull'))
                    phase_code = 'own_pull_failed'
                    t0 = monotonic_ns()
                    _pull_image_bounded(
                        store,
                        sandbox_mod.PYTHON_OWN,
                        phase_code='own_pull_failed',
                        teardown_gate=teardown_gate,
                        timeout=BOUNDS['pull_timeout_s'],
                    )
                    receipt['timings']['own_pull_ns'] = monotonic_ns() - t0
                    own_img_proof = inspect_image(store, 'dashboard', sandbox_mod.PYTHON_OWN)

                    phase_code = 'own_launch_failed'
                    own_prof = pcg.CANDIDATE_DASHBOARD_PROFILE if arm == 'candidate' else pcg.SERIAL_DASHBOARD_PROFILE
                    own_opts = pcg.expected_closed_options(
                        'dashboard', mounted, tooling, cpus=own_prof.cpus, pids=own_prof.pids, memory=own_prof.memory_flag
                    )
                    own_entry = ('-ec', serial_script, 'measure', *(item for job in own_jobs for item in job))
                    own_cmd = CommandSpec(
                        options=own_opts, entry=own_entry, limit=pcg.REPORT_LIMIT,
                        timeout=BOUNDS['container_timeout_s'],
                        user=f'{sandbox_mod.MEASURE_USER}:{sandbox_mod.MEASURE_USER}',
                    )
                    own_cmd_proof = verify_command(
                        'dashboard', own_cmd, own_jobs, coverage_mod, sandbox_mod, mounted, tooling,
                        cpus=own_prof.cpus, pids=own_prof.pids, memory=own_prof.memory_flag,
                    )
                    receipt['role_evidence']['dashboard'] = {
                        'image': own_img_proof,
                        'command': {
                            **own_cmd_proof,
                            'cpus': own_prof.cpus,
                            'pids': own_prof.pids,
                            'memory': own_prof.memory_flag,
                            'timeout': BOUNDS['container_timeout_s'],
                            'pull_timeout': BOUNDS['pull_timeout_s'],
                            'output_limit': BOUNDS['output_bytes'],
                        },
                    }
                    own_shell_prefix = pcg.build_expected_shell_prefix(serial_script)
                    own_full_cmdline = pcg.build_expected_shell_full_cmdline(serial_script, own_jobs)
                    o_status, o_out, o_err, o_ns, o_obs = run_observed_launch(
                        store, own_prof, sandbox_mod.PYTHON_OWN, own_opts, own_entry,
                        timeout=BOUNDS['container_timeout_s'],
                        user=f'{sandbox_mod.MEASURE_USER}:{sandbox_mod.MEASURE_USER}',
                        observer_factory=observer_factory,
                        teardown_gate=teardown_gate,
                        expected_worker_basenames=frozenset(),
                        expected_shell_prefix=own_shell_prefix,
                        expected_full_cmdline=own_full_cmdline,
                        cgroup_retire_fn=cgroup_retire_fn,
                    )
                    receipt['timings']['own_measure_ns'] = o_ns
                    receipt['timings']['dashboard_only_ns'] = receipt['timings']['own_pull_ns'] + o_ns
                    receipt['launches']['dashboard'] = o_obs
                    check(
                        o_status == 0 and o_obs.get('passed') is True and o_obs.get('container_cgroup_retired') is True,
                        'own_launch_failed',
                        'dashboard launch failed',
                        stderr_cat=stderr_category(o_err),
                    )
                    own_xml = o_out
                    phase_code = 'inputs_mutated'
                    slot.recheck()
                    if expected_inputs is not None:
                        check(
                            comparable_inputs_stamp(sandbox_mod, tooling, expected_inputs) == initial_inputs_stamp,
                            'inputs_mutated',
                            'Staged /inputs changed after dashboard measurement',
                        )
                    statvfs_points.append(pcg.sample_backing_statvfs(backing_parent, 'post_own_measure'))

                    # 3. C3 pre-teardown exact 2-image inventory ({PYTHON_CONFIG, PYTHON_OWN_CONFIG})
                    phase_code = 'c3_inventory_failed'
                    c3 = verify_c3_two_image_inventory(store)
                    receipt['c3'] = c3
                    receipt['timings']['c3_ns'] = c3['c3_ns']
                    t_cleanup_start = monotonic_ns()

                # Main Store exited/cleaned up! preserve_failure will now retire copy slot cleanly.
                receipt['timings']['store_cleanup_ns'] = monotonic_ns() - t_cleanup_start

        phase_code = 'retirement_failed'
        ret_check = verify_paths_retired_enoent([
            ('store_root', main_store_root),
            ('store_runtime', store_runtime_path),
            ('copy_slot', copy_slot_path),
        ])
        store_retired_ok = bool(
            main_store is not None
            and getattr(main_store, 'retired', False) is True
            and ret_check['store_root']
            and ret_check['store_runtime']
        )
        copy_retired_ok = bool(copy_slot_affirmatively_retired and ret_check['copy_slot'])
        receipt['retirement'] = {
            'store_retired': store_retired_ok,
            'store_root_lstat_enoent': ret_check['store_root'],
            'store_runtime_lstat_enoent': ret_check['store_runtime'],
            'copy_slot_retired': copy_retired_ok,
        }
        check(all(receipt['retirement'].values()), 'retirement_failed', 'Main store or copy slot failed ENOENT retirement check')
        receipt['cleanup_state'] = 'retired_clean'
        statvfs_points.append(pcg.sample_backing_statvfs(backing_parent, 'post_main_cleanup'))

        # Refuse post-measurement control acquisition if a prior settled disk-space fact was latched during main store (G4)
        check(
            not _settled_disk_fact_observed(
                None, teardown_gate=teardown_gate, extra_gates=tuple(control_gates.values()),
                controls_receipt=receipt.get('controls'),
            ),
            'disk_space_enospc',
            'Prior settled disk-space failure observed before post-measurement controls',
            stderr_cat='disk_space',
        )

        # 4. Candidate ONLY: isolated post-measurement C1 & C2 strictly AFTER main store retirement!
        if arm == 'candidate':
            phase_code = 'candidate_pin_mismatch'
            recheck_copied_candidate(cand_copy_path, expected_sha256=candidate_sha256)
            phase_code = 'control_c1_failed'
            c1 = run_isolated_post_measurement_control(
                'c1', pcg.CONTROL_C1_PROFILE, sandbox_mod, tooling, scratch_dir, backing_parent, statvfs_points,
                store_ctx_factory=store_ctx_factory, observer_factory=observer_factory,
                worker_basenames=frozenset(f'test_c1_worker_{i}.py' for i in range(1, 5)),
                cgroup_retire_fn=cgroup_retire_fn,
                control_gates=control_gates,
                control_states=control_states,
                controls_receipt=receipt['controls'],
            )
            receipt['controls']['c1'] = c1
            receipt['timings']['c1_ns'] = c1['total_ns']
            # Enforce C1 success + no settled disk evidence + affirmative ENOENT retirement strictly BEFORE C2 starts
            check(
                c1['passed'] is True
                and c1.get('settled_disk_space_observed') is False
                and c1.get('stderr_category') != 'disk_space'
                and not _settled_disk_fact_observed(
                    None, teardown_gate=teardown_gate, extra_gates=tuple(control_gates.values()),
                    controls_receipt=receipt.get('controls'),
                )
                and c1.get('store_retired_enoent') is True
                and control_states.get('c1', {}).get('retired_clean') is True
                and not pcg.teardown_gate_blocked(control_gates.get('c1')),
                'control_c1_failed',
                'Isolated post-measurement C1 failed, observed disk space exhaustion, or did not affirmatively retire before C2',
                stderr_cat=c1.get('stderr_category', 'none'),
            )
            phase_code = 'control_c2_failed'
            c2 = run_isolated_post_measurement_control(
                'c2', pcg.CONTROL_C2_PROFILE, sandbox_mod, tooling, scratch_dir, backing_parent, statvfs_points,
                store_ctx_factory=store_ctx_factory, observer_factory=observer_factory,
                worker_basenames=frozenset({'test_c2_worker_a.py', 'test_c2_worker_b.py', pcg.GOOGLE_SERIAL_BASENAME}),
                cgroup_retire_fn=cgroup_retire_fn,
                control_gates=control_gates,
                control_states=control_states,
                controls_receipt=receipt['controls'],
            )
            receipt['controls']['c2'] = c2
            receipt['timings']['c2_ns'] = c2['total_ns']
            check(
                c2['passed'] is True
                and c2.get('settled_disk_space_observed') is False
                and c2.get('stderr_category') != 'disk_space'
                and not _settled_disk_fact_observed(
                    None, teardown_gate=teardown_gate, extra_gates=tuple(control_gates.values()),
                    controls_receipt=receipt.get('controls'),
                )
                and c2.get('store_retired_enoent') is True
                and control_states.get('c2', {}).get('retired_clean') is True
                and not pcg.teardown_gate_blocked(control_gates.get('c2')),
                'control_c2_failed',
                'Isolated post-measurement C2 failed, observed disk space exhaustion, or did not affirmatively retire',
                stderr_cat=c2.get('stderr_category', 'none'),
            )
            phase_code = 'candidate_pin_mismatch'
            recheck_copied_candidate(cand_copy_path, expected_sha256=candidate_sha256)

        # 5. Coherent real XML representation: root.xml & dashboard.xml raw framed; report.xml unframed canonical XML
        phase_code = 'coverage_merge_failed'
        if report_merger is not None:
            canonical_report_xml = report_merger(root_xml, own_xml)
        else:
            accepts = [partial(wheel_mod.reported_by, 'root'), partial(wheel_mod.reported_by, 'own')]
            merged_framed = coverage_mod.merge_reports([root_xml, own_xml], accepts)
            measured = wheel_mod.measured_files(git_dir)
            canonical_report_xml = coverage_mod.canonical_report(merged_framed, git_dir, measured, wheel_mod.CORES).xml
        # Finalize two_image_vfs_fit_verdict ONLY after ALL required checkpoints, retirements, and monotonic disk checks pass (G4)
        check(
            not _settled_disk_fact_observed(
                None, teardown_gate=teardown_gate, extra_gates=tuple(control_gates.values()),
                controls_receipt=receipt.get('controls'),
            ),
            'disk_space_enospc',
            'Prior settled disk-space failure disqualifies positive two-image VFS fit verdict',
            stderr_cat='disk_space',
        )
        expected_sv_labels = (
            pcg.EXPECTED_STATVFS_CHECKPOINTS_SERIAL if arm == 'serial' else pcg.EXPECTED_STATVFS_CHECKPOINTS_CANDIDATE
        )
        pcg._validate_statvfs_checkpoints(statvfs_points, expected_sv_labels, arm)
        receipt['two_image_vfs_fit_verdict'] = {'passed': True, 'reason': 'two_image_vfs_retained_through_dashboard'}

        phase_code = 'receipt_write_failed'
        receipt['timings']['arm_comparable_ns'] = compute_arm_comparable_ns(receipt['timings'])
        receipt['timings']['full_job_elapsed_ns'] = monotonic_ns() - job_start_ns
        publish_complete_success_set(
            out_dir,
            scratch_dir,
            {'root.xml': root_xml, 'dashboard.xml': own_xml, 'report.xml': canonical_report_xml},
            receipt,
        )
        return receipt
    except BaseException as exc:
        # Unconditionally fail closed BEFORE writing refusal receipt (never leave passed=True or partial files)
        receipt['passed'] = False
        settled_disk = _settled_disk_fact_observed(
            exc,
            teardown_gate=teardown_gate,
            extra_gates=tuple(control_gates.values()),
            controls_receipt=receipt.get('controls'),
        )
        code, cat = _classify_refusal(
            exc,
            phase_code,
            teardown_gate=teardown_gate,
            extra_gates=tuple(control_gates.values()),
            controls_receipt=receipt.get('controls'),
        )
        receipt['refusal_reason'] = code
        receipt['stderr_category'] = cat
        if settled_disk:
            receipt['two_image_vfs_fit_verdict'] = {'passed': False, 'reason': 'disk_space_enospc'}
        else:
            receipt['two_image_vfs_fit_verdict'] = {'passed': False, 'reason': 'incomplete'}

        # Record truthful overall cleanup_state across main AND all controls without touching closed descriptors or masking primary exc
        try:
            known_rt = store_runtime_path if store_runtime_path is not None else main_owned_paths.get('store_runtime')
            any_gate_blocked = pcg.teardown_gate_blocked(teardown_gate) or any(
                pcg.teardown_gate_blocked(g) for g in control_gates.values()
            )
            any_control_unretired = any(
                cs.get('entered') and not cs.get('retired_clean') for cs in control_states.values()
            )
            if any_gate_blocked or any_control_unretired:
                receipt['cleanup_state'] = 'unretired_uncertain'
                if known_rt is not None:
                    rt_check = verify_paths_retired_enoent([('store_root', main_store_root), ('store_runtime', known_rt)])
                    receipt['retirement']['store_root_lstat_enoent'] = rt_check['store_root']
                    receipt['retirement']['store_runtime_lstat_enoent'] = rt_check['store_runtime']
            elif main_store_entered or known_rt is not None:
                ret_check = verify_paths_retired_enoent([
                    ('store_root', main_store_root),
                    ('store_runtime', known_rt),
                    ('copy_slot', copy_slot_path),
                ])
                store_retired_ok = bool(
                    (
                        (main_store is not None and getattr(main_store, 'retired', False) is True)
                        or (not main_store_entered)
                    )
                    and ret_check['store_root']
                    and ret_check['store_runtime']
                )
                copy_retired_ok = bool(
                    (not copy_slot_stage_entered)
                    or (copy_slot_affirmatively_retired and ret_check['copy_slot'])
                )
                receipt['retirement'] = {
                    'store_retired': store_retired_ok,
                    'store_root_lstat_enoent': ret_check['store_root'],
                    'store_runtime_lstat_enoent': ret_check['store_runtime'],
                    'copy_slot_retired': copy_retired_ok,
                }
                if all(receipt['retirement'].values()):
                    receipt['cleanup_state'] = 'retired_clean'
                    if main_store_entered and not any(p.get('label') == 'post_main_cleanup' for p in statvfs_points):
                        with suppress(OSError):
                            statvfs_points.append(pcg.sample_backing_statvfs(backing_parent, 'post_main_cleanup'))
                else:
                    receipt['cleanup_state'] = 'unretired_uncertain'
            elif copy_slot_stage_entered:
                ret_copy = verify_paths_retired_enoent([('copy_slot', copy_slot_path)])
                copy_retired_ok = bool(copy_slot_affirmatively_retired and ret_copy['copy_slot'])
                receipt['retirement']['copy_slot_retired'] = copy_retired_ok
                receipt['cleanup_state'] = 'retired_clean' if copy_retired_ok else 'unretired_uncertain'
            else:
                receipt['cleanup_state'] = 'not_entered'
        except BaseException as readback_err:
            receipt['cleanup_state'] = 'unretired_uncertain'
            pcg._best_effort_add_note(exc, f'Post-failure retirement readback failed ({type(readback_err).__name__})')

        receipt['passed'] = False
        receipt['reports'] = {}
        receipt['timings']['full_job_elapsed_ns'] = monotonic_ns() - job_start_ns
        try:
            publish_refusal_receipt_atomic(out_dir, receipt)
        except BaseException as refusal_write_err:
            pcg._best_effort_add_note(
                exc,
                f'Refusal receipt atomic publication failed ({type(refusal_write_err).__name__})',
            )
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('arm', choices=('serial', 'candidate'))
    parser.add_argument('--git', required=True, type=Path)
    parser.add_argument('--scratch', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--candidate-sandbox', type=Path)
    parser.add_argument('--candidate-sha256', default=EXPECTED_CANDIDATE_SANDBOX_SHA256, type=str)
    parser.add_argument('--expected-root-controller-sha256', default=EXPECTED_ROOT_CONTROLLER_SHA256, type=str)
    parser.add_argument('--expected-root-bootstrap-sha256', default=EXPECTED_ROOT_BOOTSTRAP_SHA256, type=str)
    parser.add_argument('--workflow-sha256', required=True, type=str)
    args = parser.parse_args()
    try:
        run_arm(
            args.arm,
            git_dir=args.git,
            scratch_dir=args.scratch,
            out_dir=args.out,
            workflow_sha256=args.workflow_sha256,
            candidate_sandbox_path=args.candidate_sandbox,
            candidate_sha256=args.candidate_sha256,
            expected_root_controller_sha256=args.expected_root_controller_sha256,
            expected_root_bootstrap_sha256=args.expected_root_bootstrap_sha256,
        )
    except BaseException:
        with suppress(OSError):
            sys.stderr.write('measure_error: run_failed\n')
        sys.exit(1)


if __name__ == '__main__':
    main()
