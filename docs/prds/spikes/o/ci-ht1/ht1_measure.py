#!/usr/bin/env python3
"""ht1: one root-suite coverage measurement arm on current main e9119b7e, in production container shape.

Usage: python3 -IB docs/prds/spikes/o/ci-ht1/ht1_measure.py --arm pure|cp312 --out DIR

Exports TARGET_COMMIT, verifies TARGET_TREE, downloads the pinned coverage 7.11.0 wheel (size and
SHA-256 checked, failing closed), runs the root suites serially in a private rootless vfs/cgroupfs
Podman store with tools/ci/sonar_sandbox.py flags (2 CPU, 2 GiB, 256 pids), validates production
stdout framing, root file ownership, and canonical report parsing, and retires the store cleanly.
No credentials are used.
"""
import argparse
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import platform
import selectors
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

TARGET_COMMIT = 'e9119b7e0a231422381bca093ce71787f7af58ef'
TARGET_TREE = '3005e1c6b7fc91b05493d3397b6b5cb291ba1b0a'
PYTHON_IMAGE = ('docker.io/library/python:3.12-bookworm@sha256:'
                '5f0cc9bc924d72614831d2b1575de5d7c4114609a0d42ca60dfc2f0abca10dd6')
PODMAN = '/usr/bin/podman'
GIT = '/usr/bin/git'
PULL_TIMEOUT = 600
MEASURE_TIMEOUT = 1800
WHEEL_LIMIT = 300_000
REPORT_LIMIT = 4_000_000
STDERR_LIMIT = 2_000_000
REPORT_HEADER = b'OC-COVERAGE-XML\n'
CONTAINER = 'ht1-measure'
EXPECTED_JOBS = 108
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[4]
WHEELS = {
    'pure': {
        'filename': 'coverage-7.11.0-py3-none-any.whl',
        'path': '/packages/5f/04/642c1d8a448ae5ea1369eac8495740a79eb4e581a9fb0cbdce56bbf56da1/'
                'coverage-7.11.0-py3-none-any.whl',
        'size': 207761,
        'sha256': '4b7589765348d78fb4e5fb6ea35d07564e387da2fc5efff62e0222971f155f68',
        'platform': 'any',
        'tracer': 'PyTracer',
    },
    'cp312': {
        'filename': 'coverage-7.11.0-cp312-cp312-manylinux1_x86_64.manylinux_2_28_x86_64.manylinux_2_5_x86_64.whl',
        'path': '/packages/71/0b/d3bcbbc259fcced5fb67c5d78f6e7ee965f49760c14afd931e9e663a83b2/'
                'coverage-7.11.0-cp312-cp312-manylinux1_x86_64.manylinux_2_28_x86_64.manylinux_2_5_x86_64.whl',
        'size': 250573,
        'sha256': '16ce17ceb5d211f320b62df002fa7016b7442ea0fd260c11cec8ce7730954893',
        'platform': 'linux/x86_64',
        'tracer': 'CTracer',
    },
}
GIT_ENV = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C.UTF-8', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
           'GIT_NO_REPLACE_OBJECTS': '1', 'GIT_TERMINAL_PROMPT': '0', 'GIT_ATTR_NOSYSTEM': '1'}
GIT_FLAGS = [GIT, '--no-optional-locks', '--no-replace-objects', '-c', 'core.hooksPath=/dev/null',
             '-c', 'core.fsmonitor=false', '-c', 'core.attributesFile=/dev/null', '-c', 'protocol.allow=never']
ALLOWED_ENV = ('ImageOS', 'ImageVersion', 'RUNNER_OS', 'RUNNER_ARCH', 'GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT',
               'GITHUB_SHA', 'GITHUB_REF', 'GITHUB_JOB')


def log(message):
    print(f'ht1: {message}', flush=True)


def digest(path):
    return sha256(Path(path).read_bytes()).hexdigest() if Path(path).is_file() else None


def canonical_json_sha256(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest()


def git(*args):
    return subprocess.run([*GIT_FLAGS, *args], cwd=ROOT, env=GIT_ENV, capture_output=True, text=True,
                          timeout=60, check=True).stdout.strip()


def host_facts():
    cpu = []
    for line in Path('/proc/cpuinfo').read_text().splitlines():
        if line.startswith('model name') and line.split(':', 1)[1].strip() not in cpu:
            cpu.append(line.split(':', 1)[1].strip())
    mem = next((line.split(':', 1)[1].strip() for line in Path('/proc/meminfo').read_text().splitlines()
                if line.startswith('MemTotal')), None)
    uname = platform.uname()
    return {'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'uname': [uname.system, uname.release, uname.machine],
            'cpu_count': os.cpu_count(), 'affinity': len(os.sched_getaffinity(0)), 'cpu_models': cpu, 'mem_total': mem,
            'loadavg_before': Path('/proc/loadavg').read_text().strip(),
            'env': {name: os.environ.get(name) for name in ALLOWED_ENV},
            'script_sha256': {name: digest(HERE / name) for name in ('ht1_measure.py', 'ht1_inner.sh', 'ht1_compare.py')},
            'workflow_sha256': digest(ROOT / '.github/workflows/ht1-root-tracer-e9119b7e.yml')}


def check_platform(spec):
    if spec['platform'] == 'linux/x86_64':
        uname = platform.uname()
        if uname.system != 'Linux' or uname.machine != 'x86_64':
            raise SystemExit(f'incompatible host platform for {spec["filename"]}: {uname.system}/{uname.machine}')


def export_source(destination):
    if git('rev-parse', '--verify', TARGET_COMMIT + '^{commit}') != TARGET_COMMIT:
        raise SystemExit('target commit mismatch')
    if git('rev-parse', '--verify', TARGET_COMMIT + '^{tree}') != TARGET_TREE:
        raise SystemExit('target tree mismatch')
    with subprocess.Popen([*GIT_FLAGS, 'archive', '--format=tar', TARGET_COMMIT], cwd=ROOT, env=GIT_ENV,
                          stdout=subprocess.PIPE) as process:
        with tarfile.open(fileobj=process.stdout, mode='r|') as archive:
            archive.extractall(destination, filter='data')
        if process.wait():
            raise SystemExit('git archive failed')


def fetch_wheel(spec):
    connection = http.client.HTTPSConnection('files.pythonhosted.org', timeout=30)
    try:
        connection.request('GET', spec['path'], headers={'User-Agent': 'ht1-root-tracer-experiment'})
        response = connection.getresponse()
        if response.status != 200:
            raise SystemExit(f'wheel download status {response.status}')
        data = response.read(WHEEL_LIMIT + 1)
    finally:
        connection.close()
    if len(data) > WHEEL_LIMIT or len(data) != spec['size'] or sha256(data).hexdigest() != spec['sha256']:
        raise SystemExit('wheel size or checksum mismatch')
    return data


def owner_bucket(name, core_coverage):
    if name in core_coverage.CORES:
        return 'core'
    if name in core_coverage.ROOT_SCRIPTS:
        return 'root_script'
    top = name.split('/', 1)[0]
    if top in core_coverage.PACKAGES:
        return f'package:{top}'
    return 'unknown'


def validate_root_report(stdout, source, core_coverage, sonar_coverage):
    """Validate framing, root-only ownership, and production canonical_report on one arm's output."""
    root = sonar_coverage.parse_report(stdout)
    reported = [entry.get('filename', '') for entry in root.findall(sonar_coverage.CLASSES_PATH)]
    foreign = sorted(name for name in reported if not core_coverage.reported_by('root', name))
    if foreign:
        raise ValueError(f'non-root files in report: {foreign[:5]}')
    req_all, empty_all = core_coverage.measured_files(source)
    req_root = {name for name in req_all if core_coverage.reported_by('root', name)}
    empty_root = {name for name in empty_all if core_coverage.reported_by('root', name)}
    canonical = sonar_coverage.canonical_report(stdout, source, (req_root, empty_root), set(core_coverage.CORES))
    owners = {name: owner_bucket(name, core_coverage) for name in sorted(canonical.metrics)}
    return {
        'parse_report_ok': True,
        'root_owner_ok': True,
        'canonical_report_ok': True,
        'root_required_count': len(req_root),
        'root_empty_count': len(empty_root),
        'owner_files_sha256': canonical_json_sha256(owners),
        'canonical_xml_sha256': sha256(canonical.xml).hexdigest(),
        'canonical_metrics_sha256': canonical_json_sha256(canonical.metrics),
    }


class Store:
    def __init__(self, base):
        uid = os.getuid()
        session = Path(f'/run/user/{uid}')
        info = session.lstat()
        if not session.is_dir() or session.is_symlink() or info.st_uid != uid or info.st_mode & 0o077:
            raise SystemExit('session runtime directory is not private')
        self.root = Path(tempfile.mkdtemp(prefix='oc-ht1-store-', dir=base))
        self.runtime = Path(tempfile.mkdtemp(prefix='oc-ht1-runtime-', dir=session))
        for path in (self.root / 'home', self.root / 'graph', self.runtime / 'xdg', self.runtime / 'tmp', self.runtime / 'run'):
            path.mkdir(mode=0o700)
        (self.root / 'containers.conf').write_text('[engine]\nlock_type="file"\ncgroup_manager="cgroupfs"\n')
        (self.root / 'storage.conf').write_text('[storage]\ndriver="vfs"\ngraphroot=' + json.dumps(str(self.root / 'graph'))
                                                + '\nrunroot=' + json.dumps(str(self.runtime / 'run')) + '\n')
        (self.root / 'auth.json').write_text('{"auths":{}}\n')
        for config in (self.root / 'home' / '.config', self.root / 'home'):
            config.mkdir(mode=0o700, exist_ok=True)
            (config / 'containers').mkdir(mode=0o700)
            (config / 'containers' / 'mounts.conf').touch(mode=0o600)
        self.env = {'PATH': '/usr/bin:/bin', 'HOME': str(self.root / 'home'), 'LANG': 'C',
                    'XDG_CONFIG_HOME': str(self.root / 'home'), 'XDG_RUNTIME_DIR': str(self.runtime / 'xdg'),
                    'TMPDIR': str(self.runtime / 'tmp'), 'CONTAINERS_CONF': str(self.root / 'containers.conf'),
                    'CONTAINERS_STORAGE_CONF': str(self.root / 'storage.conf'),
                    'REGISTRY_AUTH_FILE': str(self.root / 'auth.json')}
        self.flags = [PODMAN, '--root', str(self.root / 'graph'), '--runroot', str(self.runtime / 'run'),
                      '--tmpdir', str(self.runtime / 'tmp'), '--storage-driver=vfs', '--events-backend=file']

    def call(self, *args, timeout=60):
        return subprocess.run([*self.flags, *args], cwd=self.root, env=self.env, capture_output=True, text=True,
                              timeout=timeout)

    def require(self, *args, timeout=60):
        result = self.call(*args, timeout=timeout)
        if result.returncode:
            raise SystemExit(f'podman {args[0]} failed rc={result.returncode}: {result.stderr[-500:]}')
        return result.stdout

    def retire(self):
        """Mirror e9119b7e Store.cleanup: remove each distinct image individually with 45s cap."""
        state = {'retired': False, 'error': None}
        started = time.monotonic()
        try:
            codes = {}
            codes['rm_named'] = self.call('rm', '--force', '--ignore', CONTAINER, timeout=45).returncode
            codes['rm_all'] = self.call('rm', '--force', '--all', timeout=45).returncode
            ps = self.call('ps', '--all', '--quiet', timeout=30)
            codes['ps'], state['ps_after'] = ps.returncode, ps.stdout.strip()
            inv = self.call('images', '--quiet', '--no-trunc', timeout=30)
            codes['inventory'] = inv.returncode
            rmi_codes = []
            if inv.returncode == 0:
                seen = []
                for line in inv.stdout.splitlines():
                    img = line.strip()
                    if img and img not in seen:
                        seen.append(img)
                for img in seen:
                    rc = self.call('rmi', '--force', img, timeout=45).returncode
                    rmi_codes.append(rc)
                    if rc != 0:
                        break
            codes['rmi'] = 0 if all(rc == 0 for rc in rmi_codes) else 1
            state['rmi_count'] = len(rmi_codes)
            images = self.call('images', '--quiet', timeout=30)
            codes['images'], state['images_after'] = images.returncode, images.stdout.strip()
            codes['unshare_rm'] = self.call('unshare', '/usr/bin/rm', '-rf', '--', str(self.root / 'graph'), timeout=45).returncode
            state['codes'] = codes
            shutil.rmtree(self.runtime)
            shutil.rmtree(self.root)
            state['root_removed'] = not self.root.exists()
            state['runtime_removed'] = not self.runtime.exists()
            state['retired'] = (not any(codes.values()) and not state['ps_after'] and not state['images_after']
                                and state['root_removed'] and state['runtime_removed'])
        except (OSError, subprocess.SubprocessError) as error:
            state['error'] = type(error).__name__ + ': ' + str(error)[:300]
        state['cleanup_s'] = round(time.monotonic() - started, 2)
        return state


def run_container(store, command, deadline):
    """Run with bounded stdout/stderr; kill the process group on timeout or overflow."""
    process = subprocess.Popen([*store.flags, *command], cwd=store.root, env=store.env, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    buffers = {process.stdout: bytearray(), process.stderr: bytearray()}
    limits = {process.stdout: REPORT_LIMIT, process.stderr: STDERR_LIMIT}
    problem = None
    with selectors.DefaultSelector() as selector:
        for stream in buffers:
            selector.register(stream, selectors.EVENT_READ)
        while selector.get_map() and problem is None:
            if time.monotonic() > deadline:
                problem = 'timeout'
                break
            for key, _ in selector.select(0.25):
                chunk = os.read(key.fd, 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                elif len(buffers[key.fileobj]) + len(chunk) > limits[key.fileobj]:
                    problem = 'output_limit'
                else:
                    buffers[key.fileobj].extend(chunk)
    if problem:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    code = process.wait()
    return code, bytes(buffers[process.stdout]), bytes(buffers[process.stderr]), problem


def sections(stderr):
    found = {}
    name = None
    for line in stderr.decode('utf-8', 'replace').splitlines():
        if line.startswith('===HT1-BEGIN:') and line.endswith('==='):
            name, found[line[13:-3]] = line[13:-3], []
        elif line.startswith('===HT1-END:'):
            name = None
        elif name:
            found[name].append(line)
    return {key: '\n'.join(value) for key, value in found.items()}


def summarize(parts):
    phases = [line.split('\t') for line in parts.get('phases', '').splitlines() if line.count('\t') == 1]
    stamps = {name: float(value) for name, value in phases}
    order = [name for name, _ in phases]
    durations = {order[i]: round(stamps[order[i]] - stamps[order[i - 1]], 2) for i in range(1, len(order))}
    raw_jobs = [line.split('\t') for line in parts.get('jobs', '').splitlines() if line.count('\t') == 6]
    job_results = []
    for row in raw_jobs:
        start_dir, pattern, rc_s, t0_s, t1_s, ran_s, skip_s = row
        job_results.append({
            'start': start_dir,
            'pattern': pattern,
            'rc': int(rc_s),
            'seconds': round(float(t1_s) - float(t0_s), 2),
            'tests_ran': int(ran_s),
            'tests_skipped': int(skip_s),
        })
    job_identity = [(j['start'], j['pattern'], j['rc'], j['tests_ran'], j['tests_skipped']) for j in job_results]
    ran = skipped = fail_lines = warnings = noct = 0
    for line in parts.get('unit_summary', '').splitlines():
        if line.startswith('Ran '):
            ran += int(line.split()[1])
        if line.startswith(('FAILED (', 'ERROR: ', 'FAIL: ')):
            fail_lines += 1
        if 'skipped=' in line:
            skipped += sum(int(piece.split('=')[1].rstrip(')')) for piece in line.replace('(', ' ').replace(',', ' ').split()
                           if piece.startswith('skipped='))
        warnings += 'CoverageWarning' in line
        noct += 'no-ctracer' in line
    tracer = parts.get('tracer', '')
    in_container_setup_s = round(sum(durations.get(k, 0.0) for k in ('copy_tree', 'venv', 'pip_install', 'tracer_check')), 2)
    in_container_exec_s = round(durations.get('tests', 0.0) + durations.get('xml', 0.0), 2)
    return {'phases_s': durations, 'in_container_setup_s': in_container_setup_s,
            'in_container_exec_s': in_container_exec_s,
            'jobs_seen': len(job_results), 'jobs_expected': EXPECTED_JOBS,
            'jobs_nonzero': sum(1 for job in job_results if job['rc'] != 0),
            'job_seconds': {job['pattern']: job['seconds'] for job in job_results},
            'job_results': job_results,
            'job_identity_sha256': canonical_json_sha256(job_identity),
            'tests_ran': ran, 'tests_skipped': skipped,
            'tests_ran_by_jobs': sum(j['tests_ran'] for j in job_results),
            'tests_skipped_by_jobs': sum(j['tests_skipped'] for j in job_results),
            'fail_lines': fail_lines, 'coverage_warnings': warnings, 'no_ctracer_lines': noct,
            'tracer_text': tracer,
            'active_tracer': next((line.split()[1] for line in tracer.splitlines() if line.startswith('active_tracer ')), None),
            'tracer_import_rc': next((int(line.split('=')[1]) for line in tracer.splitlines()
                                      if line.startswith('tracer_import_rc=')), None)}


def inspect_when_running(store, result, stop):
    for _ in range(180):
        if stop.wait(1):
            return
        try:
            out = store.call('inspect', '--format', 'json', CONTAINER, timeout=10)
            if out.returncode == 0:
                host = json.loads(out.stdout)[0]['HostConfig']
                keys = ('NanoCpus', 'CpuQuota', 'CpuPeriod', 'Memory', 'PidsLimit', 'ReadonlyRootfs', 'NetworkMode',
                        'CapDrop', 'SecurityOpt', 'CgroupnsMode', 'PidMode', 'IpcMode', 'UTSMode')
                result.update({key: host.get(key) for key in keys})
                return
        except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError):
            pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--arm', choices=sorted(WHEELS), required=True)
    parser.add_argument('--out', required=True)
    args = parser.parse_args()
    spec = WHEELS[args.arm]
    check_platform(spec)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    timing = {'arm': args.arm, 'target_commit': TARGET_COMMIT, 'target_tree': TARGET_TREE, 'image': PYTHON_IMAGE,
              'wheel': {key: spec[key] for key in ('filename', 'size', 'sha256', 'platform')},
              'rc': None, 'problems': [], 'qualified_production_saving_seconds': None}
    (out / 'host_env.json').write_text(json.dumps(host_facts(), indent=1, sort_keys=True))
    work = Path(tempfile.mkdtemp(prefix='oc-ht1-work-'))
    store = None
    inspected = {}
    started = time.monotonic()
    try:
        t = time.monotonic()
        source = work / 'source'
        source.mkdir(mode=0o700)
        export_source(source)
        timing['prepare_source_s'] = round(time.monotonic() - t, 2)
        sys.dont_write_bytecode = True
        sys.path.insert(0, str(source / 'tools/ci'))
        import core_coverage
        import sonar_coverage
        jobs = [job for job in core_coverage.suite_jobs(source) if job[1] != '.']
        if len(jobs) != EXPECTED_JOBS:
            raise SystemExit(f'expected {EXPECTED_JOBS} root jobs, found {len(jobs)}')
        jobs_blob = ''.join('\t'.join(job) + '\n' for job in jobs)
        timing['jobs_roster_sha256'] = sha256(jobs_blob.encode('utf-8')).hexdigest()
        t = time.monotonic()
        wheel = fetch_wheel(spec)
        timing['wheel_download_s'] = round(time.monotonic() - t, 2)
        tooling = work / 'tooling'
        tooling.mkdir(mode=0o700)
        (tooling / spec['filename']).write_bytes(wheel)
        (tooling / 'requirements.txt').write_text(f"/inputs/{spec['filename']} --hash=sha256:{spec['sha256']}\n")
        (tooling / 'measure.py').write_text(core_coverage.COVERAGE_ENTRY)
        (tooling / 'coverage.ini').write_text(core_coverage.coverage_config('root'))
        (tooling / 'jobs.0').write_text(jobs_blob)
        shutil.copy(HERE / 'ht1_inner.sh', tooling / 'ht1_inner.sh')
        store = Store(work)
        expected = f'{store.root}/graph|{store.runtime}/run|vfs|true'
        template = '{{.Store.GraphRoot}}|{{.Store.RunRoot}}|{{.Store.GraphDriverName}}|{{.Host.Security.Rootless}}'
        if store.require('info', '--format', template).strip() != expected:
            raise SystemExit('podman did not select the expected private rootless store')
        if store.require('ps', '--all', '--quiet').strip() or store.require('images', '--quiet').strip():
            raise SystemExit('private store is not empty')
        t = time.monotonic()
        store.require('pull', '--quiet', PYTHON_IMAGE, timeout=PULL_TIMEOUT)
        timing['pull_s'] = round(time.monotonic() - t, 2)
        command = ['run', '--rm', '--pull=never', f'--name={CONTAINER}', '--user=1000:1000',
                   '--pid=private', '--ipc=private', '--uts=private', '--cgroupns=private',
                   '--cap-drop=all', '--security-opt=no-new-privileges', '--log-driver=none',
                   '--no-healthcheck', '--image-volume=ignore', '--read-only', '--read-only-tmpfs=false',
                   '--ulimit=core=0:0', '--entrypoint=/bin/sh',
                   '--network=none', '--cpus=2', '--pids-limit=256', '--memory=2g',
                   '--userns=keep-id:uid=1000,gid=1000',
                   '--passwd-entry=measure:*:$UID:$GID:measure:/home/measure:/bin/sh',
                   '--tmpfs=/home/measure:rw,nosuid,nodev,noexec,size=128m,mode=0700,U',
                   '--tmpfs=/src:rw,exec,nosuid,nodev,size=256m,mode=0700,U',
                   '--tmpfs=/measure:rw,exec,nosuid,nodev,size=512m,mode=1777',
                   '--tmpfs=/tmp:rw,nosuid,nodev,size=256m,mode=1777',
                   '--tmpfs=/dev/shm:rw,nosuid,nodev,noexec,size=64m,mode=1777',
                   '--env=COVERAGE_RCFILE=/inputs/coverage.ini', '--env=COVERAGE_FILE=/measure/.coverage',
                   '-v', f'{source}:/work:ro,Z', '-v', f'{tooling}:/inputs:ro,Z', '-w', '/work',
                   '--env=HOME=/measure/home', '--env=TMPDIR=/tmp',
                   PYTHON_IMAGE, '/inputs/ht1_inner.sh', args.arm]
        stop = threading.Event()
        watcher = threading.Thread(target=inspect_when_running, args=(store, inspected, stop), daemon=True)
        watcher.start()
        t = time.monotonic()
        code, stdout, stderr, problem = run_container(store, command, t + MEASURE_TIMEOUT)
        timing['container_wall_s'] = round(time.monotonic() - t, 2)
        stop.set()
        watcher.join(5)
        timing['container_rc'] = code
        if problem:
            timing['problems'].append('container_' + problem)
        parts = sections(stderr)
        timing.update(summarize(parts))
        (out / 'container_stderr.txt').write_bytes(stderr[-200_000:])
        if code:
            timing['problems'].append(f'container_exit_{code}')
        if not stdout.startswith(REPORT_HEADER):
            timing['problems'].append('missing_report_header')
        else:
            (out / 'coverage.xml').write_bytes(stdout[len(REPORT_HEADER):])
            timing['coverage_xml_bytes'] = len(stdout) - len(REPORT_HEADER)
            timing['coverage_xml_sha256'] = sha256(stdout[len(REPORT_HEADER):]).hexdigest()
            try:
                timing.update(validate_root_report(stdout, source, core_coverage, sonar_coverage))
            except Exception as error:
                timing['parse_report_ok'] = False
                timing['root_owner_ok'] = False
                timing['canonical_report_ok'] = False
                timing['problems'].append('validate_report_' + type(error).__name__)
    except BaseException as error:
        timing['problems'].append(type(error).__name__ + ': ' + str(error)[:300])
    finally:
        t_clean = time.monotonic()
        timing['cleanup'] = store.retire() if store else {'retired': True, 'cleanup_s': 0.0, 'note': 'no store created'}
        shutil.rmtree(work, ignore_errors=True)
        timing['work_removed'] = not work.exists()
        timing['cleanup_total_s'] = round(time.monotonic() - t_clean, 2)
    timing['inspect'] = inspected
    timing['total_wall_s'] = round(time.monotonic() - started, 2)
    host_setup_s = round(
        (timing.get('prepare_source_s') or 0.0)
        + (timing.get('wheel_download_s') or 0.0)
        + (timing.get('pull_s') or 0.0), 2
    )
    in_c_setup = timing.get('in_container_setup_s') or 0.0
    in_c_exec = timing.get('in_container_exec_s') or 0.0
    cleanup_s = timing.get('cleanup_total_s') or 0.0
    timing['breakdown'] = {
        'host_setup_s': host_setup_s,
        'in_container_setup_s': in_c_setup,
        'setup_total_s': round(host_setup_s + in_c_setup, 2),
        'execution_tests_xml_s': in_c_exec,
        'container_wall_s': timing.get('container_wall_s') or 0.0,
        'cleanup_s': cleanup_s,
        'end_to_end_wall_s': timing['total_wall_s'],
        'setup_runner_min': round((host_setup_s + in_c_setup) / 60.0, 2),
        'execution_runner_min': round(in_c_exec / 60.0, 2),
        'cleanup_runner_min': round(cleanup_s / 60.0, 2),
        'end_to_end_runner_min': round(timing['total_wall_s'] / 60.0, 2),
    }
    expected_tracer = spec['tracer']
    if timing.get('active_tracer') != expected_tracer:
        timing['problems'].append('tracer_mismatch')
    if timing.get('jobs_seen') != EXPECTED_JOBS or timing.get('jobs_nonzero'):
        timing['problems'].append('job_count_or_rc')
    if not timing['cleanup'].get('retired') or not timing['work_removed']:
        timing['problems'].append('cleanup_not_retired')
    timing['rc'] = 1 if timing['problems'] else 0
    (out / 'timing.json').write_text(json.dumps(timing, indent=1, sort_keys=True))
    log(json.dumps({key: timing.get(key) for key in ('arm', 'rc', 'problems', 'breakdown',
                                                      'jobs_seen', 'jobs_nonzero', 'tests_ran', 'tests_skipped',
                                                      'active_tracer', 'canonical_report_ok', 'root_owner_ok')}))
    return timing['rc']


if __name__ == '__main__':
    sys.exit(main())
