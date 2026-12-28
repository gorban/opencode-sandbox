#!/usr/bin/env python3
"""Run isolated updater phases, verifying each owned container is gone before proceeding.

Receipts and binary frames live only in a private host-trusted work directory. A
missing/invalid receipt or unverified cleanup retains that directory and fails closed.
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

MAX_FRAME = 512 * 1024 * 1024 + 4096
OWNER_LABEL = 'io.github.gorban.opencode-sandbox.update'
HEX64 = re.compile(r'[0-9a-f]{64}', re.ASCII)


def _trusted_dir(path):
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022:
        raise ValueError(f'unsafe helper directory: {path}')


def _load_seccomp_module():
    root = Path(__file__).resolve().parent
    providers = root / 'oc_providers'
    seccomp_file = providers / 'seccomp.py'
    _trusted_dir(root)
    _trusted_dir(providers)
    lst = seccomp_file.lstat()
    fd = os.open(seccomp_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        fst = os.fstat(fd)
    finally:
        os.close(fd)
    if (not stat.S_ISREG(fst.st_mode)
            or fst.st_uid not in (0, os.geteuid())
            or fst.st_nlink != 1
            or (fst.st_mode & 0o022)
            or (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino)):
        raise ValueError('unsafe seccomp helper source')
    spec = importlib.util.spec_from_file_location('_oc_seccomp', seccomp_file)
    if spec is None or spec.loader is None:
        raise ValueError('unavailable seccomp helper spec')
    mod = importlib.util.module_from_spec(spec)
    sys.modules['_oc_seccomp'] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop('_oc_seccomp', None)
        raise
    return mod


SECCOMP = _load_seccomp_module()


class UnsafeCleanup(Exception): pass


def check_output_limit(output, limit):
    if output is not None and os.fstat(output.fileno()).st_size > limit:
        raise ValueError('update output exceeds size limit')


def command(argv, *, stdin=None, stdout=None, stderr=None, timeout=30, parent=None, max_output=MAX_FRAME):
    proc = subprocess.Popen(argv, stdin=stdin if stdin is not None else subprocess.DEVNULL,
                            stdout=stdout if stdout is not None else subprocess.DEVNULL,
                            stderr=stderr if stderr is not None else subprocess.DEVNULL,
                            start_new_session=True, close_fds=True)
    start = time.monotonic()
    try:
        while proc.poll() is None:
            if parent is not None and os.getppid() != parent: raise InterruptedError('calling shell exited')
            if time.monotonic() - start > timeout: raise TimeoutError('host Podman command timed out')
            check_output_limit(stdout, max_output)
            time.sleep(.05)
        check_output_limit(stdout, max_output)
        return proc.returncode
    except BaseException:
        try: os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError: pass
        proc.wait(timeout=5)
        raise


def read_cid(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1 or st.st_size > 128:
            raise ValueError('unsafe container ID receipt')
        data = os.read(fd, 129).decode('ascii').strip()
        if not HEX64.fullmatch(data): raise ValueError('invalid container ID receipt')
        return data
    finally: os.close(fd)


def host_bytes(prefix, argv, directory, *, timeout=10, max_output=None):
    limit = SECCOMP.MAX_PROFILE_BYTES if max_output is None else max_output
    with tempfile.TemporaryFile(dir=directory) as out:
        rc = command([*prefix, *argv], stdout=out, timeout=timeout, max_output=limit)
        out.seek(0)
        return rc, out.read(limit)


def podman_text(prefix, args, directory, timeout=10):
    with tempfile.TemporaryFile(dir=directory) as out:
        rc = command([*prefix, 'podman', *args], stdout=out, timeout=timeout, max_output=4096)
        out.seek(0); return rc, out.read(4096).decode('utf-8', 'replace').strip()


def podman_inspect_json(prefix, cid, directory, timeout=10):
    try:
        rc, raw = host_bytes(
            prefix, ['podman', 'container', 'inspect', cid], directory,
            timeout=timeout, max_output=SECCOMP.MAX_PROFILE_BYTES,
        )
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise UnsafeCleanup(f'could not inspect updater container: {exc}') from exc
    if rc != 0:
        raise UnsafeCleanup('could not inspect updater container')
    try:
        parsed = json.loads(raw.decode('utf-8'))
    except ValueError as exc:
        raise UnsafeCleanup('invalid updater container inspection receipt') from exc
    if not isinstance(parsed, list) or len(parsed) != 1 or not isinstance(parsed[0], dict):
        raise UnsafeCleanup('unexpected updater container inspection receipt')
    return parsed[0]


def prepare_seccomp_profile(prefix, directory):
    rc, source_path = podman_text(prefix, ['info', '--format', '{{.Host.Security.SECCOMPProfilePath}}'], directory)
    if rc != 0 or not source_path.startswith('/'):
        raise RuntimeError('could not determine host default seccomp profile path')

    def read_default():
        if prefix:
            r_rc, raw = host_bytes(
                prefix, ['python3', '-IB', '-c', SECCOMP.HOST_READ_DEFAULT_PROFILE_PY, source_path],
                directory, max_output=SECCOMP.MAX_PROFILE_BYTES,
            )
            if r_rc != 0:
                raise RuntimeError('could not read host default seccomp profile')
            return raw
        return SECCOMP.read_checked_source_file(Path(source_path))

    def resolve_host(local_path):
        if prefix:
            r_rc, raw = host_bytes(
                prefix, ['python3', '-IB', '-c', 'import os, sys; print(os.path.realpath(sys.argv[1]))',
                         str(local_path)],
                directory, max_output=4096,
            )
            if r_rc != 0:
                raise RuntimeError('could not resolve host seccomp profile path')
            return raw.decode('utf-8').strip()
        return os.path.realpath(str(local_path))

    def read_host_identity(host_path):
        r_rc, raw = host_bytes(
            prefix, ['stat', '-c', '%d:%i:%u:%f:%h', '--', host_path], directory, max_output=256,
        )
        if r_rc != 0:
            raise RuntimeError('could not verify host seccomp profile identity')
        return raw.decode('ascii').strip()

    return SECCOMP.prepare_run_seccomp_profile(
        directory,
        read_host_default_profile=read_default,
        resolve_host_path=resolve_host,
        read_host_file_identity=(read_host_identity if prefix else None),
    )


def cleanup_container(prefix, cid, token, directory):
    try:
        rc, _ = podman_text(prefix, ['container', 'exists', cid], directory)
        if rc == 1: return
        if rc != 0: raise UnsafeCleanup('cannot determine whether updater container exists')
        fmt = '{{.Id}} {{index .Config.Labels "' + OWNER_LABEL + '"}}'
        rc, actual = podman_text(prefix, ['container', 'inspect', '--format', fmt, cid], directory)
        if rc != 0 or actual != f'{cid} {token}':
            raise UnsafeCleanup('updater container ID or ownership label could not be verified')
        rc, _ = podman_text(prefix, ['rm', '-f', cid], directory)
        if rc != 0: raise UnsafeCleanup('could not remove updater container')
        rc, _ = podman_text(prefix, ['container', 'exists', cid], directory)
        if rc != 1: raise UnsafeCleanup('could not verify updater container removal')
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise UnsafeCleanup(str(exc)) from exc


def _verify_created_phase(prefix, cid, token, name, level, directory, seccomp_profile):
    data = podman_inspect_json(prefix, cid, directory)
    cfg = data.get('Config')
    labels = cfg.get('Labels') if isinstance(cfg, dict) else None
    if data.get('Id') != cid or not isinstance(labels, dict) or labels.get(OWNER_LABEL) != token:
        raise UnsafeCleanup(f'{name}: container ID or ownership label mismatch')
    try:
        SECCOMP.verify_container_hardening(
            data, seccomp_profile, expected_selinux_level=(None if name == 'stage' else level),
        )
    except (OSError, SECCOMP.SeccompProfileError) as exc:
        raise RuntimeError(f'{name}: container hardening verification failed: {exc}') from exc


def phase(prefix, directory, token, name, options, image, level, memory, inp, out, timeout, parent, seccomp_profile):
    cidfile = directory / (name + '.cid')
    cid = None
    attempted = False
    try:
        label = [] if name == 'stage' else ['--security-opt', f'label=level:{level}']
        hardening = SECCOMP.container_hardening_args(seccomp_profile)
        # No log: the stage phase prints the whole new program, and Podman would copy it to the system journal.
        create = [*prefix, 'podman', 'create', '--cidfile', str(cidfile), '--label', f'{OWNER_LABEL}={token}',
                  '--log-driver=none', '-i', '--http-proxy=false', '--entrypoint', 'python3',
                  '--cap-drop=ALL', '--security-opt=no-new-privileges',
                  *label, *hardening, '--pids-limit=128', f'--memory={memory}',
                  *options, '--', image, '-IB', '/usr/local/bin/oc-opencode-update', name]
        attempted = True
        rc = command(create, timeout=30, parent=parent)
        try: cid = read_cid(cidfile)
        except (OSError, ValueError) as exc: raise UnsafeCleanup(f'{name}: missing or invalid ID receipt: {exc}') from exc
        if rc != 0: raise RuntimeError(f'{name}: container creation failed')
        _verify_created_phase(prefix, cid, token, name, level, directory, seccomp_profile)
        if inp is not None: inp.seek(0)
        rc = command([*prefix, 'podman', 'start', '-ai', cid], stdin=inp, stdout=out,
                     timeout=timeout, parent=parent)
        if rc != 0: raise RuntimeError(f'{name}: updater command failed ({rc})')
    finally:
        if attempted:
            # Finish exact-ID cleanup even if Ctrl-C or SIGTERM arrives during cleanup.
            previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
            try:
                if cid is None:
                    try: cid = read_cid(cidfile)
                    except (OSError, ValueError) as exc:
                        raise UnsafeCleanup(f'{name}: cannot prove which container was created: {exc}') from exc
                cleanup_container(prefix, cid, token, directory)
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)


def main():
    if len(sys.argv) < 8:
        raise ValueError('invalid updater supervisor arguments')
    state, level, volume, image, memory, version, expected_sha256 = sys.argv[1:8]
    prefix = sys.argv[8:]
    archive_sha256 = os.environ.get('OC_OPENCODE_ARCHIVE_SHA256', '')
    if prefix not in ([], ['distrobox-host-exec']): raise ValueError('invalid host command prefix')
    if not re.fullmatch(r's0:c\d+,c\d+', level, flags=re.ASCII): raise ValueError('invalid SELinux level')
    if not HEX64.fullmatch(expected_sha256):
        raise ValueError('invalid expected OpenCode SHA-256 digest')
    if archive_sha256 and not HEX64.fullmatch(archive_sha256):
        raise ValueError('invalid expected OpenCode archive SHA-256 digest')
    if (not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', volume)
            or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]*', image)):
        raise ValueError('invalid volume or image name')
    state_path = Path(state)
    if state_path.is_symlink() or not state_path.is_dir() or state_path.stat().st_uid != os.geteuid():
        raise ValueError('unsafe state directory')
    if any(state_path.glob('opencode-update.*')):
        raise UnsafeCleanup('prior updater receipts require inspection before retry')
    directory = Path(tempfile.mkdtemp(prefix='opencode-update.', dir=state_path))
    token = secrets.token_hex(16); parent = os.getppid(); safe = True
    try:
        seccomp_profile = prepare_seccomp_profile(prefix, directory)
        stage_opts = ['-e', f'OC_OPENCODE_VERSION={version}', '-e', f'OC_OPENCODE_SHA256={expected_sha256}']
        if archive_sha256:
            stage_opts += ['-e', f'OC_OPENCODE_ARCHIVE_SHA256={archive_sha256}']
        with tempfile.TemporaryFile(dir=directory) as snapshot, tempfile.TemporaryFile(dir=directory) as candidate:
            phase(prefix, directory, token, 'snapshot', ['--network=none', '-v', f'{volume}:/source:ro'],
                  image, level, memory, None, snapshot, 30, parent, seccomp_profile)
            phase(prefix, directory, token, 'stage', stage_opts,
                  image, level, memory, snapshot, candidate, 120, parent, seccomp_profile)
            # Stage and reader containers have both been verified gone before promotion begins.
            phase(prefix, directory, token, 'promote',
                  ['--network=none', '-e', f'OC_OPENCODE_SHA256={expected_sha256}', '-v', f'{volume}:/root'],
                  image, level, memory, candidate, None, 30, parent, seccomp_profile)
        print('OpenCode update check complete', file=sys.stderr)
    except UnsafeCleanup:
        safe = False
        raise
    finally:
        if safe:
            shutil.rmtree(directory)
        else:
            print(f'Updater cleanup uncertain; receipts retained at {directory}', file=sys.stderr)


def stop(_signum, _frame): raise InterruptedError('interrupted')


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, stop)
    try: main()
    except UnsafeCleanup as exc:
        print(f'error: {exc}', file=sys.stderr); sys.exit(2)
    except (OSError, ValueError, RuntimeError, KeyboardInterrupt) as exc:
        print(f'warning: OpenCode update failed; keeping the existing copy: {exc}', file=sys.stderr); sys.exit(1)
