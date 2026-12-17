"""AST-only Phase B compare verifier: closed 4-member arm ingestion, canonical XML parity, and transfer verdict."""

import argparse
import ast
from contextlib import suppress
import errno
from functools import partial
from hashlib import sha256
import importlib.machinery
import json
import os
from pathlib import Path
import re
import stat
import sys
import types


PREFLIGHT_CGROUP_SHA256 = '253aa3af26e9e3eb83ea8a5bf5cc6afbd7e9a6da305e9137a249e3206fb5fee4'
PREFLIGHT_CGROUP_MAX_BYTES = 1_048_576


def _load_sibling_preflight_cgroup():
    """Load exact co-located preflight_cgroup.py under python3 -IB without sys.path/CWD/PYTHONPATH."""
    self_path = Path(__file__).absolute()
    try:
        self_st = os.lstat(self_path)
    except OSError as exc:
        raise ImportError(f'Cannot lstat fanin.py entrypoint: {exc}') from exc
    if not stat.S_ISREG(self_st.st_mode) or self_st.st_uid != os.getuid():
        raise ImportError('fanin.py entrypoint must be a regular file owned by current user')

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
        raise ImportError(f'Cannot open fanin.py directory: {exc}') from exc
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
            sys.stderr.write('fanin_error: loader_failed\n')
        sys.exit(1)
    raise


MAX_RECEIPT = pcg.MAX_PHASE_B_RECEIPT_BYTES  # Explicitly amended 32,768 -> 65,536 B (A6 §1.2(3))
REPORT_LIMIT = pcg.REPORT_LIMIT  # 4,000,000 B
MAX_NS = pcg.MAX_NS
HEX64 = re.compile(r'[0-9a-f]{64}')
REQUIRED_TRANSFER_DIFFERENCES = pcg.REQUIRED_TRANSFER_DIFFERENCES


class Refused(RuntimeError):
    """A benchmark artifact or AST check failed fail-closed verification."""


def digest(data: bytes) -> str:
    return sha256(data).hexdigest()


def unique_fields(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise Refused(f'Duplicate JSON key: {k}')
        out[k] = v
    return out


def reject_non_finite(tok):
    raise Refused(f'Non-finite JSON constant: {tok}')


def read_regular_file(dir_fd: int, name: str, limit: int) -> bytes:
    """Open single-segment regular file with O_NOFOLLOW inside dir_fd, enforcing size bound BEFORE parse."""
    if '/' in name or '\\' in name or name in ('', '.', '..'):
        raise Refused(f'Path traversal rejected: {name}')
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0)
    fd = os.open(name, flags, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size <= 0 or st.st_size > limit:
            raise Refused(f'File {name} failed regular/nlink/size check (limit={limit})')
        buf = bytearray()
        while len(buf) < limit:
            part = os.read(fd, limit - len(buf))
            if not part:
                break
            buf.extend(part)
        if len(buf) != st.st_size:
            raise Refused(f'File {name} size changed or exceeded limit during read')
        return bytes(buf)
    finally:
        os.close(fd)


def _strip_docstring(body: list[ast.stmt]) -> list[ast.stmt]:
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        return body[1:]
    return body


def _is_attr_call(node: ast.AST, obj_name: str, attr_name: str) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == obj_name
        and node.func.attr == attr_name
    )


def _is_name_call(node: ast.AST, func_name: str) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == func_name
    )


def _raises_publish_error(stmts: list[ast.stmt]) -> bool:
    for stmt in stmts:
        if isinstance(stmt, ast.Raise) and stmt.exc is not None and _is_name_call(stmt.exc, 'PublishError'):
            return True
    return False


def _verify_podman_environment_ast(func: ast.FunctionDef):
    """Structural AST check for podman_environment: systemd cgroup manager, vfs pin, host-only verified D-Bus."""
    for node in ast.walk(func):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and 'cgroupfs' in node.value.lower():
            raise Refused('Candidate podman_environment must never reference cgroupfs')

    dbus_assigned = False
    conf_systemd = False
    storage_vfs = False
    returns_dbus_dict = False

    for stmt in _strip_docstring(func.body):
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and stmt.targets[0].id == 'dbus_address'
            and _is_name_call(stmt.value, 'verified_host_dbus_address')
            and len(stmt.value.args) == 0
        ):
            dbus_assigned = True
        elif isinstance(stmt, ast.Expr) and _is_attr_call(stmt.value, 'conf', 'write_text'):
            call = stmt.value
            if (
                call.args
                and isinstance(call.args[0], ast.Constant)
                and call.args[0].value == '[engine]\nlock_type="file"\ncgroup_manager="systemd"\n'
            ):
                conf_systemd = True
        elif isinstance(stmt, ast.Expr) and _is_attr_call(stmt.value, 'storage', 'write_text'):
            call = stmt.value
            if call.args and any(
                isinstance(n, ast.Constant) and isinstance(n.value, str) and '[storage]\ndriver="vfs"\ngraphroot=' in n.value
                for n in ast.walk(call.args[0])
            ):
                storage_vfs = True
        elif isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Dict):
            for k, v in zip(stmt.value.keys, stmt.value.values):
                if (
                    isinstance(k, ast.Constant)
                    and k.value == 'DBUS_SESSION_BUS_ADDRESS'
                    and isinstance(v, ast.Name)
                    and v.id == 'dbus_address'
                ):
                    returns_dbus_dict = True

    if not (dbus_assigned and conf_systemd and storage_vfs and returns_dbus_dict):
        raise Refused('Candidate podman_environment failed structural systemd/vfs/D-Bus AST verification')


def _verify_host_dbus_address_ast(func: ast.FunctionDef):
    """Structural AST check for verified_host_dbus_address: geteuid, owner_directory, lstat, S_ISLNK/S_ISSOCK raise."""
    has_geteuid = False
    has_owner_dir = False
    has_lstat = False
    has_socket_guard_raise = False
    has_unix_return = False

    for stmt in _strip_docstring(func.body):
        for node in ast.walk(stmt):
            if _is_attr_call(node, 'os', 'geteuid'):
                has_geteuid = True
            if _is_name_call(node, 'owner_directory'):
                has_owner_dir = True
            if _is_attr_call(node, 'os', 'lstat'):
                has_lstat = True
        if isinstance(stmt, ast.If) and _raises_publish_error(stmt.body):
            test_nodes = list(ast.walk(stmt.test))
            has_islnk = any(_is_attr_call(n, 'stat', 'S_ISLNK') for n in test_nodes)
            has_issock = any(_is_attr_call(n, 'stat', 'S_ISSOCK') for n in test_nodes)
            has_uid_cmp = any(
                isinstance(n, ast.Attribute) and n.attr == 'st_uid' for n in test_nodes
            )
            if has_islnk and has_issock and has_uid_cmp:
                has_socket_guard_raise = True
        if isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.JoinedStr):
            if stmt.value.values and isinstance(stmt.value.values[0], ast.Constant) and stmt.value.values[0].value == 'unix:path=':
                has_unix_return = True

    if not (has_geteuid and has_owner_dir and has_lstat and has_socket_guard_raise and has_unix_return):
        raise Refused('Candidate verified_host_dbus_address failed structural socket/owner AST verification')


def _verify_no_container_dbus_ast(func: ast.FunctionDef, helper_func: ast.FunctionDef):
    """Structural AST check for verify_no_container_dbus and _host_mount_exposes_dbus_path."""
    # Verify mount-ancestor helper checks posixpath.normpath and protected /run/user ancestors
    helper_has_normpath = False
    helper_paths = set()
    for node in ast.walk(helper_func):
        if _is_attr_call(node, 'posixpath', 'normpath'):
            helper_has_normpath = True
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            helper_paths.add(node.value)
    required_ancestors = {'/', '/run', '/run/user', '/var', '/var/run', '/var/run/user', '/run/user/'}
    if not helper_has_normpath or not required_ancestors.issubset(helper_paths):
        raise Refused('Candidate _host_mount_exposes_dbus_path missing ancestor-path normalization AST checks')

    guarded_dbus = False
    guarded_run_user = False
    guarded_env_host = False
    guarded_env_file = False
    guarded_mount_helper = False
    guarded_mount_flags = set()

    for stmt in _strip_docstring(func.body):
        if isinstance(stmt, ast.For):
            for inner in ast.walk(stmt):
                if isinstance(inner, ast.If) and _raises_publish_error(inner.body):
                    for node in ast.walk(inner.test):
                        if (
                            isinstance(node, ast.Compare)
                            and len(node.ops) == 1
                            and isinstance(node.ops[0], ast.In)
                            and isinstance(node.left, ast.Constant)
                        ):
                            if node.left.value == 'dbus':
                                guarded_dbus = True
                            elif node.left.value in ('/run/user', '/run/user/'):
                                guarded_run_user = True
                        if isinstance(node, ast.Constant) and isinstance(node.value, str):
                            if node.value == '--env-host':
                                guarded_env_host = True
                            elif node.value == '--env-file':
                                guarded_env_file = True
                        if _is_name_call(node, '_host_mount_exposes_dbus_path'):
                            guarded_mount_helper = True
                if isinstance(inner, ast.If):
                    for node in ast.walk(inner.test):
                        if isinstance(node, ast.Constant) and isinstance(node.value, str):
                            if node.value in ('-v', '--volume', '--volume=', '--mount', '--mount='):
                                guarded_mount_flags.add(node.value)

    if not (
        guarded_dbus
        and guarded_run_user
        and guarded_env_host
        and guarded_env_file
        and guarded_mount_helper
        and {'-v', '--volume', '--volume=', '--mount', '--mount='}.issubset(guarded_mount_flags)
    ):
        raise Refused(
            'Candidate verify_no_container_dbus missing effective AST guards for dbus, /run/user, '
            '--env-host, --env-file, or ancestor volume/mount sources'
        )


def _verify_store_ast(store_cls: ast.ClassDef):
    """Structural AST check for Store.verify (exact CgroupsVersion template + systemd v2 + controllers) and Store.run."""
    methods = {n.name: n for n in store_cls.body if isinstance(n, ast.FunctionDef)}
    if 'verify' not in methods or 'run' not in methods:
        raise Refused('Candidate Store missing verify or run method')

    # Store.verify
    verify_body = _strip_docstring(methods['verify'].body)
    has_expected_systemd_v2 = False
    template_literal = None
    has_bound_info_require = False
    has_parts_raise = False
    has_controllers_raise = False
    for stmt in verify_body:
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and stmt.targets[0].id == 'expected'
            and isinstance(stmt.value, ast.JoinedStr)
            and any(
                isinstance(v, ast.Constant) and isinstance(v.value, str) and '|vfs|true|systemd|v2' in v.value
                for v in stmt.value.values
            )
        ):
            has_expected_systemd_v2 = True
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and stmt.targets[0].id == 'template'
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        ):
            template_literal = stmt.value.value
        for node in ast.walk(stmt):
            if (
                _is_attr_call(node, 'self', 'require')
                and len(node.args) >= 3
                and isinstance(node.args[0], ast.Constant)
                and node.args[0].value == 'info'
                and isinstance(node.args[1], ast.Constant)
                and node.args[1].value == '--format'
            ):
                arg2 = node.args[2]
                if isinstance(arg2, ast.Name) and arg2.id == 'template' and template_literal == pcg.EFFECTIVE_SYSTEMD_INFO_TEMPLATE:
                    has_bound_info_require = True
                elif isinstance(arg2, ast.Constant) and arg2.value == pcg.EFFECTIVE_SYSTEMD_INFO_TEMPLATE:
                    has_bound_info_require = True
        if isinstance(stmt, ast.If) and _raises_publish_error(stmt.body):
            test_nodes = list(ast.walk(stmt.test))
            if any(isinstance(n, ast.Name) and n.id == 'expected' for n in test_nodes):
                has_parts_raise = True
            for n in test_nodes:
                if (
                    isinstance(n, ast.Call)
                    and isinstance(n.func, ast.Attribute)
                    and n.func.attr == 'issubset'
                    and isinstance(n.func.value, ast.Set)
                ):
                    elems = {
                        e.value for e in n.func.value.elts
                        if isinstance(e, ast.Constant) and isinstance(e.value, str)
                    }
                    if elems == {'cpu', 'memory', 'pids'}:
                        has_controllers_raise = True
    if not (has_expected_systemd_v2 and has_bound_info_require and has_parts_raise and has_controllers_raise):
        raise Refused(
            'Candidate Store.verify failed structural template (.Host.CgroupsVersion)/systemd/v2/controllers AST verification'
        )

    # Store.run: FIRST executable statement MUST be verify_no_container_dbus(args)
    run_body = _strip_docstring(methods['run'].body)
    if not run_body:
        raise Refused('Candidate Store.run body is empty')
    first_stmt = run_body[0]
    if not (
        isinstance(first_stmt, ast.Expr)
        and _is_name_call(first_stmt.value, 'verify_no_container_dbus')
        and len(first_stmt.value.args) == 1
        and isinstance(first_stmt.value.args[0], ast.Name)
        and first_stmt.value.args[0].id == 'args'
        and not first_stmt.value.keywords
    ):
        raise Refused('Candidate Store.run must call verify_no_container_dbus(args) as its first executable statement')


def _verify_measure_resources_ast(func: ast.FunctionDef, *, expected_serial_script_sha256: str = pcg.SNAPSHOT_SERIAL_TEST_SCRIPT_SHA256):
    """Structural AST check for candidate measure() root_resources mapping and unchanged dashboard test_script."""
    expected_map = {'--cpus=2': '--cpus=4', '--pids-limit=256': '--pids-limit=512', '--memory=2g': '--memory=4g'}
    found_resources = False
    found_script = False
    for stmt in _strip_docstring(func.body):
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and stmt.targets[0].id == 'root_resources'
        ):
            try:
                val = ast.literal_eval(stmt.value)
            except (ValueError, SyntaxError) as exc:
                raise Refused('Candidate root_resources is not a closed literal dict') from exc
            if val != expected_map:
                raise Refused('Candidate root_resources literal does not match closed 4-vCPU/4g/512-PID profile')
            found_resources = True
        elif (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and stmt.targets[0].id == 'test_script'
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        ):
            if digest(stmt.value.value.encode('utf-8')) != expected_serial_script_sha256:
                raise Refused('Candidate measure() test_script does not match pinned serial dashboard script')
            found_script = True
    if not found_resources:
        raise Refused('Candidate measure() missing closed root_resources literal mapping')
    if not found_script:
        raise Refused('Candidate measure() missing unchanged dashboard test_script literal')


def verify_candidate_sandbox_ast_only(
    candidate_path: Path,
    *,
    serial_sandbox_sha256: str,
    expected_candidate_sandbox_sha256: str = pcg.EXPECTED_CANDIDATE_SANDBOX_SHA256,
    expected_root_controller_sha256: str = pcg.EXPECTED_ROOT_CONTROLLER_SHA256,
    expected_root_bootstrap_sha256: str = pcg.EXPECTED_ROOT_BOOTSTRAP_SHA256,
) -> dict:
    """Verify candidate_sonar_sandbox.py strictly via ast.parse against independent pins (NEVER imports/executes)."""
    for label, expected in (
        ('serial_sandbox_sha256', serial_sandbox_sha256),
        ('expected_candidate_sandbox_sha256', expected_candidate_sandbox_sha256),
        ('expected_root_controller_sha256', expected_root_controller_sha256),
        ('expected_root_bootstrap_sha256', expected_root_bootstrap_sha256),
    ):
        if type(expected) is not str or not HEX64.fullmatch(expected):
            raise Refused(f'Invalid independent SHA-256 pin for {label}')

    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0)
    fd = os.open(candidate_path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not (0 < st.st_size <= 131_072):
            raise Refused('Candidate sandbox file failed regular/size bounds')
        raw = os.read(fd, 131_073)
        if len(raw) != st.st_size:
            raise Refused('Candidate sandbox file changed during read')
    finally:
        os.close(fd)

    cand_sha = digest(raw)
    if cand_sha == serial_sandbox_sha256:
        raise Refused('candidate_sandbox_sha256 must differ from serial_sandbox_sha256')
    if cand_sha != expected_candidate_sandbox_sha256:
        raise Refused('candidate_sandbox_sha256 does not match independently pinned reviewed candidate')

    tree = ast.parse(raw.decode('utf-8'))
    str_consts = {}
    literal_assigns = {}
    top_funcs = {}
    store_cls = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            target_id = node.targets[0].id
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                str_consts[target_id] = node.value.value
            else:
                literal_assigns[target_id] = node.value
        elif isinstance(node, ast.FunctionDef):
            top_funcs[node.name] = node
        elif isinstance(node, ast.ClassDef) and node.name == 'Store':
            store_cls = node

    for req in ('ROOT_BOOTSTRAP', 'ROOT_CONTROLLER', 'PYTHON', 'PYTHON_OWN'):
        if req not in str_consts:
            raise Refused(f'Candidate missing required string constant: {req}')
    if str_consts['PYTHON'] != pcg.SNAPSHOT_ROOT_IMAGE_REF or str_consts['PYTHON_OWN'] != pcg.SNAPSHOT_OWN_IMAGE_REF:
        raise Refused('Candidate PYTHON / PYTHON_OWN image pin mismatch')
    for lim_name, lim_expected in (('MEASURE_TIMEOUT', 1200), ('PULL_TIMEOUT', 600)):
        if lim_name not in literal_assigns:
            raise Refused(f'Candidate missing required constant: {lim_name}')
        try:
            lim_val = ast.literal_eval(literal_assigns[lim_name])
        except (ValueError, SyntaxError) as exc:
            raise Refused(f'Candidate {lim_name} is not a closed literal') from exc
        if lim_val != lim_expected:
            raise Refused(f'Candidate {lim_name} does not match expected bound {lim_expected}')

    rb_sha = digest(str_consts['ROOT_BOOTSTRAP'].encode('ascii'))
    rc_sha = digest(str_consts['ROOT_CONTROLLER'].encode('ascii'))
    if rc_sha != expected_root_controller_sha256:
        raise Refused('Candidate ROOT_CONTROLLER literal does not match independently pinned SHA-256')
    if rb_sha != expected_root_bootstrap_sha256:
        raise Refused('Candidate ROOT_BOOTSTRAP literal does not match independently pinned SHA-256')

    if 'ROOT_SERIAL_JOBS' not in literal_assigns:
        raise Refused('Candidate missing ROOT_SERIAL_JOBS literal')
    try:
        serial_jobs = ast.literal_eval(literal_assigns['ROOT_SERIAL_JOBS'])
    except (ValueError, SyntaxError) as exc:
        raise Refused('Candidate ROOT_SERIAL_JOBS is not a closed literal') from exc
    if serial_jobs != (('tests', 'tests', 'test_google_text_relay.py'),):
        raise Refused('Candidate ROOT_SERIAL_JOBS does not match closed serial lane pin')

    for req_fn in (
        'podman_environment',
        'verified_host_dbus_address',
        '_host_mount_exposes_dbus_path',
        'verify_no_container_dbus',
        'measure',
    ):
        if req_fn not in top_funcs:
            raise Refused(f'Candidate missing required function: {req_fn}')
    if store_cls is None:
        raise Refused('Candidate missing Store class')

    _verify_podman_environment_ast(top_funcs['podman_environment'])
    _verify_host_dbus_address_ast(top_funcs['verified_host_dbus_address'])
    _verify_no_container_dbus_ast(top_funcs['verify_no_container_dbus'], top_funcs['_host_mount_exposes_dbus_path'])
    _verify_store_ast(store_cls)
    _verify_measure_resources_ast(top_funcs['measure'])

    return {
        'candidate_sandbox_sha256': cand_sha,
        'root_bootstrap_sha256': rb_sha,
        'root_controller_sha256': rc_sha,
        'ast_systemd_dbus_verified': True,
    }


def preflight_arm_artifact_dir(arm_dir: Path, expected_arm: str) -> dict[str, bytes]:
    """Preflight closed 4-member arm artifact directory, regular/nlink/size caps, and read bounded raw bytes BEFORE parsing."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0)
    dir_fd = os.open(arm_dir, flags)
    try:
        entries = set()
        with os.scandir(dir_fd) as it:
            for entry in it:
                if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                    raise Refused(f'{expected_arm} artifact contains non-regular or symlink entry')
                entries.add(entry.name)
                if len(entries) > len(pcg.ARM_ARTIFACT_MEMBERS):
                    raise Refused(f'{expected_arm} artifact contains unexpected extra entries')
        if frozenset(entries) != pcg.ARM_ARTIFACT_MEMBERS:
            raise Refused(f'{expected_arm} artifact member roster mismatch')

        limits = {
            'receipt.json': MAX_RECEIPT,
            'root.xml': REPORT_LIMIT,
            'dashboard.xml': REPORT_LIMIT,
            'report.xml': REPORT_LIMIT,
        }
        raw_members = {}
        for name in ('receipt.json', 'root.xml', 'dashboard.xml', 'report.xml'):
            raw_members[name] = read_regular_file(dir_fd, name, limits[name])
        return raw_members
    finally:
        os.close(dir_fd)


def decode_preflighted_arm_payloads(raw_members: dict[str, bytes], expected_arm: str, expected_run: dict) -> tuple[dict, dict]:
    """Decode preflighted receipt.json and bind exact XML sizes/digests to the receipt manifest."""
    receipt = json.loads(
        raw_members['receipt.json'].decode('ascii'),
        object_pairs_hook=unique_fields,
        parse_constant=reject_non_finite,
    )
    try:
        pcg._assert_finite_json_tree(receipt)
    except ValueError as err:
        raise Refused(str(err)) from err
    if receipt.get('schema_version') != 'phase-b-arm-v1':
        raise Refused(f'{expected_arm} receipt schema_version mismatch')
    if receipt.get('arm') != expected_arm or receipt.get('passed') is not True or receipt.get('refusal_reason') is not None:
        raise Refused(f'{expected_arm} receipt did not pass or arm mismatch')
    hosted = receipt.get('hosted', {})
    for key, val in expected_run.items():
        if hosted.get(key) != val:
            raise Refused(f'{expected_arm} receipt hosted.{key} mismatch')
    if hosted.get('cpu_count') != 4 or hosted.get('sched_affinity_count') != 4:
        raise Refused(f'{expected_arm} runner is not verified 4-vCPU / 4-affinity')

    reports = {}
    for xml_name in ('root.xml', 'dashboard.xml', 'report.xml'):
        meta = receipt.get('reports', {}).get(xml_name, {})
        size = meta.get('size')
        sha = meta.get('sha256')
        if type(size) is not int or not (0 < size <= REPORT_LIMIT) or not (isinstance(sha, str) and HEX64.fullmatch(sha)):
            raise Refused(f'{expected_arm} invalid report manifest for {xml_name}')
        body = raw_members[xml_name]
        if len(body) != size or digest(body) != sha:
            raise Refused(f'{expected_arm} report {xml_name} bytes do not match receipt manifest')
        reports[xml_name] = body
    return receipt, reports


def load_arm_artifact_dir(arm_dir: Path, expected_arm: str, expected_run: dict) -> tuple[dict, dict]:
    """Preflight and decode a single closed 4-member arm artifact directory."""
    raw_members = preflight_arm_artifact_dir(arm_dir, expected_arm)
    return decode_preflighted_arm_payloads(raw_members, expected_arm, expected_run)


def verify_timing_bounds(arm_name: str, timings: dict) -> tuple[int, int, int]:
    required = (
        'root_pull_ns', 'root_measure_ns', 'root_only_ns',
        'own_pull_ns', 'own_measure_ns', 'dashboard_only_ns',
        'retire_ns', 'store_cleanup_ns', 'c3_ns', 'c1_ns', 'c2_ns',
        'arm_comparable_ns', 'full_job_elapsed_ns',
    )
    for key in required:
        val = timings.get(key)
        if type(val) is not int or not (0 <= val <= MAX_NS):
            raise Refused(f'{arm_name} invalid timing value for {key}')
    if timings['retire_ns'] != 0:
        raise Refused(f'{arm_name} expected retire_ns == 0 under retained two-image VFS profile')
    if arm_name == 'serial' and (timings['c1_ns'] != 0 or timings['c2_ns'] != 0):
        raise Refused('serial arm must not include C1/C2 control durations')
    root_only = timings['root_pull_ns'] + timings['root_measure_ns']
    dash_only = timings['own_pull_ns'] + timings['own_measure_ns']
    if timings['root_only_ns'] != root_only:
        raise Refused(f'{arm_name} root_only_ns does not equal root_pull_ns + root_measure_ns')
    if timings['dashboard_only_ns'] != dash_only:
        raise Refused(f'{arm_name} dashboard_only_ns does not equal own_pull_ns + own_measure_ns')
    expected_comp = root_only + dash_only + timings['store_cleanup_ns']
    if timings['arm_comparable_ns'] != expected_comp:
        raise Refused(f'{arm_name} arm_comparable_ns does not equal sum of comparable phases')
    total_recorded = expected_comp + timings['c3_ns'] + timings['c1_ns'] + timings['c2_ns']
    if total_recorded > timings['full_job_elapsed_ns']:
        raise Refused(f'{arm_name} recorded phase sum exceeds full_job_elapsed_ns')
    return expected_comp, root_only, dash_only


def compare_arms(
    *,
    serial_dir: Path,
    candidate_dir: Path,
    candidate_sandbox_path: Path,
    serial_sandbox_sha256: str,
    expected_run: dict,
    expected_candidate_sandbox_sha256: str = pcg.EXPECTED_CANDIDATE_SANDBOX_SHA256,
    expected_root_controller_sha256: str = pcg.EXPECTED_ROOT_CONTROLLER_SHA256,
    expected_root_bootstrap_sha256: str = pcg.EXPECTED_ROOT_BOOTSTRAP_SHA256,
    canonicalizer=None,
    expected_common_inputs: dict[str, str] | None = None,
) -> dict:
    """Compare serial vs candidate arm artifacts and emit separated parity/timing, VFS fit, and transfer verdicts."""
    if os.path.samefile(serial_dir, candidate_dir):
        raise Refused('Serial and candidate artifact directories must be distinct')

    ast_proof = verify_candidate_sandbox_ast_only(
        candidate_sandbox_path,
        serial_sandbox_sha256=serial_sandbox_sha256,
        expected_candidate_sandbox_sha256=expected_candidate_sandbox_sha256,
        expected_root_controller_sha256=expected_root_controller_sha256,
        expected_root_bootstrap_sha256=expected_root_bootstrap_sha256,
    )
    # Preflight BOTH complete arm rosters and regular/size caps BEFORE parsing ANY JSON or XML (Named S5)
    s_raw = preflight_arm_artifact_dir(serial_dir, 'serial')
    c_raw = preflight_arm_artifact_dir(candidate_dir, 'candidate')
    s_rec, s_xml = decode_preflighted_arm_payloads(s_raw, 'serial', expected_run)
    c_rec, c_xml = decode_preflighted_arm_payloads(c_raw, 'candidate', expected_run)

    derived_exp = getattr(canonicalizer, '_derived_expectations', {}) if canonicalizer is not None else {}
    resolved_common_inputs = (
        expected_common_inputs
        if expected_common_inputs is not None
        else derived_exp.get('common_inputs_manifest')
    )

    # Shared complete arm-receipt & cross-arm acceptance validation (same validator as external readback)
    try:
        s_comp, s_root, s_own = pcg.validate_arm_receipt_complete(
            'serial',
            s_rec,
            run_id=str(expected_run.get('run_id', '')),
            run_attempt=str(expected_run.get('run_attempt', '')),
            head_sha=str(expected_run.get('github_sha', '')),
            workflow_path=str(expected_run.get('workflow_path', '')),
            expected_workflow_sha256=str(expected_run.get('workflow_sha256', '')),
            expected_commit=pcg.SNAPSHOT_COMMIT,
            expected_tree=pcg.SNAPSHOT_TREE,
            expected_serial_sandbox_sha256=serial_sandbox_sha256,
            expected_candidate_sha256=ast_proof['candidate_sandbox_sha256'],
            expected_root_controller_sha256=ast_proof['root_controller_sha256'],
            expected_root_bootstrap_sha256=ast_proof['root_bootstrap_sha256'],
            expected_root_jobs_count=derived_exp.get('root_jobs_count'),
            expected_root_roster_sha256=derived_exp.get('root_roster_sha256'),
            expected_own_roster_sha256=derived_exp.get('own_roster_sha256'),
            expected_common_inputs=resolved_common_inputs,
            expected_root_workers=derived_exp.get('root_worker_basenames'),
            expected_role_full_cmdline_bytes=derived_exp.get('role_full_cmdline_bytes'),
            expected_serial_shell_prefix_bytes=derived_exp.get('serial_shell_prefix_bytes'),
        )
        c_comp, c_root, c_own = pcg.validate_arm_receipt_complete(
            'candidate',
            c_rec,
            run_id=str(expected_run.get('run_id', '')),
            run_attempt=str(expected_run.get('run_attempt', '')),
            head_sha=str(expected_run.get('github_sha', '')),
            workflow_path=str(expected_run.get('workflow_path', '')),
            expected_workflow_sha256=str(expected_run.get('workflow_sha256', '')),
            expected_commit=pcg.SNAPSHOT_COMMIT,
            expected_tree=pcg.SNAPSHOT_TREE,
            expected_serial_sandbox_sha256=serial_sandbox_sha256,
            expected_candidate_sha256=ast_proof['candidate_sandbox_sha256'],
            expected_root_controller_sha256=ast_proof['root_controller_sha256'],
            expected_root_bootstrap_sha256=ast_proof['root_bootstrap_sha256'],
            expected_root_jobs_count=derived_exp.get('root_jobs_count'),
            expected_root_roster_sha256=derived_exp.get('root_roster_sha256'),
            expected_own_roster_sha256=derived_exp.get('own_roster_sha256'),
            expected_common_inputs=resolved_common_inputs,
            expected_root_workers=derived_exp.get('root_worker_basenames'),
            expected_role_full_cmdline_bytes=derived_exp.get('role_full_cmdline_bytes'),
            expected_serial_shell_prefix_bytes=derived_exp.get('serial_shell_prefix_bytes'),
        )
        pcg.validate_cross_arm_coherence(s_rec, c_rec)
    except ValueError as val_err:
        raise Refused(str(val_err)) from val_err

    # Independent canonical XML reconstruction for BOTH arms (report.xml is unframed canonical XML)
    if canonicalizer is not None:
        try:
            s_canon = canonicalizer(s_xml)
            c_canon = canonicalizer(c_xml)
        except ValueError as canon_err:
            raise Refused(str(canon_err)) from canon_err
        if s_canon != c_canon or s_xml['report.xml'] != s_canon['report.xml'] or c_xml['report.xml'] != c_canon['report.xml']:
            raise Refused('Independent canonical XML reconstruction differs between arms')
    if s_xml['report.xml'] != c_xml['report.xml']:
        raise Refused('Canonical report.xml bytes differ between serial and candidate arms')

    return {
        'schema_version': 'phase-b-compare-v1',
        'hosted': {
            **expected_run,
            'image_os': s_rec['hosted']['image_os'],
            'image_version': s_rec['hosted']['image_version'],
            'cpu_count': 4,
            'sched_affinity_count': 4,
        },
        'serial_sandbox_sha256': s_rec['serial_sandbox_sha256'],
        **ast_proof,
        'canonical_report_sha256': digest(c_xml['report.xml']),
        'benchmark_parity_and_timing_verdict': {
            'passed': True,
            'canonical_xml_byte_identical': True,
            'signed_deltas_ns': {
                'arm_comparable_ns': c_comp - s_comp,
                'root_only_ns': c_root - s_root,
                'dashboard_only_ns': c_own - s_own,
            },
            'serial_arm_comparable_ns': s_comp,
            'candidate_arm_comparable_ns': c_comp,
            'serial_timings': dict(s_rec['timings']),
            'candidate_timings': dict(c_rec['timings']),
        },
        'two_image_vfs_fit_verdict': {
            'passed': True,
            'serial_checkpoints': len(s_rec['statvfs_checkpoints']),
            'candidate_checkpoints': len(c_rec['statvfs_checkpoints']),
        },
        'production_transfer_verdict': {
            'status': 'open_pending_root_transfer_disposition',
            'material_differences_carried': list(REQUIRED_TRANSFER_DIFFERENCES),
            'production_saving_attributed': False,
        },
        'current_qualified_production_saving_seconds': None,
    }


def build_production_canonicalizer(
    git_dir: Path,
    *,
    serial_sandbox_sha256: str = pcg.SNAPSHOT_SERIAL_SANDBOX_SHA256,
    verify_git_head: bool = True,
):
    """Authenticate --git commit/tree/cleanliness and complete 15-file tools/ci closure BEFORE importing."""
    try:
        canon_fn, derived = pcg.build_authenticated_canonicalizer(
            git_dir,
            expected_commit=pcg.SNAPSHOT_COMMIT,
            expected_tree=pcg.SNAPSHOT_TREE,
            expected_serial_sandbox_sha256=serial_sandbox_sha256,
            verify_git_head=verify_git_head,
        )
    except (OSError, ValueError) as exc:
        raise Refused(f'Pinned --git source/tooling authentication failed: {exc}') from exc

    def _wrapped(arm_xml: dict) -> dict:
        try:
            return canon_fn(arm_xml)
        except ValueError as err:
            raise Refused(str(err)) from err

    _wrapped._derived_expectations = derived
    return _wrapped


def write_compare_receipt_atomic(out_dir: Path, payload: dict) -> Path:
    """Write compare-receipt.json via checked looped write, readback hash check, and atomic rename."""
    raw = json.dumps(payload, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii') + b'\n'
    if len(raw) > MAX_RECEIPT:
        raise Refused(f'Compare receipt size {len(raw)} exceeds {MAX_RECEIPT}')
    out_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    tmp_path = out_dir / f'.tmp-compare-receipt.json-{os.getpid()}'
    target = out_dir / 'compare-receipt.json'
    expected_sha = digest(raw)
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0), 0o600)
    try:
        view = memoryview(raw)
        total = 0
        while total < len(view):
            written = os.write(fd, view[total:])
            if written <= 0:
                raise OSError(errno.EIO, 'Zero-byte write while writing compare receipt')
            total += written
        if os.fstat(fd).st_size != len(raw):
            raise OSError(errno.EIO, 'Written compare receipt size mismatch')
    except BaseException:
        os.close(fd)
        with suppress(OSError):
            os.unlink(tmp_path)
        raise
    else:
        os.close(fd)
    try:
        dir_fd = os.open(out_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0))
        try:
            readback = read_regular_file(dir_fd, tmp_path.name, MAX_RECEIPT)
        finally:
            os.close(dir_fd)
        if len(readback) != len(raw) or digest(readback) != expected_sha:
            raise OSError(errno.EIO, 'Compare receipt readback verification mismatch')
        os.replace(tmp_path, target)
    except BaseException:
        with suppress(OSError):
            os.unlink(tmp_path)
        raise
    return target


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--git', required=True, type=Path)
    parser.add_argument('--serial', required=True, type=Path)
    parser.add_argument('--candidate', required=True, type=Path)
    parser.add_argument('--candidate-sandbox', required=True, type=Path)
    parser.add_argument('--serial-sandbox-sha256', required=True, type=str)
    parser.add_argument('--expected-candidate-sha256', default=pcg.EXPECTED_CANDIDATE_SANDBOX_SHA256, type=str)
    parser.add_argument('--expected-root-controller-sha256', default=pcg.EXPECTED_ROOT_CONTROLLER_SHA256, type=str)
    parser.add_argument('--expected-root-bootstrap-sha256', default=pcg.EXPECTED_ROOT_BOOTSTRAP_SHA256, type=str)
    parser.add_argument('--workflow-sha256', required=True, type=str)
    parser.add_argument('--out', required=True, type=Path)
    try:
        args = parser.parse_args()
        expected_run = {
            'run_id': os.environ.get('GITHUB_RUN_ID', ''),
            'run_attempt': os.environ.get('GITHUB_RUN_ATTEMPT', ''),
            'github_sha': os.environ.get('GITHUB_SHA', ''),
            'workflow_path': pcg.PUBLIC_WORKFLOW_PATH,
            'workflow_sha256': args.workflow_sha256,
            'github_repository': pcg.PUBLIC_REPO,
            'github_event_name': 'push',
            'github_ref': pcg.PUBLIC_BRANCH_REF,
            'runner_environment': pcg.HOST_ENV,
        }
        result = compare_arms(
            serial_dir=args.serial,
            candidate_dir=args.candidate,
            candidate_sandbox_path=args.candidate_sandbox,
            serial_sandbox_sha256=args.serial_sandbox_sha256,
            expected_run=expected_run,
            expected_candidate_sandbox_sha256=args.expected_candidate_sha256,
            expected_root_controller_sha256=args.expected_root_controller_sha256,
            expected_root_bootstrap_sha256=args.expected_root_bootstrap_sha256,
            canonicalizer=build_production_canonicalizer(
                args.git,
                serial_sandbox_sha256=args.serial_sandbox_sha256,
                verify_git_head=True,
            ),
        )
        write_compare_receipt_atomic(args.out, result)
    except Refused:
        with suppress(OSError):
            sys.stderr.write('fanin_error: refused\n')
        sys.exit(1)
    except SystemExit:
        raise
    except BaseException:
        with suppress(OSError):
            sys.stderr.write('fanin_error: failed\n')
        sys.exit(1)


if __name__ == '__main__':
    main()
