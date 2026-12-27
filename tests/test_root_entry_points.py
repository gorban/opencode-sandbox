"""Exercise the host bootstrap scripts without launching providers or using host channels."""

import ast
from contextlib import redirect_stderr, redirect_stdout
import fcntl
import importlib.util
from io import BytesIO, StringIO
import os
from pathlib import Path
import re
import runpy
import shlex
import shutil
import signal
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from tests.fixtures.seccomp_profile import guard_real_accounts

setUpModule = guard_real_accounts


ROOT = Path(__file__).resolve().parents[1]
OPENAI = ROOT / 'oc-openai.py'
SESSION = ROOT / 'oc-openai-session.py'
ORCHESTRATE = ROOT / 'oc-orchestrate.py'


def script_globals(path):
    # run_path returns a copy of the script globals. The loaded functions keep the originals.
    return runpy.run_path(str(path))['main'].__globals__


def isolated_flags(**changes):
    return SimpleNamespace(**{'isolated': 1, 'dont_write_bytecode': 1, **changes})


_PYTHON_LITERALS = frozenset(('python3', '/usr/bin/python3', '/usr/local/bin/python3'))
_DIRECT_EXEC_SHEBANG_FILES = frozenset((
    'oc-bridge.py',
    'oc_claude/t2c_shim.py',
    'oc_google/native_browser.py',
    'oc_orchestrator/claude_fixture.py',
))
_CONTAINER_DIRECT_EXEC_FILES = (
    'oc_claude/t2c_shim.py',
)
_ALLOWED_PYTHON_WITHOUT_B = {
    ('oc_openai/managed/runtime.py', 'direct', ('-c', 'Name:PROBE_NATIVE')): (
        'inline stdlib readiness probe inside read-only relay container (no checkout mount)'
    ),
    ('oc_openai/managed/runtime.py', 'direct', ('-c', "import socket; assert socket.if_nameindex() == [(1, 'lo')]")): (
        'inline stdlib loopback-only probe inside read-only relay container (no checkout mount)'
    ),
    ('oc_openai/session_broker.py', 'direct', ('-c', 'Name:probe')): (
        'inline stdlib TCP readiness probe inside read-only relay container (no checkout mount)'
    ),
    ('oc_workflow/probe.py', 'direct', ('-I', '-m', 'pytest', '-q', '--maxfail=5')): (
        'workspace pytest run inside ephemeral container tmpfs (no host checkout mount)'
    ),
    ('oc_workflow/probe.py', 'entrypoint', ('-I', '-c', 'Name:probe_script')): (
        'inline read-only workspace probe inside ephemeral container (no host checkout mount)'
    ),
    ('oc_workflow/statechart_v2.py', 'entrypoint', ('-I', '-', '/in/cfg/manifest.json')): (
        'stdin helper script inside ephemeral merge container (no host checkout mount)'
    ),
    ('tools/ci/core_coverage.py', 'direct', ('-Im', 'venv', 'Call:str')): (
        'stdlib venv creation in disposable CI scratch directory'
    ),
}
_PY_CMD_RE = re.compile(r'(?:^|[\s(|;&`])(?:/usr/bin/|/usr/local/bin/)?python3\s+([^\n;|`&]+)')


def _has_no_bytecode_flag(tokens):
    return any(
        t == '-B' or (t.startswith('-') and not t.startswith('--') and 'B' in t[1:])
        for t in tokens
    )


def _leading_shell_flags(arg_text):
    flags = []
    for tok in arg_text.split()[:4]:
        if not tok.startswith('-') or tok == '--':
            break
        flags.append(tok)
        if tok in ('-c', '-m', '-'):
            break
    return flags


def _scan_shell_and_workflow_files(files):
    bad = []
    for sf in files:
        if not sf.is_file():
            continue
        for lineno, line in enumerate(sf.read_text(encoding='utf-8').splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith('#'):
                continue
            for match in _PY_CMD_RE.finditer(stripped):
                if not _has_no_bytecode_flag(_leading_shell_flags(match.group(1))):
                    bad.append(f'{sf.relative_to(ROOT)}:{lineno}: {stripped[:120]}')
    return bad


def _scan_direct_shebangs(prod_files):
    bad = []
    for py_file in prod_files:
        rel = str(py_file.relative_to(ROOT))
        first_line = py_file.read_text(encoding='utf-8').splitlines()[:1]
        if not first_line or not first_line[0].startswith('#!'):
            continue
        shebang = first_line[0]
        is_exec = bool(py_file.stat().st_mode & 0o111)
        if not (rel in _DIRECT_EXEC_SHEBANG_FILES or is_exec
                or '-S python3' in shebang or '/usr/bin/python3' in shebang):
            continue
        tokens = shlex.split(shebang[2:])
        py_idx = next((i for i, t in enumerate(tokens) if Path(t).name == 'python3'), None)
        if py_idx is None or not _has_no_bytecode_flag(tokens[py_idx + 1:]):
            bad.append(f'{rel}:1: {shebang}')
    return bad


def _is_python_value_node(val):
    if isinstance(val, ast.Constant) and isinstance(val.value, str):
        return val.value in _PYTHON_LITERALS
    return (
        isinstance(val, ast.Attribute)
        and val.attr == 'executable'
        and isinstance(val.value, ast.Name)
        and val.value.id == 'sys'
    )


def _collect_py_names(tree):
    names = {'python_bin'}
    assigns = [n for n in ast.walk(tree) if isinstance(n, ast.Assign)]
    for node in assigns:
        if _is_python_value_node(node.value):
            names.update(t.id for t in node.targets if isinstance(t, ast.Name))
    for node in assigns:
        if isinstance(node.value, ast.Name) and node.value.id in names:
            names.update(t.id for t in node.targets if isinstance(t, ast.Name))
    return names


def _leading_ast_flags(elts):
    flags = []
    for elem in elts[:5]:
        if not (isinstance(elem, ast.Constant) and isinstance(elem.value, str) and elem.value.startswith('-')):
            break
        flags.append(elem.value)
        if elem.value in ('-c', '-m', '-', '-Im'):
            break
    return flags


def _ast_arg_token(elem):
    if isinstance(elem, ast.Constant) and isinstance(elem.value, str):
        return elem.value
    if isinstance(elem, ast.Name):
        return f'Name:{elem.id}'
    if isinstance(elem, ast.Call) and isinstance(elem.func, ast.Name):
        return f'Call:{elem.func.id}'
    return type(elem).__name__


def _arg_shape(elts, flag_count):
    limit = max(flag_count + 1, 3) if flag_count else 2
    if flag_count >= 2 and elts[flag_count - 1].value == '-m':
        limit = max(limit, flag_count + 3)
    return tuple(_ast_arg_token(elem) for elem in elts[:limit])


def _check_entrypoint_launch(rel, elt, tail, seen_allowed):
    sep_idx = next(
        (i for i, elem in enumerate(tail) if isinstance(elem, ast.Constant) and elem.value == '--'),
        None,
    )
    cmd_start = (sep_idx + 2) if sep_idx is not None else 1
    if cmd_start >= len(tail):
        return None
    cmd_tail = tail[cmd_start:]
    flags = _leading_ast_flags(cmd_tail)
    if _has_no_bytecode_flag(flags):
        return None
    key = (rel, 'entrypoint', _arg_shape(cmd_tail, len(flags)))
    if key in _ALLOWED_PYTHON_WITHOUT_B:
        seen_allowed[key] = seen_allowed.get(key, 0) + 1
        return None
    return f'{rel}:{elt.lineno}: entrypoint shape={key[2]}'


def _check_direct_launch(rel, node, seq, idx, elt, seen_allowed):
    after = seq[idx + 1:]
    if not after:
        return None
    flags = _leading_ast_flags(after)
    first_after = after[0]
    prev = seq[idx - 1] if idx > 0 else None
    is_wrapped = isinstance(node, (ast.List, ast.Tuple)) and (
        idx == 0 or (isinstance(prev, ast.Constant) and prev.value in ('unshare', '--', 'exec'))
    )
    script_without_flags = not flags and (
        (isinstance(first_after, ast.Constant) and isinstance(first_after.value, str)
         and first_after.value.endswith('.py'))
        or (is_wrapped and isinstance(first_after, (ast.Call, ast.Name, ast.JoinedStr, ast.BinOp, ast.Subscript)))
    )
    if (not flags and not script_without_flags) or _has_no_bytecode_flag(flags):
        return None
    key = (rel, 'direct', _arg_shape(after, len(flags)))
    if key in _ALLOWED_PYTHON_WITHOUT_B:
        seen_allowed[key] = seen_allowed.get(key, 0) + 1
        return None
    return f'{rel}:{elt.lineno}: shape={key[2]}'


def _scan_ast_python_launches(py_file, seen_allowed):
    rel = str(py_file.relative_to(ROOT))
    tree = ast.parse(py_file.read_text(encoding='utf-8'), filename=str(py_file))
    py_names = _collect_py_names(tree)
    bad = []
    for node in ast.walk(tree):
        seq = node.elts if isinstance(node, (ast.List, ast.Tuple)) else (node.args if isinstance(node, ast.Call) else None)
        if not seq or len(seq) < 2:
            continue
        for idx, elt in enumerate(seq):
            if not (_is_python_value_node(elt) or (isinstance(elt, ast.Name) and elt.id in py_names)):
                continue
            prev = seq[idx - 1] if idx > 0 else None
            if isinstance(prev, ast.Constant) and prev.value == '--entrypoint':
                finding = _check_entrypoint_launch(rel, elt, seq[idx + 1:], seen_allowed)
            else:
                finding = _check_direct_launch(rel, node, seq, idx, elt, seen_allowed)
            if finding:
                bad.append(finding)
    return bad


class BootstrapFilesTest(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)

    def test_guard_requires_owner_type_permissions_and_one_link_on_files(self):
        source = self.root / 'source.py'
        source.touch(mode=0o600)
        for path, name in ((OPENAI, 'trusted_node'), (SESSION, '_trusted_node')):
            guard = script_globals(path)[name]
            guard(source)
            guard(self.root, directory=True)
            for candidate, directory, message in (
                (source, True, 'type'),
                (self.root, False, 'type'),
                (Mock(lstat=Mock(return_value=SimpleNamespace(
                    st_mode=stat.S_IFREG | 0o600, st_uid=os.geteuid() + 1,
                    st_nlink=1))), False, 'owner'),
            ):
                with self.subTest(script=path.name, reason=message, directory=directory):
                    with self.assertRaisesRegex(ValueError, 'unsafe'):
                        guard(candidate, directory=directory)
            with self.subTest(script=path.name, reason='permissions'):
                source.chmod(0o620)
                try:
                    with self.assertRaisesRegex(ValueError, 'unsafe'):
                        guard(source)
                finally:
                    source.chmod(0o600)
            with self.subTest(script=path.name, reason='link count'):
                second = self.root / 'second.py'
                second.hardlink_to(source)
                try:
                    with self.assertRaisesRegex(ValueError, 'unsafe'):
                        guard(source)
                finally:
                    second.unlink()

    def test_verification_visits_nested_source_and_managed_loader_refuses_other_files(self):
        nested = self.root / 'nested'
        nested.mkdir(mode=0o700)
        module = nested / 'module.py'
        module.touch(mode=0o600)
        cli = script_globals(OPENAI)['verify_package']
        session = script_globals(SESSION)['_verify_package']
        cli(self.root)
        session(self.root)
        module.chmod(0o666)
        for verify in (cli, session):
            with self.subTest(verify=verify.__name__), self.assertRaisesRegex(ValueError, 'unsafe'):
                verify(self.root)
        module.chmod(0o600)
        cached = nested / '__pycache__'
        cached.mkdir()
        for verify in (cli, session):
            with self.subTest(verify=verify.__name__), self.assertRaisesRegex(ValueError, 'cache directory'):
                verify(self.root)
        cached.rmdir()
        # A symlink named __pycache__ is refused as a non-source entry, never as an UnverifiedCacheError
        target_dir = self.root / 'real-dir'
        target_dir.mkdir(mode=0o700)
        (nested / '__pycache__').symlink_to(target_dir)
        for path, fn_name in ((OPENAI, 'verify_package'), (SESSION, '_verify_package')):
            ns = script_globals(path)
            with self.assertRaisesRegex(ValueError, 'non-source file') as raised:
                ns[fn_name](self.root)
            self.assertNotIsInstance(raised.exception, ns['UnverifiedCacheError'])
        (nested / '__pycache__').unlink()
        target_dir.rmdir()
        (nested / 'data.txt').touch()
        for verify in (cli, session):
            with self.subTest(verify=verify.__name__), self.assertRaisesRegex(ValueError, 'non-source file'):
                verify(self.root)
        (nested / 'data.txt').unlink()
        allowed_c = self.root / 'native_namespace.c'
        allowed_c.touch(mode=0o600)
        session(self.root, package_name='oc_claude')
        with self.assertRaisesRegex(ValueError, 'non-source file'):
            session(self.root, package_name='oc_openai')
        allowed_c.chmod(0o666)
        with self.assertRaisesRegex(ValueError, 'unsafe'):
            session(self.root, package_name='oc_claude')
        allowed_c.unlink()
        conf = self.root / 'conformance'
        conf.mkdir(mode=0o700)
        vectors = conf / 'rule4_vectors.json'
        vectors.touch(mode=0o600)
        session(self.root, package_name='oc_egress')
        with self.assertRaisesRegex(ValueError, 'non-source file'):
            session(self.root, package_name='oc_claude')

    def test_cache_refusal_messages_are_clear_quoted_and_reject_unsafe_paths(self):
        with TemporaryDirectory(prefix='oc cache dir ') as td:
            spaced = Path(td) / 'oc_providers' / '__pycache__'
            spaced.mkdir(parents=True, mode=0o700)
            for script_path, prefix, fn_name, call_args in (
                (OPENAI, 'oc-sandbox openai', '_cache_refusal_message', None),
                (SESSION, 'oc-sandbox', '_format_cache_refusal', None),
            ):
                ns = script_globals(script_path)
                msg = ns[fn_name](spaced)
                self.assertIsNotNone(msg)
                self.assertIn(f'{prefix}: refusing to start', msg)
                self.assertIn(f'rm -r -- {shlex.quote(str(spaced))}', msg)
                self.assertNotIn('rm -rf', msg)
                for bad in (
                    Path('relative/__pycache__'),
                    Path(f'{td}/not-cache'),
                    Path(f'{td}/../__pycache__'),
                    Path(f'{td}/bad\x1bname/__pycache__'),
                    Path(f'{td}/bad\x9bname/__pycache__'),
                ):
                    self.assertIsNone(ns[fn_name](bad))

            # main() in oc-openai.py prints the clear 3-line refusal (and fallback on bad path) without deleting
            openai_ns = script_globals(OPENAI)
            err = StringIO()
            openai_ns.update(
                sys=SimpleNamespace(argv=[str(OPENAI), 'status'], stdin=StringIO(), stdout=StringIO(), stderr=err),
                load_cli=Mock(side_effect=openai_ns['UnverifiedCacheError'](spaced)),
            )
            self.assertEqual(openai_ns['main'](), 1)
            self.assertIn(f'rm -r -- {shlex.quote(str(spaced))}', err.getvalue())
            self.assertTrue(spaced.is_dir())

            err_fb = StringIO()
            openai_ns.update(
                sys=SimpleNamespace(argv=[str(OPENAI), 'status'], stdin=StringIO(), stdout=StringIO(), stderr=err_fb),
                load_cli=Mock(side_effect=openai_ns['UnverifiedCacheError'](Path('/bad\x9b/__pycache__'))),
            )
            self.assertEqual(openai_ns['main'](), 1)
            self.assertIn('trusted workstation command unavailable', err_fb.getvalue())

            # main() in oc-openai-session.py prints the clear 3-line refusal (and fallback) without deleting
            sess_ns = script_globals(SESSION)
            err_s = StringIO()
            sess_ns.update(
                sys=SimpleNamespace(flags=isolated_flags(), argv=[str(SESSION), '--admission', 'distrobox'],
                                    stdin=StringIO(), stdout=StringIO(), stderr=err_s),
                _disable_core_dumps=Mock(),
                _admission_parent=Mock(return_value=1),
                _load_package=Mock(side_effect=sess_ns['UnverifiedCacheError'](spaced)),
            )
            self.assertEqual(sess_ns['main'](), 1)
            self.assertIn(f'rm -r -- {shlex.quote(str(spaced))}', err_s.getvalue())
            self.assertTrue(spaced.is_dir())

            err_sfb = StringIO()
            sess_ns.update(
                sys=SimpleNamespace(flags=isolated_flags(), argv=[str(SESSION), '--admission', 'distrobox'],
                                    stdin=StringIO(), stdout=StringIO(), stderr=err_sfb),
                _load_package=Mock(side_effect=sess_ns['UnverifiedCacheError'](Path('/bad\n/__pycache__'))),
            )
            self.assertEqual(sess_ns['main'](), 1)
            self.assertIn('trusted workstation supervisor unavailable', err_sfb.getvalue())

    def test_tools_oc_net_refuses_tools_pycache_and_runs_cleanly_under_IB(self):
        with TemporaryDirectory(prefix='oc-net-cache ') as td:
            checkout = Path(td)
            checkout.chmod(0o700)
            tools_dir = checkout / 'tools'
            tools_dir.mkdir(mode=0o700)
            for name in ('__init__.py', 'oc_net.py', 'host_tools.py'):
                src = ROOT / 'tools' / name
                if src.exists():
                    shutil.copy2(src, tools_dir / name)
            # Clean run under -IB imports tools.host_tools and creates zero __pycache__
            clean = subprocess.run(
                [sys.executable, '-IB', str(tools_dir / 'oc_net.py'), 'hostname', 'dev'],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(clean.returncode, 0, clean.stderr)
            self.assertEqual(clean.stdout.strip(), 'dev.oc-sandbox.internal')
            self.assertFalse((tools_dir / '__pycache__').exists())

            # Regular tools/__pycache__ dir -> clear 3-line stderr refusal, empty stdout, not deleted
            cache = tools_dir / '__pycache__'
            cache.mkdir(mode=0o700)
            refused = subprocess.run(
                [sys.executable, '-IB', str(tools_dir / 'oc_net.py'), '--help'],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(refused.returncode, 1)
            self.assertEqual(refused.stdout, '')
            self.assertIn(f'rm -r -- {shlex.quote(str(cache))}', refused.stderr)
            self.assertTrue(cache.is_dir())
            cache.rmdir()

            # Symlink tools/__pycache__ -> generic refusal with NO rm -r hint
            target = checkout / 'target'
            target.mkdir(mode=0o700)
            cache.symlink_to(target)
            sym_ref = subprocess.run(
                [sys.executable, '-IB', str(tools_dir / 'oc_net.py'), '--help'],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(sym_ref.returncode, 1)
            self.assertEqual(sym_ref.stdout, '')
            self.assertNotIn('rm -r', sym_ref.stderr)

    def test_all_checkout_python_launches_disable_bytecode_writing(self):
        # 1. Run the exact host-python-audit.py from tests/security.sh (which requires -IB) against oc-sandbox.
        sec_sh = (ROOT / 'tests' / 'security.sh').read_text(encoding='utf-8')
        start = sec_sh.index('cat > "$T/host-python-audit.py" <<\'PYCODE\'\n')
        start = sec_sh.index('\n', start) + 1
        end = sec_sh.index('\nPYCODE\n', start)
        audit_code = sec_sh[start:end]
        self.assertIn('ISOLATED = r"-IB"', audit_code)
        res = subprocess.run(
            [sys.executable, '-IB', '-c', audit_code, str(ROOT / 'oc-sandbox')],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

        # 2. Check systemd ExecStart/ExecStopPost, desktop-entry wrapper, workflows, and directly-started shebangs.
        dns_src = (ROOT / 'tools' / 'oc_dns.py').read_text(encoding='utf-8')
        self.assertNotRegex(dns_src, r'Exec(?:Start|StopPost)=\{PYTHON_BIN\} -I ')
        self.assertIn('ExecStart={PYTHON_BIN} -IB %h/.local/bin/oc-dns', dns_src)
        self.assertIn('ExecStart={PYTHON_BIN} -IB {helper_path} run', dns_src)
        self.assertIn('ExecStopPost={PYTHON_BIN} -IB {helper_path} cleanup', dns_src)

        bridge_src = (ROOT / 'oc-bridge.py').read_text(encoding='utf-8')
        self.assertNotIn('sys.executable, "-I",', bridge_src)
        self.assertIn('sys.executable, "-IB", os.path.realpath(__file__)', bridge_src)

        # Shell wrappers, desktop entry, and GitHub workflow Python lines must pass -B / -IB / -I -B.
        shell_and_workflow_files = [
            ROOT / 'tools' / 'desktop-entry' / 'oc-sandbox',
            *(sorted((ROOT / '.github' / 'workflows').glob('*.yml'))
              if (ROOT / '.github' / 'workflows').is_dir() else []),
            *(sorted((ROOT / 'tools' / 'dashboard').glob('*.yml.template*'))
              if (ROOT / 'tools' / 'dashboard').is_dir() else []),
        ]
        bad_shell = _scan_shell_and_workflow_files(shell_and_workflow_files)

        # 3. Walk ALL production Python files: check shebangs of directly-started files AND every
        #    list/tuple/call argument sequence launching Python (including wrapped commands such as
        #    podman unshare, pkexec, --entrypoint python3, and variable-referenced Python paths).
        prod_files = sorted({
            *ROOT.glob('oc-*.py'),
            *(p for p in (ROOT / 'oc_bridge_merge.py', ROOT / 'oc_controller.py') if p.is_file()),
            *(p for pkg in ('oc_claude', 'oc_egress', 'oc_google', 'oc_openai',
                            'oc_orchestrator', 'oc_providers', 'oc_remote', 'oc_workflow')
              if (ROOT / pkg).is_dir() for p in (ROOT / pkg).rglob('*.py')),
            *(p for p in (ROOT / 'tools').rglob('*.py') if 'tests' not in p.parts),
        })
        bad_shebangs = _scan_direct_shebangs(prod_files)
        seen_allowed = {}
        bad_launches = [hit for py_file in prod_files for hit in _scan_ast_python_launches(py_file, seen_allowed)]
        all_missing = [*bad_shell, *bad_shebangs, *bad_launches]
        self.assertEqual(all_missing, [], f'Python launches missing -B: {all_missing}')
        expected_counts = {key: 1 for key in _ALLOWED_PYTHON_WITHOUT_B}
        self.assertEqual(
            seen_allowed,
            expected_counts,
            f'Allowlist must match each listed start exactly once: seen={seen_allowed}',
        )

    def test_container_executed_scripts_use_absolute_interpreter_without_env_s(self):
        # Alpine oc-agent uses BusyBox /usr/bin/env, which rejects `-S`.
        for rel in _CONTAINER_DIRECT_EXEC_FILES:
            first_line = (ROOT / rel).read_text(encoding='utf-8').splitlines()[0]
            self.assertTrue(first_line.startswith('#!/'), f'{rel}:1 missing absolute shebang: {first_line!r}')
            tokens = shlex.split(first_line[2:])
            self.assertGreaterEqual(len(tokens), 2, f'{rel}:1 missing interpreter flags: {first_line!r}')
            self.assertEqual(tokens[0], '/usr/bin/python3', f'{rel}:1 must use /usr/bin/python3 directly: {first_line!r}')
            self.assertNotIn('-S', tokens, f'{rel}:1 must not use env -S: {first_line!r}')
            self.assertTrue(_has_no_bytecode_flag(tokens[1:]), f'{rel}:1 missing -B flag: {first_line!r}')
            self.assertTrue(
                any(tok.startswith('-') and not tok.startswith('--') and 'I' in tok[1:] for tok in tokens[1:]),
                f'{rel}:1 missing -I isolation flag: {first_line!r}',
            )
        # Host-only oc-bridge.py retains its env -S shebang.
        bridge_first = (ROOT / 'oc-bridge.py').read_text(encoding='utf-8').splitlines()[0]
        self.assertEqual(bridge_first, '#!/usr/bin/env -S python3 -IB')

    def test_loaders_install_only_a_module_with_a_usable_spec(self):
        name = 'scratch_package'
        package = self.root / name
        package.mkdir(mode=0o700)
        initializer = package / '__init__.py'
        initializer.write_text('answer = 42\n', encoding='ascii')
        initializer.chmod(0o600)
        for path in (OPENAI, SESSION):
            with self.subTest(script=path.name):
                namespace = script_globals(path)
                modules = {}
                namespace.update(__file__=str(self.root / path.name), sys=SimpleNamespace(modules=modules))
                with patch.object(sys, 'dont_write_bytecode', True):
                    loaded = namespace['_load_package'](name)
                self.assertIs(modules.pop(name), loaded)
                self.assertEqual(loaded.answer, 42)
                self.assertEqual(Path(loaded.__file__), initializer)
                for refused in (None, SimpleNamespace(loader=None)):
                    spec = Mock(return_value=refused)
                    namespace['importlib'] = SimpleNamespace(util=SimpleNamespace(spec_from_file_location=spec))
                    with self.assertRaisesRegex(ValueError, 'unavailable'):
                        namespace['_load_package'](name)
                    spec.assert_called_once_with(name, initializer, submodule_search_locations=[str(package)])
                    self.assertEqual(modules, {})


class OpenAIEntryPointTest(unittest.TestCase):
    def test_load_cli_requires_both_python_flags(self):
        namespace = script_globals(OPENAI)
        load_package = Mock()
        namespace['_load_package'] = load_package
        for flags in (isolated_flags(isolated=0), isolated_flags(dont_write_bytecode=0)):
            namespace['sys'] = SimpleNamespace(flags=flags)
            with self.assertRaisesRegex(ValueError, 'isolated Python'):
                namespace['load_cli']()
        load_package.assert_not_called()

    def test_load_cli_checks_optional_providers_before_openai(self):
        namespace = script_globals(OPENAI)
        load_package = Mock()
        package = ModuleType('oc_openai')
        package.cli = object()
        namespace.update(_load_package=load_package, sys=SimpleNamespace(flags=isolated_flags()))
        with TemporaryDirectory() as scratch, patch.dict(sys.modules, {'oc_openai': package}):
            namespace['__file__'] = str(Path(scratch) / OPENAI.name)
            providers = Path(scratch) / 'oc_providers'
            for kind, expected in (
                ('absent', [call('oc_orchestrator'), call('oc_openai')]),
                ('directory', [call('oc_providers'), call('oc_orchestrator'), call('oc_openai')]),
                ('dangling', [call('oc_providers'), call('oc_orchestrator'), call('oc_openai')]),
            ):
                with self.subTest(kind=kind):
                    if kind == 'directory':
                        providers.mkdir()
                    if kind == 'dangling':
                        providers.rmdir()
                        providers.symlink_to('missing')
                    load_package.reset_mock()
                    self.assertIs(namespace['load_cli'](), package.cli)
                    self.assertEqual(load_package.call_args_list, expected)

    def test_main_forwards_arguments_and_uses_the_original_streams(self):
        namespace = script_globals(OPENAI)
        streams = SimpleNamespace(argv=[str(OPENAI), '--host-mode', 'local', '--some-option'],
                                  stdin=StringIO(), stdout=StringIO(), stderr=StringIO())
        cli = SimpleNamespace(StreamTerminal=Mock(), run=Mock(return_value=17))
        namespace.update(sys=streams, load_cli=Mock(return_value=cli))
        self.assertEqual(namespace['main'](), 17)
        namespace['load_cli'].assert_called_once_with('local')
        cli.StreamTerminal.assert_called_once_with(streams.stdin, streams.stdout, streams.stderr)
        cli.run.assert_called_once_with(
            ['--some-option'], terminal=cli.StreamTerminal.return_value, host_mode='local',
        )

    def test_main_refuses_an_unknown_host_mode_before_loading_anything(self):
        for arguments in (['--host-mode'], ['--host-mode', 'remote'], ['--host-mode', '--some-option']):
            with self.subTest(arguments=arguments):
                namespace = script_globals(OPENAI)
                stderr = StringIO()
                namespace.update(sys=SimpleNamespace(argv=[str(OPENAI), *arguments], stderr=stderr), load_cli=Mock())
                self.assertEqual(namespace['main'](), 2)
                self.assertEqual(stderr.getvalue(), 'oc-sandbox openai: invalid workstation host mode.\n')
                namespace['load_cli'].assert_not_called()

    def test_script_entry_reports_a_refused_bootstrap(self):
        # With -IB, let only the OpenAI package probes fail. Without -I the flag check refuses first.
        original = importlib.util.spec_from_file_location

        def refuse_package(name, *args, **kwargs):
            if name in ('oc_providers', 'oc_openai'):
                raise ImportError('package unavailable')
            return original(name, *args, **kwargs)

        stderr = StringIO()
        with patch.object(sys, 'argv', [str(OPENAI)]), redirect_stderr(stderr), \
                patch.object(importlib.util, 'spec_from_file_location', side_effect=refuse_package), \
                self.assertRaises(SystemExit) as stopped:
            runpy.run_path(str(OPENAI), run_name='__main__')
        self.assertEqual(stopped.exception.code, 1)
        self.assertEqual(stderr.getvalue(), 'oc-sandbox openai: trusted workstation command unavailable.\n')


class SessionEntryPointTest(unittest.TestCase):
    def setUp(self):
        self.namespace = script_globals(SESSION)
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.process = self.root / 'proc'
        self.process.mkdir()

    def test_launcher_command_requires_the_owner_executable_and_direct_invocation(self):
        source = self.root / 'oc-sandbox'
        source.touch(mode=0o600)
        (self.process / 'cwd').symlink_to(self.root, target_is_directory=True)
        command = self.process / 'cmdline'
        samefile = Mock(return_value=True)
        uid = Mock(return_value=os.geteuid())
        self.namespace.update(__file__=str(self.root / SESSION.name),
                              os=SimpleNamespace(geteuid=uid, path=SimpleNamespace(samefile=samefile),
                                                 fsdecode=os.fsdecode))
        verify = self.namespace['_verify_launcher_command']
        valid_command = b'/usr/bin/bash\0-p\0oc-sandbox\0--argument\0'
        command.write_bytes(valid_command)
        self.assertIsNone(verify(self.process))
        samefile.assert_called_once_with(self.process / 'exe', '/usr/bin/bash')
        for raw, message in (
            (b'bash\0-p', 'invalid launcher command'),
            (b'bash\0-s\0oc-sandbox\0', 'invalid launcher command'),
            (b'bash\0-p\0\0', 'invalid launcher command'),
            (b'bash\0-p\0-x\0', 'invalid launcher command'),
            (b'bash\0-p\0missing\0', 'invalid launcher source'),
            (b'bash\0-p\0proc\0', 'invalid launcher source'),
        ):
            with self.subTest(command=raw):
                command.write_bytes(raw)
                with self.assertRaisesRegex(ValueError, message):
                    verify(self.process)
        command.write_bytes(valid_command)
        samefile.return_value = False
        with self.assertRaisesRegex(ValueError, 'invalid launcher parent'):
            verify(self.process)
        self.namespace['_trusted_node'] = Mock()
        uid.return_value = os.geteuid() + 1
        samefile.reset_mock()
        with self.assertRaisesRegex(ValueError, 'invalid launcher parent'):
            verify(self.process)
        samefile.assert_not_called()

    def test_pipe_inventory_uses_the_reported_mode_and_ignores_unavailable_entries(self):
        descriptors = self.process / 'fd'
        metadata = self.process / 'fdinfo'
        descriptors.mkdir()
        metadata.mkdir()
        (descriptors / '5').touch()
        (descriptors / '6').symlink_to('gone')
        os.mkfifo(descriptors / '7')
        os.mkfifo(descriptors / '8')
        (metadata / '7').write_text('pos:\t0\nflags:\t02000001\n', encoding='ascii')
        (metadata / '8').write_text('pos:\t0\n', encoding='ascii')
        info = (descriptors / '7').stat()
        self.assertEqual(list(self.namespace['_launcher_pipe_endpoints'](self.process)),
                         [(info.st_dev, info.st_ino, os.O_WRONLY)])

    def test_admission_checks_pipes_parent_ownership_and_parent_stability_before_changing_flags(self):
        parent = 101
        read_pipe = SimpleNamespace(st_mode=stat.S_IFIFO, st_dev=2, st_ino=3)
        write_pipe = SimpleNamespace(st_mode=stat.S_IFIFO, st_dev=2, st_ino=4)
        regular = SimpleNamespace(st_mode=stat.S_IFREG, st_dev=2, st_ino=5)
        correct_modes = [os.O_RDONLY, os.O_WRONLY]
        correct_endpoints = [(2, 3, os.O_WRONLY), (2, 4, os.O_RDONLY)]
        for label, pipes, modes, endpoints, parents, error in (
            ('valid', [read_pipe, write_pipe], correct_modes, correct_endpoints, [parent, parent], None),
            ('wrong type', [read_pipe, regular], correct_modes, correct_endpoints, [parent], 'invalid'),
            ('same pipe', [read_pipe, read_pipe], correct_modes, correct_endpoints, [parent], 'invalid'),
            ('wrong read mode', [read_pipe, write_pipe], [os.O_WRONLY], correct_endpoints, [parent], 'invalid'),
            ('wrong write mode', [read_pipe, write_pipe], [os.O_RDONLY, os.O_RDONLY],
             correct_endpoints, [parent], 'invalid'),
            ('missing endpoint', [read_pipe, write_pipe], correct_modes, correct_endpoints[:1],
             [parent], 'not owned'),
            ('changed parent', [read_pipe, write_pipe], correct_modes, correct_endpoints,
             [parent, parent + 1], 'not owned'),
        ):
            with self.subTest(label=label):
                inheritance = Mock()
                mocked_os = SimpleNamespace(getppid=Mock(side_effect=parents), fstat=Mock(side_effect=pipes),
                                            path=os.path, O_ACCMODE=os.O_ACCMODE,
                                            O_RDONLY=os.O_RDONLY, O_WRONLY=os.O_WRONLY,
                                            set_inheritable=inheritance)
                mocked_fcntl = SimpleNamespace(F_GETFL=fcntl.F_GETFL, fcntl=Mock(side_effect=modes))
                command = Mock()
                own_endpoints = Mock(return_value=endpoints)
                self.namespace.update(os=mocked_os, fcntl=mocked_fcntl, Path=Mock(return_value=self.process),
                                      _verify_launcher_command=command, _launcher_pipe_endpoints=own_endpoints)
                if error:
                    with self.assertRaisesRegex(ValueError, error):
                        self.namespace['_admission_parent']()
                    inheritance.assert_not_called()
                else:
                    self.assertEqual(self.namespace['_admission_parent'](), parent)
                    own_endpoints.assert_called_once_with(self.process)
                    self.assertEqual(mocked_fcntl.fcntl.call_args_list, [call(3, fcntl.F_GETFL), call(4, fcntl.F_GETFL)])
                    self.assertEqual(inheritance.call_args_list, [call(3, False), call(4, False)])
                command.assert_called_once_with(self.process)
                self.namespace['Path'].assert_called_once_with('/proc/101')
                self.assertEqual(mocked_os.fstat.call_args_list, [call(3), call(4)])

    def test_main_requires_flags_and_the_exact_admission_argument(self):
        parent = Mock()
        self.namespace['_admission_parent'] = parent
        for flags, argv in (
            (isolated_flags(isolated=0), ['--admission', 'distrobox']),
            (isolated_flags(dont_write_bytecode=0), ['--admission', 'distrobox']),
            (isolated_flags(), ['--other', 'local']),
            (isolated_flags(), ['--admission']),
            (isolated_flags(), ['--remote-session']),
            (isolated_flags(), ['--admission', 'unknown']),
            (isolated_flags(), ['--remote-session', 'podman']),
            (isolated_flags(), ['--admission', 'local', 'extra']),
            (isolated_flags(), ['--remote-session', 'distrobox', 'extra']),
        ):
            stderr = StringIO()
            self.namespace['sys'] = SimpleNamespace(flags=flags, argv=[str(SESSION), *argv], stderr=stderr)
            self.assertEqual(self.namespace['main'](), 2)
            self.assertIn('isolated workstation supervisor invocation required', stderr.getvalue())
        parent.assert_not_called()

    def test_main_passes_the_admitted_descriptors_parent_and_terminal_to_the_session(self):
        streams = SimpleNamespace(flags=isolated_flags(), argv=[str(SESSION), '--admission', 'local'],
                                  stdin=StringIO(), stdout=StringIO(), stderr=StringIO())
        package = ModuleType('oc_openai')
        cli = ModuleType('oc_openai.cli')
        cli.StreamTerminal = Mock()
        admission = ModuleType('oc_openai.session_admission')
        admission.AdmissionChannel = Mock()
        admission.run_admission_session = Mock(return_value=23)
        orch_pkg = ModuleType('oc_orchestrator')
        orch_runtime = ModuleType('oc_orchestrator.runtime')
        orch_runtime.configure_host_mode = Mock()
        load = Mock()
        parent = Mock(return_value=101)
        self.namespace.update(sys=streams, _admission_parent=parent, _load_package=load)
        modules = {
            'oc_openai': package,
            'oc_openai.cli': cli,
            'oc_openai.session_admission': admission,
            'oc_orchestrator': orch_pkg,
            'oc_orchestrator.runtime': orch_runtime,
        }
        with patch.dict(sys.modules, modules):
            self.assertEqual(self.namespace['main'](), 23)
            self.assertEqual(
                load.call_args_list,
                [call(name) for name in self.namespace['_ADMISSION_PACKAGES']],
            )
            orch_runtime.configure_host_mode.assert_called_once_with('local')
            cli.StreamTerminal.assert_called_once_with(streams.stdin, streams.stdout, streams.stderr)
            admission.AdmissionChannel.assert_called_once_with(3, 4, 101)
            admission.run_admission_session.assert_called_once_with(
                admission.AdmissionChannel.return_value, cli.StreamTerminal.return_value)
            load.reset_mock()
            orch_runtime.configure_host_mode.reset_mock()
            admission.run_admission_session.reset_mock()
            load.side_effect = [None, None, None, None, None, ValueError('bad claude package')]
            self.assertEqual(self.namespace['main'](), 1)
            self.assertIn('trusted workstation supervisor unavailable', streams.stderr.getvalue())
            orch_runtime.configure_host_mode.assert_not_called()
            admission.run_admission_session.assert_not_called()
            load.reset_mock(side_effect=True)
            parent.side_effect = ValueError('refused parent')
            self.assertEqual(self.namespace['main'](), 1)
            self.assertIn('trusted workstation supervisor unavailable', streams.stderr.getvalue())
            load.assert_not_called()
            orch_runtime.configure_host_mode.assert_not_called()
            admission.run_admission_session.assert_not_called()

    def test_isolated_admission_packages_load_default_session_adapters_and_match_allowlist(self):
        import json
        import subprocess
        import tempfile

        script = (
            "import importlib.util, json, sys\n"
            "from pathlib import Path\n"
            "session_path = Path(sys.argv[1])\n"
            "spec = importlib.util.spec_from_file_location('oc_openai_session_probe', session_path)\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(mod)\n"
            "for name in mod._ADMISSION_PACKAGES:\n"
            "    mod._load_package(name)\n"
            "from oc_providers.registry import default_session_adapters\n"
            "adapters = default_session_adapters(backend_factory=lambda: object())\n"
            "cli_entry = session_path.parent / 'oc_claude' / 'cli_entry.py'\n"
            "same_allowlist = True\n"
            "if cli_entry.exists():\n"
            "    from oc_claude import cli_entry as ce\n"
            "    same_allowlist = (mod._ALLOWED_NON_PY == ce._ALLOWED_NON_PY)\n"
            "print(json.dumps({'adapters': sorted(adapters), 'same_allowlist': same_allowlist}))\n"
        )
        with tempfile.TemporaryDirectory(prefix='oc-ib-neutral-') as neutral:
            res = subprocess.run(
                ['/usr/bin/python3', '-IB', '-c', script, str(SESSION)],
                cwd=neutral,
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        payload = json.loads(res.stdout)
        self.assertEqual(payload['adapters'], ['claude', 'google', 'openai'])
        self.assertTrue(payload['same_allowlist'])

    def test_main_refuses_when_core_dumps_cannot_be_disabled(self):
        import ctypes
        import resource

        for responses in ([-1], [0, 1]):
            with self.subTest(responses=responses):
                stderr = StringIO()
                parent = Mock()
                calls = []
                it = iter(responses)
                libc = SimpleNamespace(prctl=lambda *a: (calls.append(a), next(it))[1])
                self.namespace.update(
                    sys=SimpleNamespace(flags=isolated_flags(), argv=[str(SESSION), '--admission', 'distrobox'], stderr=stderr),
                    _admission_parent=parent,
                )
                with patch.object(resource, 'setrlimit') as setrlimit, \
                        patch.object(ctypes, 'CDLL', return_value=libc):
                    self.assertEqual(self.namespace['main'](), 1)
                setrlimit.assert_called_once_with(resource.RLIMIT_CORE, (0, 0))
                self.assertIn('could not disable core dumps', stderr.getvalue())
                parent.assert_not_called()

    def test_read_remote_intent_validates_size_and_json_object(self):
        rfd, wfd = os.pipe()
        os.write(wfd, b'{"action":"list","instance":"default"}\n')
        os.close(wfd)
        self.assertEqual(self.namespace['_read_remote_intent'](rfd), {'action': 'list', 'instance': 'default'})

        rfd, wfd = os.pipe()
        os.write(wfd, b'[]\n')
        os.close(wfd)
        with self.assertRaisesRegex(ValueError, 'JSON object'):
            self.namespace['_read_remote_intent'](rfd)

        rfd, wfd = os.pipe()
        os.write(wfd, b'{"a":1}')
        os.close(wfd)
        self.assertEqual(self.namespace['_read_remote_intent'](rfd), {'a': 1})

        oversized = BytesIO(b'x' * 70000)
        with patch.object(self.namespace['os'], 'fdopen', return_value=oversized):
            with self.assertRaisesRegex(ValueError, 'too large'):
                self.namespace['_read_remote_intent'](99)

    def test_main_remote_session_dispatches_and_handles_unavailable_bootstrap(self):
        streams = SimpleNamespace(
            flags=isolated_flags(),
            argv=[str(SESSION), '--remote-session', 'local'],
            stdin=StringIO(),
            stdout=StringIO(),
            stderr=StringIO(),
        )
        package = ModuleType('oc_openai')
        cli = ModuleType('oc_openai.cli')
        cli.StreamTerminal = Mock()
        orch_pkg = ModuleType('oc_orchestrator')
        orch_runtime = ModuleType('oc_orchestrator.runtime')
        orch_runtime.configure_host_mode = Mock()
        remote_pkg = ModuleType('oc_remote')
        remote_session = ModuleType('oc_remote.session')
        remote_session.run_remote_cli_intent = Mock(return_value=19)
        load = Mock()
        rparent = Mock(return_value=101)
        rintent = Mock(return_value={'action': 'preflight'})
        close_fd = Mock()
        self.namespace.update(
            sys=streams,
            _admission_parent=rparent,
            _read_remote_intent=rintent,
            _load_package=load,
        )
        modules = {
            'oc_openai': package,
            'oc_openai.cli': cli,
            'oc_orchestrator': orch_pkg,
            'oc_orchestrator.runtime': orch_runtime,
            'oc_remote': remote_pkg,
            'oc_remote.session': remote_session,
        }
        with (
            patch.dict(sys.modules, modules),
            patch.object(self.namespace['os'], 'close', close_fd),
            patch.object(signal, 'signal') as set_sig,
        ):
            self.assertEqual(self.namespace['main'](), 19)
            close_fd.assert_called_once_with(4)
            self.assertEqual(
                load.call_args_list,
                [call(name) for name in self.namespace['_REMOTE_PACKAGES']],
            )
            orch_runtime.configure_host_mode.assert_called_once_with('local')
            remote_session.run_remote_cli_intent.assert_called_once_with(
                {'action': 'preflight'},
                terminal=cli.StreamTerminal.return_value,
            )
            self.assertEqual(
                set_sig.call_args_list,
                [call(signal.SIGINT, signal.default_int_handler), call(signal.SIGQUIT, signal.SIG_DFL)],
            )
            load.reset_mock()
            orch_runtime.configure_host_mode.reset_mock()
            close_fd.reset_mock()
            remote_session.run_remote_cli_intent.reset_mock()
            load.side_effect = [None, None, None, None, None, ValueError('bad claude package')]
            self.assertEqual(self.namespace['main'](), 1)
            self.assertIn('trusted workstation supervisor unavailable', streams.stderr.getvalue())
            orch_runtime.configure_host_mode.assert_not_called()
            remote_session.run_remote_cli_intent.assert_not_called()
            load.reset_mock(side_effect=True)
            close_fd.reset_mock()
            rparent.side_effect = ValueError('bad remote parent')
            self.assertEqual(self.namespace['main'](), 1)
            self.assertIn('trusted workstation supervisor unavailable', streams.stderr.getvalue())
            close_fd.assert_not_called()
            load.assert_not_called()
            orch_runtime.configure_host_mode.assert_not_called()
            remote_session.run_remote_cli_intent.assert_not_called()

    def test_host_mode_reaches_google_native_service_for_both_modes_and_launches(self):
        import json
        import subprocess
        from oc_google import native_service
        from oc_orchestrator import runtime as orch_runtime

        launcher_src = (ROOT / 'oc-sandbox').read_text(encoding='utf-8')
        self.assertIn('/usr/bin/python3 -IB "$helper" --remote-session "$session_host"', launcher_src)
        self.assertIn('/usr/bin/python3 -IB "$helper" --admission "$session_host"', launcher_src)

        with TemporaryDirectory(prefix='oc-host-mode-') as td:
            root = Path(td)
            root.chmod(0o700)
            home = root / 'home'
            sb = home / 'opencode-sandbox'
            cfg = home / '.config' / 'oc-sandbox'
            cfg.mkdir(parents=True, mode=0o700)
            sb.mkdir(parents=True, mode=0o700)
            home.chmod(0o700)
            (cfg / 'providers.toml').write_text('', encoding='ascii')
            (cfg / 'providers.toml').chmod(0o600)
            checkout = root / 'repo'
            checkout.mkdir(mode=0o700)
            shutil.copy2(ROOT / 'oc-sandbox', checkout / 'oc-sandbox')
            (checkout / 'oc-sandbox').chmod(0o755)
            out_file = root / 'argv.json'
            admit_start = launcher_src.index('\nadmit_managed_session() {\n') + 1
            admit_end = launcher_src.index('\n}\n', admit_start) + 3
            admit_fn = launcher_src[admit_start:admit_end]
            admit_runner = root / 'run-admit.sh'
            admit_runner.write_text(
                '#!/usr/bin/bash -p\nset -euo pipefail\n'
                f'SCRIPT_DIR={shlex.quote(str(checkout))}\n'
                f'STATE={shlex.quote(str(home / ".local/share/oc-sandbox"))}\n'
                f'SB={shlex.quote(str(sb))}\n'
                f'CALLER_PHYSICAL={shlex.quote(str(root))}\n'
                'ILABEL=default CWD=construct CWD_ARG="" PROVIDER="" CLI_UI_MODE=default WT_REPO="" WT_BRANCH=""\n'
                'verify_openai_helper() { :; }\n'
                'retire_managed_supervisor() { :; }\n'
                'managed_pipe_is_current() { return 0; }\n'
                'expect_managed_phase() { IFS= read -r -t 5 -u "$MANAGED_READ_FD" _ || true; wait "$MANAGED_PID" || true; }\n'
                + admit_fn
                + '\nadmit_managed_session\n',
                encoding='utf-8',
            )
            admit_runner.chmod(0o755)
            (checkout / 'oc-openai-session.py').write_text(
                'import json, os, pathlib, sys\n'
                f'pathlib.Path({str(out_file)!r}).write_text(json.dumps(sys.argv[1:]), encoding="ascii")\n'
                'os.read(3, 65536)\n'
                'os.write(4, b"ADMITTED\\n" if sys.argv[1] == "--admission" else b"\\n")\n'
                'raise SystemExit(0)\n',
                encoding='ascii',
            )
            (checkout / 'oc-openai-session.py').chmod(0o600)

            for host_mode, env_extra in (('local', {}), ('distrobox', {'CONTAINER_ID': 'devbox'})):
                for launch_kind, cmd in (
                    ('--remote-session', [str(checkout / 'oc-sandbox'), '--remote', '--preflight']),
                    ('--admission', [str(admit_runner)]),
                ):
                    with self.subTest(host_mode=host_mode, launch_kind=launch_kind):
                        if out_file.exists():
                            out_file.unlink()
                        env = {'HOME': str(home), 'PATH': '/usr/bin:/bin', **env_extra}
                        subprocess.run(
                            cmd,
                            cwd=root,
                            env=env,
                            stdin=subprocess.DEVNULL,
                            capture_output=True,
                            text=True,
                            timeout=15,
                            check=False,
                        )
                        self.assertTrue(out_file.exists(), f'launcher did not invoke supervisor for {host_mode}/{launch_kind}')
                        passed_argv = json.loads(out_file.read_text(encoding='ascii'))
                        self.assertEqual(passed_argv, [launch_kind, host_mode])

                        # Drive real oc-openai-session.py main() with passed_argv up to oc_google.native_service._spawn().
                        prev_mode = orch_runtime._HOST_MODE
                        captured: dict[str, object] = {}

                        def _probe_spawn(*_args, **_kwargs):
                            ns = SimpleNamespace(argv=('/usr/bin/systemd-run', '--user'))
                            with patch.object(native_service.subprocess, 'Popen') as popen:
                                native_service._spawn(ns)
                                captured['argv'] = list(popen.call_args.args[0])
                                captured['dbus'] = popen.call_args.kwargs['env']['DBUS_SESSION_BUS_ADDRESS']
                            return 0

                        try:
                            orch_runtime.configure_host_mode('distrobox' if host_mode == 'local' else 'local')
                            sess_ns = script_globals(SESSION)
                            streams = SimpleNamespace(
                                flags=isolated_flags(),
                                argv=[str(SESSION), *passed_argv],
                                stdin=StringIO(),
                                stdout=StringIO(),
                                stderr=StringIO(),
                            )
                            cli_mod = ModuleType('oc_openai.cli')
                            cli_mod.StreamTerminal = Mock()
                            adm_mod = ModuleType('oc_openai.session_admission')
                            adm_mod.AdmissionChannel = Mock()
                            adm_mod.run_admission_session = Mock(side_effect=_probe_spawn)
                            rem_mod = ModuleType('oc_remote.session')
                            rem_mod.run_remote_cli_intent = Mock(side_effect=_probe_spawn)
                            sess_ns.update(
                                sys=streams,
                                _disable_core_dumps=Mock(),
                                _admission_parent=Mock(return_value=101),
                                _read_remote_intent=Mock(return_value={'action': 'launch'}),
                                _load_package=Mock(),
                            )
                            patched_mods = {
                                'oc_openai': ModuleType('oc_openai'),
                                'oc_openai.cli': cli_mod,
                                'oc_openai.session_admission': adm_mod,
                                'oc_remote': ModuleType('oc_remote'),
                                'oc_remote.session': rem_mod,
                                'oc_orchestrator': sys.modules['oc_orchestrator'],
                                'oc_orchestrator.runtime': orch_runtime,
                            }
                            with (
                                patch.dict(sys.modules, patched_mods),
                                patch.object(sess_ns['os'], 'close'),
                                patch.object(signal, 'signal'),
                            ):
                                self.assertEqual(sess_ns['main'](), 0)
                            self.assertEqual(orch_runtime._HOST_MODE, host_mode)
                            if host_mode == 'local':
                                self.assertEqual(captured['argv'][0], '/usr/bin/env')
                                self.assertNotIn('/run/host', str(captured['dbus']))
                            else:
                                self.assertEqual(captured['argv'][0], '/usr/bin/host-spawn')
                        finally:
                            orch_runtime.configure_host_mode(prev_mode)

    def test_isolated_remote_packages_load_default_and_remote_adapters(self):
        import json
        import subprocess
        import tempfile

        script = (
            "import importlib.util, json, sys\n"
            "from pathlib import Path\n"
            "from unittest import mock\n"
            "session_path = Path(sys.argv[1])\n"
            "spec = importlib.util.spec_from_file_location('oc_openai_session_probe', session_path)\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(mod)\n"
            "for name in mod._REMOTE_PACKAGES:\n"
            "    mod._load_package(name)\n"
            "from oc_claude.t2c_session_adapter import ClaudeT2cSessionAdapter\n"
            "from oc_providers.registry import default_session_adapters\n"
            "from oc_remote import session as remote_session\n"
            "default_keys = sorted(default_session_adapters(backend_factory=lambda: object()))\n"
            "with mock.patch('oc_openai.live.make_backend', return_value=object()):\n"
            "    remote_adapters = remote_session._resolve_remote_adapters(None)\n"
            "claude_ad = remote_adapters['claude']\n"
            "print(json.dumps({\n"
            "    'default_keys': default_keys,\n"
            "    'remote_keys': sorted(remote_adapters),\n"
            "    'remote_claude_adapter': isinstance(claude_ad, ClaudeT2cSessionAdapter),\n"
            "    'remote_claude_placement': getattr(claude_ad, '_placement', None),\n"
            "}))\n"
        )
        with tempfile.TemporaryDirectory(prefix='oc-ib-remote-neutral-') as neutral:
            res = subprocess.run(
                ['/usr/bin/python3', '-IB', '-c', script, str(SESSION)],
                cwd=neutral,
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        payload = json.loads(res.stdout)
        self.assertEqual(payload['default_keys'], ['claude', 'google', 'openai'])
        self.assertEqual(payload['remote_keys'], ['claude', 'google', 'openai'])
        self.assertTrue(payload['remote_claude_adapter'])
        self.assertEqual(payload['remote_claude_placement'], 'remote')

    def test_script_entry_refuses_an_unqualified_invocation(self):
        stderr = StringIO()
        with patch.object(sys, 'argv', [str(SESSION)]), redirect_stderr(stderr), \
                self.assertRaises(SystemExit) as stopped:
            runpy.run_path(str(SESSION), run_name='__main__')
        self.assertEqual(stopped.exception.code, 2)
        self.assertIn('isolated workstation supervisor invocation required', stderr.getvalue())


class ProofFailure(Exception):
    pass


class OwnerLost(Exception):
    pass


class OrchestrateEntryPointTest(unittest.TestCase):
    def setUp(self):
        package = ModuleType('oc_orchestrator')
        owner = ModuleType('oc_orchestrator.owner')
        owner.OwnerLost = OwnerLost
        owner.accept_launch = Mock()
        owner.supervise = Mock()
        runtime = ModuleType('oc_orchestrator.runtime')
        runtime.Failure = ProofFailure
        runtime.run_proof = Mock()
        claude = ModuleType('oc_orchestrator.claude')
        claude.run_proof = Mock()
        self.modules = {module.__name__: module for module in (package, owner, runtime, claude)}
        with patch.object(sys, 'path', list(sys.path)), patch.dict(sys.modules, self.modules):
            self.namespace = script_globals(ORCHESTRATE)
        self.stdout = StringIO()
        self.stdout.buffer = BytesIO()
        self.stderr = StringIO()
        self.streams = SimpleNamespace(argv=[str(ORCHESTRATE)], stdout=self.stdout, stderr=self.stderr)
        self.signals = Mock()
        self.namespace.update(sys=self.streams, signal=SimpleNamespace(signal=self.signals,
                              SIGTERM=signal.SIGTERM, SIGHUP=signal.SIGHUP))

    def test_check_sources_refuses_bad_types_ownership_and_permissions(self):
        names = ('__init__.py', 'capture.py', 'owner.py', 'protocol.py', 'relay.py', 'runtime.py',
                 'claude.py', 'claude_fixture.py', 'claude_launch.py', 'claude_protocol.py')
        provider_names = ('__init__.py', 'contracts.py', 'seccomp.py')
        with TemporaryDirectory() as scratch:
            source = Path(scratch) / ORCHESTRATE.name
            source.touch(mode=0o600)
            package = source.parent / 'oc_orchestrator'
            package.mkdir(mode=0o700)
            for name in names:
                (package / name).touch(mode=0o600)
            providers = source.parent / 'oc_providers'
            providers.mkdir(mode=0o700)
            for name in provider_names:
                (providers / name).touch(mode=0o600)
            self.namespace['SOURCE'] = source
            check = self.namespace['check_sources']
            self.assertIsNone(check())
            source.chmod(0o666)
            with self.assertRaisesRegex(ValueError, 'unsafe offline launcher source'):
                check()
            source.chmod(0o600)
            # Hardlinked source file is refused (st_nlink != 1)
            seccomp_src = providers / 'seccomp.py'
            alias = source.parent / 'seccomp-hardlink.py'
            alias.hardlink_to(seccomp_src)
            try:
                with self.assertRaisesRegex(ValueError, 'unsafe offline launcher source'):
                    check()
            finally:
                alias.unlink()
            lstat = Path.lstat

            def other_owner(path):
                if path == package / names[-1]:
                    return SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=os.geteuid() + 1, st_nlink=1)
                return lstat(path)

            with patch.object(Path, 'lstat', other_owner), self.assertRaisesRegex(ValueError, 'unsafe'):
                check()
            (package / names[-1]).unlink()
            (package / names[-1]).mkdir()
            with self.assertRaisesRegex(ValueError, 'unsafe offline launcher source'):
                check()

    def test_orchestrate_check_sources_covers_oc_providers_init_imports(self):
        init_src = (ROOT / 'oc_providers' / '__init__.py').read_text(encoding='utf-8')
        tree = ast.parse(init_src)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module:
                imported.add(f'{node.module}.py')
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name)
        orch_src = ORCHESTRATE.read_text(encoding='utf-8')
        self.assertIn('"seccomp.py"', orch_src)
        for mod_file in imported:
            self.assertIn(f'"{mod_file}"', orch_src)

    def test_import_stops_when_a_source_cannot_be_read(self):
        lstat = Path.lstat

        def unavailable(path):
            if path == ORCHESTRATE.parent / 'oc_orchestrator':
                raise PermissionError('unavailable package')
            return lstat(path)

        with patch.object(Path, 'lstat', unavailable), self.assertRaises(SystemExit) as stopped:
            runpy.run_path(str(ORCHESTRATE))
        self.assertEqual(stopped.exception.code, 'orchestrate: unavailable trusted launcher sources')

    def test_script_entry_refuses_live_operation_by_default(self):
        stderr = StringIO()
        with patch.object(sys, 'path', list(sys.path)), patch.dict(sys.modules, self.modules), \
                patch.object(sys, 'argv', [str(ORCHESTRATE)]), redirect_stderr(stderr), \
                self.assertRaises(SystemExit) as stopped:
            runpy.run_path(str(ORCHESTRATE), run_name='__main__')
        self.assertEqual(stopped.exception.code, 2)
        self.assertEqual(stderr.getvalue(), 'orchestrate: live_route_unqualified\n')
        self.namespace['supervise'].assert_not_called()

    def test_main_delegates_the_two_internal_owner_invocations(self):
        owner = Mock(return_value=7)
        self.namespace['run_owner'] = owner
        for args, expected in ((['_owner'], call()), (['_owner', 'claude'], call(provider='claude'))):
            with self.subTest(args=args):
                self.streams.argv = [str(ORCHESTRATE), *args]
                owner.reset_mock()
                self.assertEqual(self.namespace['main'](), 7)
                self.assertEqual(owner.call_args_list, [expected])
        self.signals.assert_not_called()

    def test_main_only_runs_the_default_proof_in_the_expected_placement(self):
        supervise = self.namespace['supervise']
        self.streams.argv = [str(ORCHESTRATE), 'elsewhere', '--synthetic-check']
        self.assertEqual(self.namespace['main'](), 1)
        self.assertIn('requires the qualified devbox placement', self.stderr.getvalue())
        supervise.assert_not_called()
        self.signals.assert_not_called()
        self.streams.argv = [str(ORCHESTRATE), 'distrobox', '--synthetic-check']
        for result in (5, 0):
            with self.subTest(result=result):
                self.signals.reset_mock()
                supervise.reset_mock()
                supervise.return_value = result
                with redirect_stdout(self.stdout):
                    self.assertEqual(self.namespace['main'](), result)
                self.assertEqual(self.signals.call_args_list,
                                 [call(signal.SIGTERM, self.namespace['interrupt']),
                                  call(signal.SIGHUP, self.namespace['interrupt'])])
                supervise.assert_called_once_with(ORCHESTRATE.resolve())
        self.assertEqual(self.stdout.getvalue(), 'ok\n')

    def test_main_only_writes_the_claude_reply_on_success(self):
        supervise = self.namespace['supervise']
        self.streams.argv = [str(ORCHESTRATE), 'elsewhere', '--synthetic-check', '--provider', 'claude']
        for result, written in ((5, b''), (0, b'reply')):
            with self.subTest(result=result):
                supervise.reset_mock()
                supervise.return_value = (result, b'reply')
                self.assertEqual(self.namespace['main'](), result)
                supervise.assert_called_once_with(ORCHESTRATE.resolve(), 'claude', output=True)
                self.assertEqual(self.stdout.buffer.getvalue(), written)
        self.assertEqual(self.stdout.getvalue(), '')

    def test_main_reports_interruptions_and_local_proof_errors(self):
        self.streams.argv = [str(ORCHESTRATE), 'distrobox', '--synthetic-check']
        with self.assertRaises(KeyboardInterrupt):
            self.namespace['interrupt'](signal.SIGTERM, None)
        for failure, result, message in ((KeyboardInterrupt(), 130, 'interrupted'),
                                         (OSError('unavailable'), 1, 'local proof failed')):
            with self.subTest(failure=type(failure).__name__):
                self.namespace['supervise'].side_effect = failure
                self.assertEqual(self.namespace['main'](), result)
                self.assertTrue(self.stderr.getvalue().endswith(f'orchestrate: {message}\n'))
        self.assertEqual(self.stdout.getvalue(), '')

    def test_owner_keeps_the_lifeline_and_writes_only_a_checked_reply(self):
        run_proof = self.namespace['run_proof']
        run_claude_proof = self.namespace['run_claude_proof']
        lifeline = Mock()
        self.namespace['accept_launch'].return_value = lifeline
        run_claude_proof.return_value = 'reply'
        writer = Mock()
        self.namespace['os'] = SimpleNamespace(write=writer)
        ordering = Mock()
        ordering.attach_mock(run_claude_proof, 'proof')
        ordering.attach_mock(lifeline.check, 'check')
        ordering.attach_mock(writer, 'write')
        self.assertEqual(self.namespace['run_owner'](), 0)
        run_proof.assert_called_once_with(lifeline)
        self.assertEqual(ordering.mock_calls, [])
        self.assertEqual(self.namespace['run_owner'](provider='claude'), 0)
        self.assertEqual(ordering.mock_calls, [call.proof(lifeline), call.check(), call.write(1, b'reply\n')])
        for error, message in ((OwnerLost('owner lost'), 'owner lost'),
                               (ProofFailure('proof failed'), 'proof failed'),
                               (TypeError('bad reply'), 'local proof failed')):
            with self.subTest(error=type(error).__name__):
                lifeline.check.side_effect = error
                writer.reset_mock()
                self.assertEqual(self.namespace['run_owner'](provider='claude'), 1)
                self.assertTrue(self.stderr.getvalue().endswith(f'orchestrate: {message}\n'))
                writer.assert_not_called()
