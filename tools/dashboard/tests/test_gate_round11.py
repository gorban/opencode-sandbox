"""Regression tests for S4 round 11 (user decision: widen the TC-MISE watched set to the closure of tools/ci/toolchain.py).

`gate.TC_WATCHED_PATHS` is the five files tools/ci/toolchain.py, run.py, supervisor.py, mise.toml and mise.lock. A change to any of
them between base and head is a red TC-MISE that names the file. The staleness test below reads the REAL watched .py files as text with
`ast` (it imports nothing from tools/ci) and fails when one of them refers to a tools/ci file that is not in the set. It is a helper that
follows the forms listed here; the gate's own rule (any edit to a watched file, any path added under tools/ci/) is the backstop. It
collects: `import X`, `from X import`, `from . import X`, `from .X import`, at any depth (inside functions, `try`, `if`); the string
arguments of the import APIs; and every string literal that names a tools/ci path, a dotted tools.ci module or a sibling file. The forms
it lists but cannot classify fail (a non-literal argument to an import API, a star import, `import tools` by itself, a relative import
above the package, a file that does not parse or is missing).

Two narrow, named exemptions cover the data the real files hold (see EXEMPTIONS below)."""
import ast
import pathlib
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.test_gate_round10 import CI, judged, mise  # noqa: E402

FIVE = ('tools/ci/toolchain.py', 'tools/ci/run.py', 'tools/ci/supervisor.py', 'tools/ci/mise.toml', 'tools/ci/mise.lock')
NEW_FOUR = FIVE[1:]
CI_DIR = 'tools/ci'
DIRECTORY = 'the directory tools/ci'

# The names of the import APIs. A call must take only string literals; any other mention of one of these names (a variable that holds it,
# a string that spells it for a lookup by name) cannot be classified and fails.
IMPORT_APIS = ('import_module', '__import__', 'run_module', 'run_path', 'spec_from_file_location', 'find_spec', 'load_module',
               'SourceFileLoader', 'load_source')

# EXEMPTIONS. Both are exact, and both are counted: a second use, a different file, a different function or a different shape fails.
#  1. LINT_LISTS: run.py lists every tools/ci file by name in its module-level tuple PYTHON_FILES. The entries are data for a lint
#     scope check (a file that is not listed makes the quality run fail); they are never imported, run or read from there. The tuple is
#     found by name, must be assigned once at module level and must hold only string literals, and only its entries are exempt.
#  2. DIRECTORY_USES: the bare directory name 'tools/ci' (not a file) is used once in toolchain.py `validated_inputs`, where it is joined
#     with the two names ('mise.toml' through MANIFEST_NAME and 'mise.lock', both watched and judged as literals), and once in run.py
#     `validate_scope`, where it is one of the directories globbed for the lint scope check. Each is allowed exactly that many times.
EXEMPTIONS = {
    'LINT_LISTS': {'tools/ci/run.py': 'PYTHON_FILES'},
    'DIRECTORY_USES': {('tools/ci/toolchain.py', 'validated_inputs'): 1, ('tools/ci/run.py', 'validate_scope'): 1},
}

# A bare top-level import name that is not in the standard library may be a tools/ci module that does not exist yet (`import helper`), so
# it is judged as one. The standard library is told apart by `sys.stdlib_module_names` of the interpreter that runs the test; a name in
# it is not a tools/ci reference, unless a tools/ci file of that name exists. The list is the running interpreter's; a difference between
# interpreters can only miss a name whose file would have to be added under tools/ci/, which the gate's added-path rule reports.
STDLIB = frozenset(sys.stdlib_module_names)
MODULE_NAME_RE = re.compile(r'[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*')
# `from <one of these> import *` brings the import APIs in under their own names, out of sight of the call check.
API_MODULES = ('importlib', 'importlib.util', 'importlib.machinery', 'importlib.abc', 'runpy', 'builtins', 'imp', 'pkgutil')

PATH_RE = re.compile(r"tools/ci(?![A-Za-z0-9_-])(?:/([^\s/'\"]*))?")
DOTTED_RE = re.compile(r'tools\.ci(?![A-Za-z0-9_-])(?:\.([A-Za-z0-9_]+))?')


def dotted_targets(name, py, why):
    """tools/ci files named by a dotted module name (`tools.ci.run`) or a bare sibling module name (`run`)."""
    parts = name.split('.')
    if parts[0] == 'tools':
        if len(parts) == 1:
            return [('unclassified', why + ': the package tools by itself')]
        if parts[1] != 'ci':
            return []
        if len(parts) == 2:
            return [('unclassified', why + ': the package tools.ci by itself')]
        return [('path', 'tools/ci/%s.py' % parts[2], why)]
    if parts[0] in py:
        return [('path', 'tools/ci/%s.py' % parts[0], why)]
    if parts[0] not in STDLIB:
        return [('path', 'tools/ci/%s.py' % parts[0], why + ', a name outside the standard library judged as a possible tools/ci module')]
    return []


def import_targets(node, py):
    if isinstance(node, ast.Import):
        out = []
        for alias in node.names:
            out += dotted_targets(alias.name, py, 'import ' + alias.name)
        return out
    out, why = [], 'from %s import' % ('.' * node.level + (node.module or ''))
    if node.level >= 2:
        return [('unclassified', why + ': a relative import above the package')]
    if node.level == 1:
        names = [node.module.split('.')[0]] if node.module else [a.name for a in node.names]
        for name in names:
            if name == '*':
                out.append(('unclassified', why + ' *'))
            else:
                out.append(('path', 'tools/ci/%s.py' % name, why))
        return out
    base = node.module or ''
    for alias in node.names:
        if alias.name == '*':
            out += dotted_targets(base, py, why + ' *')
            if base in ('tools', 'tools.ci'):
                out.append(('unclassified', why + ' *'))
        elif base in ('tools', 'tools.ci'):
            out += dotted_targets(base + '.' + alias.name, py, why)
        else:
            out += dotted_targets(base, py, why)
    return out


def literal_targets(text, siblings, why):
    """tools/ci files and the directory named by one string literal."""
    out = []
    for match in PATH_RE.finditer(text):
        name = match.group(1)
        out.append(('directory', DIRECTORY, why) if not name else ('path', 'tools/ci/' + name, why))
    for match in DOTTED_RE.finditer(text):
        name = match.group(1)
        out.append(('directory', DIRECTORY, why) if not name else ('path', 'tools/ci/%s.py' % name, why))
    for name in siblings:
        if re.search(r'(?<![A-Za-z0-9_./-])' + re.escape(name) + r'(?![A-Za-z0-9_-])', text):
            out.append(('path', 'tools/ci/' + name, why))
    return out


def analyze_source(path, source, siblings):
    """([(lineno, kind, target, why, function)], info) for one watched .py file. kind: path, directory, unclassified."""
    py = {n[:-3] for n in siblings if n.endswith('.py')}
    info = {'lint_entries': 0, 'directory_uses': 0}
    found = []
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError) as exc:
        return [(0, 'unclassified', None, 'the file cannot be parsed (%s)' % type(exc).__name__, None)], info
    skip = set()
    lint = EXEMPTIONS['LINT_LISTS'].get(path)
    if lint:
        holders = [n for n in tree.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == lint for t in n.targets)]
        if len(holders) != 1:
            found.append((0, 'unclassified', None, 'the lint list %s is not assigned exactly once at module level' % lint, None))
        else:
            value = holders[0].value
            if isinstance(value, (ast.Tuple, ast.List)) and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in value.elts):
                skip = {id(e) for e in value.elts}
                info['lint_entries'] = len(value.elts)
            else:
                found.append((holders[0].lineno, 'unclassified', None, 'the lint list %s holds something other than string literals' % lint, None))
    api_names = set(IMPORT_APIS)       # the import APIs under their own names and under any `import ... as` name
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level == 0:
            for alias in node.names:
                if alias.name in IMPORT_APIS and alias.asname:
                    api_names.add(alias.asname)
                if alias.name == '*' and node.module in API_MODULES:
                    found.append((node.lineno, 'unclassified', None, 'from %s import *: the import APIs under names the test cannot follow' % node.module, None))
    callees = set()
    stack = [(tree, None)]
    while stack:
        node, func = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            func = node.name
        line = getattr(node, 'lineno', 0)
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            found += [(line,) + t[:1] + (t[1] if len(t) > 2 else None, t[-1], func) for t in import_targets(node, py)]
        elif isinstance(node, ast.Call):
            callees.add(id(node.func))
            callee = node.func.id if isinstance(node.func, ast.Name) else node.func.attr if isinstance(node.func, ast.Attribute) else None
            if callee in api_names:
                for arg in list(node.args) + [k.value for k in node.keywords]:
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        why = '%s(%r)' % (callee, arg.value)
                        modules = dotted_targets(arg.value, py, why) if MODULE_NAME_RE.fullmatch(arg.value) else []
                        found += [(line, t[0], t[1] if len(t) > 2 else None, t[-1], func) for t in modules + literal_targets(arg.value, siblings, why)]
                    else:
                        found.append((line, 'unclassified', None, '%s with an argument that is not a string literal' % callee, func))
        elif isinstance(node, ast.Name) and node.id in api_names and id(node) not in callees:
            found.append((line, 'unclassified', None, 'the import API name %s used other than as a call' % node.id, func))
        elif isinstance(node, ast.Attribute) and node.attr in api_names and id(node) not in callees:
            found.append((line, 'unclassified', None, 'the import API name %s used other than as a call' % node.attr, func))
        elif isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)) and id(node) not in skip:
            text = node.value if isinstance(node.value, str) else node.value.decode('latin-1')
            if text in IMPORT_APIS:
                found.append((line, 'unclassified', None, 'the import API name %r spelled as a string' % text, func))
            why = 'the string %r' % text[:60]
            found += [(line, t[0], t[1], t[2], func) for t in literal_targets(text, siblings, why)]
        for child in ast.iter_child_nodes(node):
            stack.append((child, func))
    return sorted(set(found), key=lambda t: (t[0], t[1], str(t[2]), t[3])), info


def covered(target, watched):
    return any(target == w or (w.endswith('/') and target.startswith(w)) for w in watched)


def staleness_problems(root, watched):
    """Problems for the watched .py files read from `root`. [] means the watched set holds everything they refer to."""
    root = pathlib.Path(root)
    problems, uses = [], {}
    ci_dir = root / CI_DIR
    siblings = sorted(p.name for p in ci_dir.iterdir() if p.is_file()) if ci_dir.is_dir() else []
    for entry in watched:
        if not (root / entry).is_file():
            problems.append('%s: a watched path that is not a file' % entry)
    for entry in watched:
        if not entry.endswith('.py') or not (root / entry).is_file():
            continue
        source = (root / entry).read_bytes().decode('utf-8', 'surrogateescape')
        refs, _info = analyze_source(entry, source, siblings)
        for line, kind, target, why, func in refs:
            where = '%s:%d' % (entry, line)
            if kind == 'unclassified':
                problems.append('%s: cannot classify: %s' % (where, why))
            elif kind == 'directory':
                key = (entry, func)
                uses[key] = uses.get(key, 0) + 1
                if uses[key] > EXEMPTIONS['DIRECTORY_USES'].get(key, 0):
                    problems.append('%s: names the directory tools/ci outside the exempt uses (%s)' % (where, why))
            elif not covered(target, watched):
                problems.append('%s: refers to %s (%s), which is not in TC_WATCHED_PATHS' % (where, target, why))
    return problems


def copy_of_real_files(destination):
    target = pathlib.Path(destination) / CI_DIR
    target.mkdir(parents=True)
    for path in (ROOT / CI_DIR).iterdir():
        if path.is_file():
            shutil.copyfile(path, target / path.name)
    return pathlib.Path(destination)


class TheRealFiles(unittest.TestCase):
    def test_the_set_is_exactly_the_five_files_and_the_constants_file_is_among_them(self):
        self.assertEqual(tuple(gate.TC_WATCHED_PATHS), FIVE)
        self.assertEqual(gate.TC_CONSTANTS_PATH, 'tools/ci/toolchain.py')
        self.assertTrue(all((ROOT / p).is_file() for p in gate.TC_WATCHED_PATHS))

    def test_no_watched_py_file_refers_to_a_tools_ci_file_outside_the_set(self):
        self.assertEqual(staleness_problems(ROOT, gate.TC_WATCHED_PATHS), [])

    def test_the_real_files_hold_the_references_the_set_was_built_from(self):
        """The analysis finds what the coordinator named, so a reader that finds nothing cannot pass the test above."""
        siblings = sorted(p.name for p in (ROOT / CI_DIR).iterdir() if p.is_file())
        found = {}
        for entry in FIVE[:3]:
            refs, info = analyze_source(entry, (ROOT / entry).read_text(encoding='utf-8'), siblings)
            found[entry] = ({t[2] for t in refs if t[1] == 'path'}, info)
        self.assertIn('tools/ci/run.py', found['tools/ci/toolchain.py'][0])
        self.assertIn('tools/ci/mise.toml', found['tools/ci/toolchain.py'][0])
        self.assertIn('tools/ci/mise.lock', found['tools/ci/toolchain.py'][0])
        self.assertIn('tools/ci/supervisor.py', found['tools/ci/run.py'][0])
        self.assertEqual(found['tools/ci/supervisor.py'][0] - set(FIVE), set())
        self.assertGreaterEqual(found['tools/ci/run.py'][1]['lint_entries'], 20)

    def test_a_list_missing_any_one_file_is_red_on_the_real_files(self):
        """Take any one needed file out of the real set and the real files name it."""
        for missing in ('tools/ci/run.py', 'tools/ci/supervisor.py', 'tools/ci/mise.toml', 'tools/ci/mise.lock'):
            with self.subTest(missing):
                watched = tuple(p for p in gate.TC_WATCHED_PATHS if p != missing)
                problems = staleness_problems(ROOT, watched)
                self.assertTrue(any(missing in p and 'not in TC_WATCHED_PATHS' in p for p in problems), problems)

    def test_the_exemptions_are_used_exactly_as_documented(self):
        siblings = sorted(p.name for p in (ROOT / CI_DIR).iterdir() if p.is_file())
        directory = {}
        for entry in FIVE[:3]:
            refs, _ = analyze_source(entry, (ROOT / entry).read_text(encoding='utf-8'), siblings)
            for line, kind, target, why, func in refs:
                if kind == 'directory':
                    directory[(entry, func)] = directory.get((entry, func), 0) + 1
        self.assertEqual(directory, EXEMPTIONS['DIRECTORY_USES'])

    def test_every_lint_list_entry_under_tools_ci_is_a_real_file(self):
        """Not part of the closure, but a list entry that names a file that is gone would be a stale list too."""
        tree = ast.parse((ROOT / 'tools/ci/run.py').read_text(encoding='utf-8'))
        holder = next(n for n in tree.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'PYTHON_FILES' for t in n.targets))
        entries = [e.value for e in holder.value.elts if e.value.startswith('tools/ci/')]
        self.assertTrue(entries)
        self.assertEqual([e for e in entries if not (ROOT / e).is_file()], [])


class PlantedReferences(unittest.TestCase):
    """A planted new reference in a copy of the real files turns the staleness test red, for each watched .py file."""
    FILES = ('tools/ci/toolchain.py', 'tools/ci/run.py', 'tools/ci/supervisor.py')
    PLANTS = {
        'import': ('\nimport sonar_http\n', 'tools/ci/sonar_http.py'),
        'import dotted': ('\nimport tools.ci.sonar_http\n', 'tools/ci/sonar_http.py'),
        'from bare': ('\nfrom sonar_cloud import x\n', 'tools/ci/sonar_cloud.py'),
        'from dotted': ('\nfrom tools.ci.core_coverage import y\n', 'tools/ci/core_coverage.py'),
        'from package import module': ('\nfrom tools.ci import sonar_exec\n', 'tools/ci/sonar_exec.py'),
        'from . import': ('\nfrom . import sonar_state\n', 'tools/ci/sonar_state.py'),
        'from .X import': ('\nfrom .sonar_publish import z\n', 'tools/ci/sonar_publish.py'),
        'in a function': ('\ndef planted():\n    import sonar_http\n', 'tools/ci/sonar_http.py'),
        'in a try': ('\ntry:\n    import sonar_sandbox\nexcept ImportError:\n    pass\n', 'tools/ci/sonar_sandbox.py'),
        'in an if': ('\nif __package__:\n    from . import sonar_checkout\n', 'tools/ci/sonar_checkout.py'),
        'import_module': ('\nimport importlib\nimportlib.import_module("sonar_http")\n', 'tools/ci/sonar_http.py'),
        'import_module dotted': ('\nimport importlib\nimportlib.import_module("tools.ci.sonar_cloud")\n', 'tools/ci/sonar_cloud.py'),
        'dunder import': ('\n__import__("sonar_state")\n', 'tools/ci/sonar_state.py'),
        'runpy path': ('\nimport runpy\nrunpy.run_path("tools/ci/sonar_exec.py")\n', 'tools/ci/sonar_exec.py'),
        'runpy module': ('\nimport runpy\nrunpy.run_module("sonar_publish")\n', 'tools/ci/sonar_publish.py'),
        'path string': ('\nPLANTED = "tools/ci/sonar_http.py"\n', 'tools/ci/sonar_http.py'),
        'sibling name string': ('\nPLANTED = "sonar_http.py"\n', 'tools/ci/sonar_http.py'),
        'sibling name in a sentence': ('\nPLANTED = "see sonar_state.py first"\n', 'tools/ci/sonar_state.py'),
        'dotted module string': ('\nPLANTED = "tools.ci.sonar_publish"\n', 'tools/ci/sonar_publish.py'),
        'glob string': ('\nPLANTED = "tools/ci/*.py"\n', 'tools/ci/*.py'),
        'bytes string': ('\nPLANTED = b"tools/ci/sonar_http.py"\n', 'tools/ci/sonar_http.py'),
        'f-string part': ('\nPLANTED = f"{1}tools/ci/sonar_http.py"\n', 'tools/ci/sonar_http.py'),
        # round 12 (re-review 9, F2): aliased import APIs, and bare names of modules that do not exist yet
        'aliased import_module, literal': ('\nfrom importlib import import_module as im\nim("sonar_http")\n', 'tools/ci/sonar_http.py'),
        'aliased module and attribute': ('\nimport importlib as il\nil.import_module("sonar_http")\n', 'tools/ci/sonar_http.py'),
        'aliased dunder import, literal': ('\nfrom builtins import __import__ as imp\nimp("sonar_state")\n', 'tools/ci/sonar_state.py'),
        'aliased run_path, literal': ('\nfrom runpy import run_path as rp\nrp("tools/ci/sonar_exec.py")\n', 'tools/ci/sonar_exec.py'),
        'aliased run_module, literal': ('\nfrom runpy import run_module as rm\nrm("sonar_publish")\n', 'tools/ci/sonar_publish.py'),
        'aliased runpy module': ('\nimport runpy as rn\nrn.run_module("sonar_cloud")\n', 'tools/ci/sonar_cloud.py'),
        'bare name that does not exist yet': ('\nimport helper\n', 'tools/ci/helper.py'),
        'bare name in a try': ('\ntry:\n    import helper\nexcept ImportError:\n    helper = None\n', 'tools/ci/helper.py'),
        'bare from-import that does not exist yet': ('\nfrom helper import thing\n', 'tools/ci/helper.py'),
        'bare dotted name that does not exist yet': ('\nimport helper.sub\n', 'tools/ci/helper.py'),
        'bare name in a function': ('\ndef planted():\n    import helper\n', 'tools/ci/helper.py'),
        'import_module of a name that does not exist yet': ('\nimport importlib\nimportlib.import_module("helper")\n', 'tools/ci/helper.py'),
        'aliased import_module of a name that does not exist yet': ('\nfrom importlib import import_module as im\nim("helper")\n', 'tools/ci/helper.py'),
    }
    UNCLASSIFIED = {
        'import_module of a variable': '\nimport importlib\nimportlib.import_module(NAME)\n',
        'dunder import of an expression': '\n__import__("sonar_" + "http")\n',
        'run_path of a variable': '\nimport runpy\nrunpy.run_path(PATH)\n',
        'the API under another name': '\nimport importlib\nloader = importlib.import_module\n',
        'the API spelled as a string': '\nimport importlib\nloader = getattr(importlib, "import_module")\n',
        'star import of the package': '\nfrom tools.ci import *\n',
        'relative star import': '\nfrom . import *\n',
        'the package by itself': '\nfrom tools import ci\n',
        'import tools': '\nimport tools\n',
        'aliased import_module, variable': '\nfrom importlib import import_module as im\nim(NAME)\n',
        'aliased dunder import, variable': '\nfrom builtins import __import__ as imp\nimp(NAME)\n',
        'aliased run_path, variable': '\nfrom runpy import run_path as rp\nrp(PATH)\n',
        'aliased run_module, variable': '\nfrom runpy import run_module as rm\nrm(NAME)\n',
        'aliased find_spec, variable': '\nfrom importlib.util import find_spec as fs\nfs(NAME)\n',
        'aliased module attribute, variable': '\nimport importlib as il\nil.import_module(NAME)\n',
        'aliased runpy module, variable': '\nimport runpy as rn\nrn.run_path(PATH)\n',
        'bare API name as a value': '\nfrom importlib import import_module\nloader = import_module\n',
        'aliased API name as a value': '\nfrom importlib import import_module as im\nloader = im\n',
        'star import of importlib': '\nfrom importlib import *\n',
        'star import of runpy': '\nfrom runpy import *\n',
        'star import of builtins': '\nfrom builtins import *\n',
        'relative import above the package': '\nfrom .. import something\n',
        'the directory by itself': '\nPLANTED = "tools/ci"\n',
        'the directory with a slash': '\nPLANTED = "tools/ci/"\n',
        'the package name': '\nPLANTED = "tools.ci"\n',
    }

    def planted(self, entry, edit):
        with tempfile.TemporaryDirectory() as tmp:
            root = copy_of_real_files(tmp)
            self.assertEqual(staleness_problems(root, gate.TC_WATCHED_PATHS), [], 'the copy is clean before the plant')
            path = root / entry
            path.write_bytes(edit(path.read_bytes().decode('utf-8')).encode('utf-8'))
            return staleness_problems(root, gate.TC_WATCHED_PATHS)

    def test_each_planted_reference_is_red_in_each_watched_py_file(self):
        for entry in self.FILES:
            for label, (text, target) in self.PLANTS.items():
                with self.subTest(file=entry, plant=label):
                    problems = self.planted(entry, lambda source: source + text)
                    self.assertTrue(any(target in p and 'not in TC_WATCHED_PATHS' in p and p.startswith(entry) for p in problems), problems)

    def test_each_reference_that_cannot_be_classified_is_red(self):
        for entry in self.FILES:
            for label, text in self.UNCLASSIFIED.items():
                with self.subTest(file=entry, plant=label):
                    problems = self.planted(entry, lambda source: source + text)
                    self.assertTrue(any(p.startswith(entry) and ('cannot classify' in p or 'outside the exempt uses' in p) for p in problems), problems)

    def test_a_file_that_does_not_parse_or_is_missing_is_red(self):
        problems = self.planted('tools/ci/run.py', lambda source: source + '\ndef (:\n')
        self.assertTrue(any('cannot be parsed' in p for p in problems), problems)
        with tempfile.TemporaryDirectory() as tmp:
            root = copy_of_real_files(tmp)
            (root / 'tools/ci/supervisor.py').unlink()
            problems = staleness_problems(root, gate.TC_WATCHED_PATHS)
            self.assertTrue(any('tools/ci/supervisor.py: a watched path that is not a file' in p for p in problems), problems)

    def test_what_the_real_files_already_do_stays_green(self):
        """References to watched files, other directories and the standard library are not findings."""
        text = ('\nimport json\nfrom tools.dashboard import box\nimport importlib\nimportlib.import_module("json")\n'
                'A = "tools/ci/run.py"\nB = "mise.lock"\nC = "tools.ci.supervisor"\nD = "tests/test_ci_toolchain.py"\n'
                'def planted():\n    from . import run\n    from .supervisor import supervise\n    import supervisor\n'
                'import shutil, tomllib\nfrom os import path\nfrom importlib import import_module as im\nim("json")\nimport runpy\nrunpy.run_path("tools/ci/run.py")\nrunpy.run_module("supervisor")\n')
        for entry in self.FILES:
            with self.subTest(entry):
                self.assertEqual(self.planted(entry, lambda source: source + text), [])

    def test_the_exemptions_are_narrow(self):
        # a second use of the directory name inside each exempt function
        problems = self.planted('tools/ci/toolchain.py', lambda s: s.replace("def validated_inputs():\n", "def validated_inputs():\n    extra = 'tools/ci'\n"))
        self.assertTrue(any('outside the exempt uses' in p for p in problems), problems)
        problems = self.planted('tools/ci/run.py', lambda s: s.replace("    declared = set(SHELL_FILES + PYTHON_FILES)\n",
                                                                         "    declared = set(SHELL_FILES + PYTHON_FILES)\n    extra = 'tools/ci'\n"))
        self.assertTrue(any('outside the exempt uses' in p for p in problems), problems)
        # the one allowed use cannot be moved to another function of the same file (the budget is per function)
        problems = self.planted('tools/ci/toolchain.py', lambda s: s.replace("ci.ROOT / 'tools/ci' / name", "ci.ROOT / TOOLS / name") + "\ndef moved():\n    return 'tools/ci'\n")
        self.assertTrue(any('outside the exempt uses' in p for p in problems), problems)
        problems = self.planted('tools/ci/run.py', lambda s: s.replace("(ROOT / 'tools/ci', '**/')", "(ROOT / TOOLS, '**/')") + "\ndef moved():\n    return 'tools/ci'\n")
        self.assertTrue(any('outside the exempt uses' in p for p in problems), problems)
        # a lint entry is data only in PYTHON_FILES: the same entry in another tuple is a reference
        problems = self.planted('tools/ci/run.py', lambda s: s + "\nOTHER = ('tools/ci/sonar_http.py',)\n")
        self.assertTrue(any('sonar_http.py' in p for p in problems), problems)
        # a new entry in the lint list itself is not (it is the data the exemption exists for)
        self.assertEqual(self.planted('tools/ci/run.py', lambda s: s.replace("    'tools/ci/core_coverage.py',\n", "    'tools/ci/core_coverage.py',\n    'tools/ci/sonar_new.py',\n")), [])
        # the lint list must stay a tuple of string literals assigned once
        problems = self.planted('tools/ci/run.py', lambda s: s.replace("    'tools/ci/core_coverage.py',\n", "    'tools/ci/core_coverage.py',\n    ROOT,\n"))
        self.assertTrue(any('holds something other than string literals' in p for p in problems), problems)
        problems = self.planted('tools/ci/run.py', lambda s: s + '\nPYTHON_FILES = ()\n')
        self.assertTrue(any('not assigned exactly once' in p for p in problems), problems)


class GateJudgesEachNewFile(unittest.TestCase):
    """The gate side: a change to each of the four new files is a red TC-MISE naming that file."""

    def test_a_content_change_to_each_new_file_is_red_and_names_it(self):
        for path in NEW_FOUR:
            with self.subTest(path):
                rep = judged(extra_base={path: 'one\n'}, extra_head={path: 'two\n'})
                found = mise(rep)
                self.assertEqual([f[1] for f in found], [path], rep.findings)
                self.assertTrue(found[0][2].startswith(path + ' content changed between base and head'), found[0][2])
                self.assertIn('re-pin the dashboard copy if needed', found[0][2])
                self.assertEqual(rep.exit_code(), 1)

    def test_an_addition_a_removal_and_a_mode_change_of_each_new_file_are_red(self):
        for path in NEW_FOUR:
            with self.subTest(path):
                added = mise(judged(extra_head={path: 'one\n'}))
                removed = mise(judged(extra_base={path: 'one\n'}, extra_head={path: None}))
                moded = mise(judged(extra_base={path: 'one\n'}, extra_head={path: ('100755', b'one\n')}))
                self.assertIn(path + (' content changed between' if path == FIVE[2] else ' added between'), added[0][2])      # supervisor.py is in every base
                self.assertIn(path + ' removed between', removed[0][2])
                self.assertIn(path + ' mode changed between', moded[0][2])

    def test_an_unchanged_copy_of_each_new_file_is_green(self):
        for path in NEW_FOUR:
            with self.subTest(path):
                self.assertEqual(judged(extra_base={path: 'one\n'}, extra_head={path: 'one\n'}).findings, [])

    def test_several_changed_files_give_one_finding_each_and_only_toolchain_py_names_constants(self):
        rep = judged(head_ci=CI.replace("'u'", "'other'"), extra_base={p: 'a\n' for p in NEW_FOUR}, extra_head={p: 'b\n' for p in NEW_FOUR})
        found = {f[1]: f[2] for f in mise(rep) if 'between base and head' in f[2]}
        self.assertEqual(sorted(found), sorted(FIVE))
        self.assertIn('these of the five constants differ: MISE_URL', found['tools/ci/toolchain.py'])
        for path in NEW_FOUR:
            self.assertNotIn('constants', found[path])

    def test_a_tools_ci_file_outside_the_set_is_still_no_finding(self):
        for name in ('sonar_http.py', 'sonar_state.py', 'core_coverage.py', 'sonar_cloud.py'):
            self.assertEqual(judged(extra_base={'tools/ci/' + name: 'a\n'}, extra_head={'tools/ci/' + name: 'b\n'}).findings, [])

    def test_widening_after_the_fact_is_still_one_edit_of_the_tuple(self):
        with mock.patch.object(gate, 'TC_WATCHED_PATHS', gate.TC_WATCHED_PATHS + ('tools/ci/sonar_http.py',)):
            rep = judged(extra_base={'tools/ci/sonar_http.py': 'a\n'}, extra_head={'tools/ci/sonar_http.py': 'b\n'})
        self.assertEqual([f[1] for f in mise(rep)], ['tools/ci/sonar_http.py'])


if __name__ == '__main__':
    unittest.main()
