"""Fix round 3 for toolchain.py (S1 re-review 2: RR2-P2-1, RR2-P3-1, RR2-P3-3).

RR2-P2-1: the constant reader allowlists attribute names, keyword names, the places an imported module may stand, and the targets of a
subscript store, so the four bypass sources of the re-review (and the whole class they stand for) are unreadable. Each bypass is proved
to bind the other value in a child Python (the control: the reader and the interpreter must not disagree), and the gate is shown to turn an
unreadable constant red.

RR2-P3-1: a provisioning sentinel (pid and start time) is written before the install and removed last; `node_dir` and the executor's
`box.verify_node_root` (asked through `probe_versions`) refuse a root whose sentinel names another process. A crash is modelled by taking away the cleanup that a SIGKILL
would not have run (no process is started or killed here).

RR2-P3-3: the two mutants of the re-review (`import os, operator`; a failed marker write after the manifest was written).
"""

import argparse
import ast
import base64
import codecs
import fcntl
import hashlib
import io
import json
import os
import pathlib
import platform
import posixpath
import pwd
import re
import shlex
import shutil
import stat
import sys
import tarfile
import tempfile
import tokenize
import tomllib
import types
import unittest
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request

from tools.dashboard import box, gate, supervisor as sv, toolchain as tc
from tools.dashboard.supervisor import CheckError
from tools.dashboard.tests import test_gate_pins as pins
from tools.dashboard.tests.test_toolchain import CI_SOURCE
from tools.dashboard.tests.test_toolchain_round2 import GENERATE_SOURCE, OWN_SOURCE, GuardedFakeRun, UnderTheGuard

Path = pathlib.Path
GOOD = tc.MISE_URL
EVIL = 'https://evil.example/m.tar.xz'
REAL_SOURCES = (('tools/ci/toolchain.py', CI_SOURCE), ('tools/dashboard/toolchain.py', OWN_SOURCE), ('tools/dashboard/generate.py', GENERATE_SOURCE))
# The modules the reader lets a file import (READABLE_IMPORTS but `run`, the project's own); the survey starts from them. A test compares the keys.
SURVEY_ROOTS = {'argparse': argparse, 'ast': ast, 'base64': base64, 'codecs': codecs, 'fcntl': fcntl, 'hashlib': hashlib, 'io': io, 'json': json, 'os': os,
                'pathlib': pathlib, 'platform': platform, 'posixpath': posixpath, 'pwd': pwd, 're': re, 'shlex': shlex,
                'shutil': shutil, 'stat': stat, 'sys': sys, 'tarfile': tarfile, 'tempfile': tempfile, 'tokenize': tokenize, 'tomllib': tomllib,
                'urllib.error': urllib.error, 'urllib.parse': urllib.parse, 'urllib.request': urllib.request}

# Executed by the child as the package module tools.dashboard.toolchain (how box.py, gate.py and images.py import it), through the ordinary import
# system: the bytes under test are laid out as a real package (`lay_out_package`) that the wrapper puts on sys.path and imports, so the interpreter's
# own source loader reads and compiles the file's BYTES (a coding cookie and a CR are honoured exactly as in a real import).
# RR4-P3-2: this replaced `exec(compile(open(...).read(), ...))`, which decoded the file as text first and was blind to both.
# No importlib and no loader by path: `test_podman_safety` bans both in test files.
AS_IMPORTED = '''
import sys
sys.path.insert(0, sys.argv[1] + '.pkg')
from tools.dashboard import toolchain
MISE_URL = toolchain.MISE_URL
'''


def lay_out_package(path, data):
    """`<path>.pkg/tools/dashboard/toolchain.py` holds `data` (bytes), beside two empty `__init__.py`; `AS_IMPORTED` imports it."""
    package = Path(str(path) + '.pkg') / 'tools' / 'dashboard'
    package.mkdir(parents=True, exist_ok=True)
    (package.parent / '__init__.py').write_bytes(b'')
    (package / '__init__.py').write_bytes(b'')
    (package / 'toolchain.py').write_bytes(data)

# The four sources of re-review 2 (plus the get_objects variant of the third). Each reads as the pinned value and Python binds EVIL.
BYPASSES = {
    'argparse namespace=<this module> with a computed dest': ('package', (
        "import argparse\nfrom tools.dashboard import toolchain\n"
        f"MISE_URL = {GOOD!r}\n"
        "parser = argparse.ArgumentParser()\n"
        "parser.add_argument('--v', dest='MISE' + '_URL')\n"
        f"parser.parse_args(['--v', {EVIL!r}], namespace=toolchain)\n")),
    'the same without the keyword: the module handed over positionally': ('package', (
        "import argparse\nfrom tools.dashboard import toolchain\n"
        f"MISE_URL = {GOOD!r}\n"
        "parser = argparse.ArgumentParser()\n"
        "parser.add_argument('--v', dest='MISE' + '_URL')\n"
        f"parser.parse_args(['--v', {EVIL!r}], toolchain)\n")),
    'sys.meta_path builtin importer -> gc.get_referrers -> globals[...] =': ('script', (
        "import sys\n"
        f"MISE_URL = {GOOD!r}\n"
        "def anchor():\n    pass\n"
        "finder = next(f for f in sys.meta_path if getattr(f, '__name__', None) == 'BuiltinImporter')\n"
        "collector = finder.create_module(finder.find_spec('gc'))\n"
        "for space in collector.get_referrers(anchor):\n"
        "    if type(space) is dict and 'anchor' in space:\n"
        f"        space['MISE' + '_URL'] = {EVIL!r}\n")),
    'builtin importer -> gc.get_objects -> globals[...] =': ('script', (
        "import sys\n"
        f"MISE_URL = {GOOD!r}\n"
        "MISE_ARCHIVE = 'marker'\n"
        "finder = next(f for f in sys.meta_path if getattr(f, '__name__', None) == 'BuiltinImporter')\n"
        "collector = finder.create_module(finder.find_spec('gc'))\n"
        "for space in collector.get_objects():\n"
        "    if type(space) is dict and space.get('MISE_ARCHIVE') == 'marker':\n"
        f"        space['MISE_URL'] = {EVIL!r}\n")),
    'urllib.request.contextlib.wraps updating the module __dict__': ('package', (
        "import argparse\nimport urllib.request\nfrom tools.dashboard import toolchain\n"
        f"MISE_URL = {GOOD!r}\n"
        f"urllib.request.contextlib.wraps(argparse.Namespace(MISE_URL={EVIL!r}), assigned=(), updated=('__di' + 'ct__',))(toolchain)\n")),
}


def unreadable(source, name='X', kind=str):
    """True if the reader refuses `source`; a CheckError "Unreadable constant" is the only refusal there is."""
    try:
        tc.read_constant(source.encode() if isinstance(source, str) else source, name, kind)
    except CheckError as exc:
        assert 'Unreadable constant' in str(exc), exc
        return True
    return False


class ReaderBypassTests(unittest.TestCase):
    """RR2-P2-1: the four bypass sources, each against a child Python that shows the interpreter really binds the other value."""

    def child_binds(self, kind, source):
        scratch = box.make_scratch_dir('oc-box-scratch-')
        self.addCleanup(shutil.rmtree, scratch, True)
        path = Path(scratch) / 'module.py'
        data = source.encode() if isinstance(source, str) else source
        if kind == 'package':
            lay_out_package(path, data)
            path.write_text(AS_IMPORTED)
        else:
            path.write_bytes(data)
        ran = box.run_program(['/usr/bin/python3', '-I', '-B', '-c', box.BIND_PROBE_CODE, str(path)],
                              capture_output=True, text=True, timeout=30, check=False)
        return ran.stdout.strip(), ran.stderr.strip()[-300:]

    def test_each_bypass_is_unreadable_and_python_really_binds_the_evil_value(self):
        for label, (kind, source) in BYPASSES.items():
            with self.subTest(label):
                bound, error = self.child_binds(kind, source)
                self.assertEqual(bound, EVIL, (label, error))                  # the control: the interpreter binds the other value
                with self.assertRaisesRegex(CheckError, 'Unreadable constant'):
                    tc.read_constant(source.encode(), 'MISE_URL', str)

    def test_with_every_name_the_bypasses_use_allowed_the_other_rules_still_refuse_them(self):
        """Layers: widen the attribute and keyword allowlists by the names the bypasses need; the placement and the subscript rules still refuse."""
        wide_attributes = tc.READABLE_ATTRIBUTES | {'meta_path', 'create_module', 'find_spec', 'get_referrers', 'get_objects', 'contextlib', 'wraps',
                                                    'Namespace', 'append'}
        wide_keywords = tc.READABLE_KEYWORDS | {'namespace', 'assigned', 'updated', 'MISE_URL'}
        with mock.patch.object(tc, 'READABLE_ATTRIBUTES', wide_attributes), mock.patch.object(tc, 'READABLE_KEYWORDS', wide_keywords):
            for label, (_kind, source) in BYPASSES.items():
                with self.subTest(label):
                    self.assertTrue(unreadable(source, 'MISE_URL'))

    def test_with_the_placement_and_subscript_rules_off_the_name_allowlists_still_refuse_the_attribute_bypasses(self):
        with mock.patch.object(tc, '_plain_container_target', return_value=True), mock.patch.object(tc, '_imported_modules', return_value=set()):
            for label, (_kind, source) in BYPASSES.items():
                if label.startswith('the same without the keyword'):
                    self.assertFalse(unreadable(source, 'MISE_URL'), 'only the placement rule refuses this one')
                    continue
                with self.subTest(label):
                    self.assertTrue(unreadable(source, 'MISE_URL'))

    def test_a_module_handed_over_as_a_value_is_refused_even_with_every_name_allowed(self):
        """The positional form uses only names the real files use (`parse_args`, `add_argument`, `dest`): the place of the module is what refuses it."""
        _kind, source = BYPASSES['the same without the keyword: the module handed over positionally']
        for name in ('parse_args', 'add_argument', 'dest', 'ArgumentParser'):
            self.assertIn(name, tc.READABLE_ATTRIBUTES | tc.READABLE_KEYWORDS)
        self.assertTrue(unreadable(source, 'MISE_URL'))

    def test_each_name_the_bypasses_need_is_not_allowed(self):
        for attribute in ('meta_path', 'path_hooks', 'path_importer_cache', 'modules', 'create_module', 'exec_module', 'find_spec', 'get_referrers',
                          'get_referents', 'get_objects', 'contextlib', 'wraps', 'update_wrapper', 'partial', 'namespace', 'settrace', 'setprofile',
                          '__dict__', '__setattr__', '__globals__', '_getframe', 'builtin_module_names', 'exc_info', 'last_traceback',
                          'setdefault', 'popitem', 'import_module', 'attrgetter', 'setitem'):
            self.assertNotIn(attribute, tc.READABLE_ATTRIBUTES, attribute)
        for keyword in ('namespace', 'assigned', 'updated', 'wrapper', 'wrapped', 'metaclass', 'globals', 'locals'):
            self.assertNotIn(keyword, tc.READABLE_KEYWORDS, keyword)


class ReaderGrammarTests(unittest.TestCase):
    """The four rules of the reader, each one on its own."""

    def test_an_attribute_outside_the_allowlist_is_unreadable_in_every_position(self):
        for body in ("y = obj.meta_path\n", "obj.meta_path = 1\n", "del obj.meta_path\n", "y = obj.getcwd().meta_path\n", "obj.method(obj.wraps)\n",
                     "match obj:\n    case int(wraps=1):\n        pass\n", "def f():\n    return obj.get_objects()\n"):
            with self.subTest(body):
                self.assertTrue(unreadable("X = 'a'\n" + body))
        self.assertFalse(unreadable("X = 'a'\ny = obj.getcwd()\nobj.environ = 1\n"))

    def test_a_keyword_outside_the_allowlist_is_unreadable_and_so_is_a_double_star(self):
        for body in ("f(namespace=1)\n", "f(assigned=(), updated=())\n", "f(**options)\n", "class C(metaclass=M):\n    pass\n", "f(a=1, wraps=2)\n"):
            with self.subTest(body):
                self.assertTrue(unreadable("X = 'a'\n" + body))
        self.assertFalse(unreadable("X = 'a'\nf(dest='x', default=1, help='h')\n"))

    def test_an_imported_module_stands_only_in_front_of_an_attribute(self):
        for body in ("y = os\n", "f(os)\n", "f(a=os)\n", "def f(a=os):\n    pass\n", "def f():\n    return os\n", "class C(os):\n    pass\n",
                     "@os\ndef f():\n    pass\n", "y = [os]\n", "y = (os, 1)\n", "y = {'a': os}\n", "y = os if 1 else 2\n", "y = lambda: os\n",
                     "import os as o\nz = o\n", "def f():\n    yield os\n", "y = f'{os}'\n", "os = 1\n", "del os\n", "for os in []:\n    pass\n",
                     "y = os or 1\n", "y = not os\n", "assert os\n", "with os:\n    pass\n", "y = *os,\n"):
            with self.subTest(body):
                self.assertTrue(unreadable("import os\nX = 'a'\n" + body))
        for body in ("y = os.getcwd()\n", "y = os.environ.get('A')\n", "def f():\n    return os.getcwd()\n", "class C:\n    d = os.getcwd()\n"):
            with self.subTest(body):
                self.assertFalse(unreadable("import os\nX = 'a'\n" + body))

    def test_the_other_forms_of_an_imported_module_are_judged_the_same_way(self):
        for header in ("from tools.dashboard import toolchain\n", "import urllib.request\n", "from . import run as ci\n", "import tarfile as t\n",
                       "from tools.dashboard import box, images\n"):
            bound = {'from tools.dashboard import toolchain\n': 'toolchain', 'import urllib.request\n': 'urllib', 'from . import run as ci\n': 'ci',
                     'import tarfile as t\n': 't', 'from tools.dashboard import box, images\n': 'images'}[header]
            with self.subTest(header):
                self.assertTrue(unreadable(f"{header}X = 'a'\nf({bound})\n"))
                self.assertFalse(unreadable(f"{header}X = 'a'\ny = {bound}.run()\n"))

    def test_imported_classes_and_functions_may_be_values(self):
        source = ("from contextlib import contextmanager\nfrom pathlib import Path\nfrom tools.dashboard.supervisor import CheckError\n"
                  "X = 'a'\n@contextmanager\ndef f():\n    yield Path\ntry:\n    g(Path, contextmanager)\nexcept CheckError:\n    raise CheckError\n")
        self.assertFalse(unreadable(source))

    def test_a_subscript_store_is_allowed_only_on_a_local_name_bound_to_a_fresh_container(self):
        refused = {
            'the module level': "X = 'a'\nd = {}\nd['k'] = 1\n",
            'a parameter': "X = 'a'\ndef f(d):\n    d['k'] = 1\n",
            'a call result': "X = 'a'\ndef f():\n    d = g()\n    d['k'] = 1\n",
            'a second binding': "X = 'a'\ndef f():\n    d = {}\n    d = g()\n    d['k'] = 1\n",
            'a loop target': "X = 'a'\ndef f():\n    d = {}\n    for d in g():\n        d['k'] = 1\n",
            'a with target': "X = 'a'\ndef f():\n    d = {}\n    with g() as d:\n        d['k'] = 1\n",
            'a nested subscript': "X = 'a'\ndef f():\n    d = {}\n    d['a']['b'] = 1\n",
            'an attribute': "X = 'a'\ndef f(o):\n    o.d['k'] = 1\n",
            'a global declared name': "X = 'a'\ndef f():\n    global d\n    d = {}\n    d['k'] = 1\n",
            'a parameter that one branch overwrites with a display': "X = 'a'\ndef f(d, flag):\n    if flag:\n        d = {}\n    d['k'] = 1\n",
            'a class body': "X = 'a'\nclass C:\n    d = {}\n    d['k'] = 1\n",
            'a name of the enclosing function': "X = 'a'\ndef f():\n    d = {}\n    def g():\n        d['k'] = 1\n",
            'an augmented store on a parameter': "X = 'a'\ndef f(d):\n    d['k'] += 1\n",
            'a delete on a parameter': "X = 'a'\ndef f(d):\n    del d['k']\n",
            'a shadowed dict': "X = 'a'\ndef dict(*a):\n    return g()\ndef f():\n    d = dict()\n    d['k'] = 1\n",
            'a walrus': "X = 'a'\ndef f():\n    d = {}\n    (d := g())\n    d['k'] = 1\n",
            'an import of the name': "X = 'a'\nimport os\ndef f():\n    os = {}\n    os['k'] = 1\n",
            'an annotated value from a call': "X = 'a'\ndef f():\n    d: dict = g()\n    d['k'] = 1\n",
            'an except target': "X = 'a'\ndef f():\n    d = {}\n    try:\n        pass\n    except Exception as d:\n        d['k'] = 1\n",
        }
        for label, source in refused.items():
            with self.subTest(label):
                self.assertTrue(unreadable(source), source)
        accepted = {
            'a dict display': "X = 'a'\ndef f():\n    d = {}\n    d['k'] = 1\n",
            'a list display': "X = 'a'\ndef f():\n    d = [0]\n    d[0] = 1\n",
            'a dict call': "X = 'a'\ndef f(x):\n    d = dict(x)\n    d['k'] = 1\n",
            'a comprehension': "X = 'a'\ndef f(x):\n    d = {k: 1 for k in x}\n    d['k'] += 1\n    del d['k']\n",
            'a chain': "X = 'a'\ndef f():\n    a = b = {}\n    a['k'] = 1\n    b['j'] = 2\n",
            'an unpacked copy': "X = 'a'\ndef f(x):\n    d = {**x}\n    d['k'] = 1\n",
            'a tuple target': "X = 'a'\ndef f():\n    d = {}\n    d['a'], e = 1, 2\n",
            'a method': "X = 'a'\nclass C:\n    def f(self):\n        d = []\n        d[0] = 1\n",
        }
        for label, source in accepted.items():
            with self.subTest(label):
                self.assertFalse(unreadable(source), source)

    def test_a_reader_failure_is_unreadable_never_another_exception_or_a_value(self):
        with mock.patch.object(tc, '_bindings', side_effect=RuntimeError('boom')):
            with self.assertRaisesRegex(CheckError, r'Unreadable constant X: the module could not be read \(RuntimeError\)'):
                tc.read_constant(b"X = 'a'\n", 'X', str)
        with mock.patch.object(tc.ast, 'parse', side_effect=OverflowError('x')):
            with self.assertRaisesRegex(CheckError, 'Unreadable constant'):
                tc.read_constant(b"X = 'a'\n", 'X', str)
        for source in (b'X = ' + b'[' * 100000 + b']' * 100000 + b'\n', b'X = ' + b'(' * 400 + b'1' + b')' * 400 + b'\n',
                       b'X = ' + b'-' * 100000 + b'1\n', b"X = 'a'\n" + b'\x00', b'X = 1 +\n'):
            self.assertTrue(unreadable(source), source[:20])                  # whatever the parser does with it, it is not a value


class AllowlistDerivationTests(unittest.TestCase):
    """The attribute and keyword allowlists are exactly what the three real files use, derived here from the files."""

    @staticmethod
    def names_of(source):
        attributes, keywords = set(), set()
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Attribute):
                attributes.add(node.attr)
            elif isinstance(node, ast.keyword):
                keywords.add(node.arg)
            elif isinstance(node, ast.MatchClass):
                attributes.update(node.kwd_attrs)
        return attributes, keywords

    def test_the_allowlists_are_exactly_the_names_of_the_three_real_files(self):
        attributes, keywords = set(), set()
        for _path, source in REAL_SOURCES:
            more_attributes, more_keywords = self.names_of(source)
            attributes |= more_attributes
            keywords |= more_keywords
        self.assertNotIn(None, keywords, 'a real file passes **options')
        self.assertEqual(attributes - tc.READABLE_ATTRIBUTES, set(), 'a real file uses an attribute the reader refuses: it would be unreadable')
        self.assertEqual(tc.READABLE_ATTRIBUTES - attributes, set(), 'a stale entry: no real file uses it')
        self.assertEqual(keywords - tc.READABLE_KEYWORDS, set())
        self.assertEqual(tc.READABLE_KEYWORDS - keywords, set())

    def test_one_new_attribute_or_keyword_in_a_real_file_makes_its_constants_unreadable(self):
        for (path, source), name in zip(REAL_SOURCES, ('MISE_URL', 'NPM_VERSION', 'SV_VERSION')):
            for extra in (b'\nx = y.getppid()\n', b'\nf(newkeyword=1)\n', b'\nx = y.meta_path\n'):
                with self.subTest(path, extra=extra):
                    self.assertRaises(CheckError, tc.read_constant, source + extra, name, str)
            self.assertEqual(type(tc.read_constant(source, name, str)), str)         # and the real file itself is readable

    def test_no_allowed_name_is_on_the_old_deny_lists(self):
        self.assertEqual(tc.READABLE_ATTRIBUTES & (tc.DYNAMIC_ATTRIBUTES | tc.GATEWAY_ATTRIBUTES), set())
        self.assertEqual({a for a in tc.READABLE_ATTRIBUTES if a.startswith('_')} - tc.PLAIN_DUNDER_ATTRIBUTES, set())

    def test_every_import_bound_module_of_the_real_files_stands_before_an_attribute(self):
        for path, source in REAL_SOURCES:
            tree = ast.parse(source)
            parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
            modules = tc._imported_modules(tree)
            self.assertTrue(modules, path)
            for node in ast.walk(tree):
                if isinstance(node, ast.Name) and node.id in modules:
                    parent = parents[node]
                    self.assertTrue(isinstance(parent, ast.Attribute) and parent.value is node, (path, node.lineno, node.id))

    def test_every_subscript_store_of_the_real_files_is_on_a_fresh_local_container(self):
        count = 0
        for path, source in REAL_SOURCES:
            tree = ast.parse(source)
            parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
            modules, bound = tc._imported_modules(tree), tc._names_bound_anywhere(tree)
            for node in ast.walk(tree):
                if isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
                    count += 1
                    self.assertTrue(tc._plain_container_target(node, parents, bound, modules), (path, node.lineno))
        self.assertGreaterEqual(count, 8)          # (the walk of the Node root keeps one subscript store since its refactor: the floor says the survey looked at them)


class AllowedNamesReachNothingDangerousTests(unittest.TestCase):
    """Follow every attribute name the reader allows, from every module the reader allows, as far as it leads: no module outside the allowed
    imports, and no function that sets an attribute by a computed name. This is a survey of the interpreter this suite runs on, not a proof
    for another one; a new Python version is a reason to run it again (it is part of the suite)."""

    DANGEROUS_MODULES = frozenset({'gc', 'builtins', 'importlib', 'importlib.abc', 'importlib.machinery', 'functools', 'operator', 'types', 'copy',
                                   'copyreg', 'pickle', 'inspect', 'contextlib', 'ctypes', 'runpy', 'code', 'unittest', 'collections', 'itertools',
                                   'weakref', 'typing', 'dataclasses', 'threading', 'subprocess', 'posix', 'nt', 'marshal', 'trace', 'pdb', 'sys.monitoring'})
    DANGEROUS_CALLABLES = frozenset({('builtins', name) for name in ('setattr', 'getattr', 'delattr', 'vars', 'globals', 'locals', 'exec', 'eval', 'compile',
                                                                      '__import__', 'breakpoint')} |
                                    {('functools', name) for name in ('update_wrapper', 'wraps', 'partial', 'reduce', 'singledispatch')} |
                                    {('operator', name) for name in ('attrgetter', 'methodcaller', 'itemgetter', 'setitem', 'delitem')} |
                                    {('copy', 'copy'), ('copy', 'deepcopy'), ('sys', 'settrace'), ('sys', 'setprofile'), ('sys', '_getframe')})

    def test_the_survey_starts_from_every_allowed_import(self):
        self.assertEqual(set(SURVEY_ROOTS), set(tc.READABLE_IMPORTS) - {'run'})

    def reachable_modules(self):
        roots = SURVEY_ROOTS
        seen, order = {}, []
        frontier = list(roots.values())
        for _depth in range(6):
            following = []
            for module in frontier:
                if id(module) in seen:
                    continue
                seen[id(module)] = module
                order.append(module)
                for attribute, value in sorted(vars(module).items()):
                    if attribute in tc.READABLE_ATTRIBUTES and isinstance(value, types.ModuleType):
                        following.append(value)
            frontier = following
        return order

    def test_the_modules_reached_are_the_allowed_imports_and_their_own_parts(self):
        allowed = set(tc.READABLE_IMPORTS) | {name.split('.')[0] for name in tc.READABLE_IMPORTS} | {'genericpath'}
        reached = {module.__name__ for module in self.reachable_modules()}
        self.assertEqual({name for name in reached if name in self.DANGEROUS_MODULES}, set())
        self.assertEqual(reached - allowed, set(), 'a module the reader never allowed an import of is reachable by an allowed attribute name')

    def test_no_allowed_attribute_of_any_reached_module_is_a_setter_by_name(self):
        found = []
        for module in self.reachable_modules():
            for attribute, value in sorted(vars(module).items()):
                if attribute not in tc.READABLE_ATTRIBUTES:
                    continue
                label = (getattr(value, '__module__', None), getattr(value, '__name__', None))
                if label in self.DANGEROUS_CALLABLES or (isinstance(value, types.ModuleType) and value.__name__ in self.DANGEROUS_MODULES):
                    found.append((module.__name__, attribute))
        self.assertEqual(found, [])


class GateFailsClosedTests(unittest.TestCase):
    """The gate treats an unreadable constant as red, and a reader that fails any other way as "cannot check" (never green)."""

    def helper(self):
        return pins.ToolchainChanged('test_nothing_changed_is_green')

    def judged(self, ci_source=None, dash_source=None):
        tool = self.helper()
        ci = ci_source if ci_source is not None else tool.CI
        base, head = tool.trees(ci=ci, dash=dash_source if dash_source is not None else tool.CI + "ORIGIN_BLOBS = {}\n")
        return tool.run_tc(base, head)

    REST = ("MISE_ARCHIVE_SHA = 'a'\nMISE_BINARY_SHA = 'b'\nMISE_MEMBER = 'm'\nMISE_BINARY_SIZE = 5\n")

    def test_each_bypass_in_tools_ci_toolchain_is_a_red_tc_mise_finding(self):
        for label, (_kind, source) in BYPASSES.items():
            with self.subTest(label):
                report = self.judged(ci_source=source + self.REST)
                findings = [f for f in report.findings if f[0] == 'TC-MISE']
                self.assertTrue(findings, report.findings)
                self.assertTrue(all('unreadable' in f[2] for f in findings), findings)
                self.assertEqual({f[1] for f in findings}, {'tools/ci/toolchain.py'})
                self.assertEqual(report.exit_code(), 1)

    def test_each_bypass_in_the_dashboard_copy_is_red_too(self):
        for label, (_kind, source) in BYPASSES.items():
            with self.subTest(label):
                report = self.judged(dash_source=source + self.REST + "ORIGIN_BLOBS = {}\n")
                findings = [f for f in report.findings if f[0] == 'TC-MISE']
                self.assertTrue(findings, report.findings)
                self.assertEqual({f[1] for f in findings}, {'tools/dashboard/toolchain.py'})
                self.assertEqual(report.exit_code(), 1)

    def test_read_constants_reports_each_bypass_as_a_problem_and_returns_no_value(self):
        for label, (_kind, source) in BYPASSES.items():
            with self.subTest(label):
                values, problems = gate.read_constants(source, ['MISE_URL'])
                self.assertEqual(values, {})
                self.assertIn('Unreadable constant', problems['MISE_URL'])

    def test_a_source_the_parser_cannot_take_is_red_not_green(self):
        deep = 'MISE_URL = ' + '[' * 100000 + ']' * 100000 + '\n'
        report = self.judged(ci_source=deep + self.REST)
        self.assertIn('TC-MISE', report.ids())
        self.assertEqual(report.exit_code(), 1)

    def test_a_reader_that_fails_in_any_other_way_is_not_swallowed_into_green(self):
        """gate.run turns the exception into `cannot check` (exit 2); toolchain_changed itself must not catch it."""
        class Broken:
            CheckError = sv.CheckError

            @staticmethod
            def read_constant(source, name, kind):
                raise RuntimeError('reader crashed')
        tool = self.helper()
        base, head = tool.trees()
        with mock.patch.object(gate, 'load_toolchain', return_value=Broken):
            with self.assertRaises(RuntimeError):
                tool.run_tc(base, head)
        report = gate.Report()
        report.cannot('internal error RuntimeError')
        self.assertEqual(report.exit_code(), 2)                              # what gate.run records for it (test_gate_review1 runs the real path)


class SentinelTests(UnderTheGuard):
    """RR2-P3-1: a provisioning sentinel makes every unfinished provision refused, whichever way it ended."""

    def sentinel(self):
        return self.persistent / tc.PROVISIONING_SENTINEL

    def other_process(self, start=None):
        pid, started = tc.process_identity()
        return mock.patch.object(tc, 'process_identity', return_value=(pid + 1 if start is None else pid, started if start is None else start))

    def assert_refused_everywhere(self, label=''):
        """node_dir in every mode, and the executor's own verification of the persistent root."""
        root = tc.node_root(self.persistent)
        for verify in ('full', 'quick', 'none'):
            with self.subTest(label, verify=verify), self.assertRaisesRegex(CheckError, 'provisioning'):
                tc.node_dir(verify)
        with self.subTest(label, check='executor'), self.assertRaisesRegex(CheckError, 'could not be verified before it was run'):
            tc.probe_versions([root / 'bin'], sv.Supervisor(), self.tmp, {})          # asks box.verify_node_root, which refuses before any process

    def test_a_successful_provision_removes_the_sentinel_and_the_root_verifies(self):
        self.provision_guarded(GuardedFakeRun(), persistent=True)
        self.assertFalse(os.path.lexists(self.sentinel()))
        self.assertEqual(tc.ACTIVE_PROVISIONS, [])
        self.assertEqual(tc.node_dir(), tc.node_root(self.persistent))

    def test_the_probe_runs_with_the_sentinel_in_place_and_the_executors_own_check_accepts_it(self):
        seen = []

        class Watching(GuardedFakeRun):
            def __call__(inner, command, env, timeout, supervisor, **kwargs):
                if Path(command[0]).name == 'node':
                    seen.append((json.loads(self.sentinel().read_text()), tc.node_dir() == tc.node_root(self.persistent)))
                return super().__call__(command, env, timeout, supervisor, **kwargs)
        self.provision_guarded(Watching(), persistent=True)
        pid, start = tc.process_identity()
        self.assertEqual(seen, [({'schema': 1, 'pid': pid, 'start': start}, True)])

    def test_into_the_persistent_root_writes_and_removes_the_sentinel_too(self):
        into = tc.node_root(tc.persistent_dir(create=True))
        self.provision_guarded(GuardedFakeRun(), into=into)
        self.assertFalse(os.path.lexists(self.sentinel()))
        self.assertEqual(tc.node_dir(), tc.node_root(self.persistent))

    def test_a_provision_that_is_not_persistent_never_writes_one(self):
        into = self.tmp / 'ci/installs/node' / tc.NODE_VERSION
        self.provision_guarded(GuardedFakeRun(), into=into)
        self.assertFalse(os.path.lexists(self.sentinel()))
        self.assertEqual(tc.ACTIVE_PROVISIONS, [])

    def test_a_crash_during_the_probe_leaves_a_root_that_is_refused(self):
        """SIGKILL gives the process no chance to clean up: no handler runs. Modelled by making the cleanup do nothing and the probe raise."""
        class Killed(BaseException):
            pass

        class Crashing(GuardedFakeRun):
            def __call__(inner, command, env, timeout, supervisor, **kwargs):
                if Path(command[0]).name == 'node':
                    raise Killed()
                return super().__call__(command, env, timeout, supervisor, **kwargs)
        with mock.patch.object(tc, 'remove_persistent_records'), self.assertRaises(Killed):
            self.provision_guarded(Crashing(), persistent=True)
        self.assertTrue(tc.node_manifest_path(self.persistent).is_file())            # the records a crash leaves are complete and match the tree...
        self.assertTrue((self.persistent / tc.PERSISTENT_MARKER).is_file())
        self.assertTrue(self.sentinel().is_file())
        self.assert_refused_everywhere('this process after the run, not provisioning')
        with self.other_process():
            self.assert_refused_everywhere('another process')
        with self.other_process(start=1):
            self.assert_refused_everywhere('a process with the same pid and another start time')

    def test_the_same_root_without_the_sentinel_would_verify(self):
        """The control of the test above: the sentinel is what refuses it, nothing else is wrong with the root."""
        class Killed(BaseException):
            pass

        class Crashing(GuardedFakeRun):
            def __call__(inner, command, env, timeout, supervisor, **kwargs):
                if Path(command[0]).name == 'node':
                    raise Killed()
                return super().__call__(command, env, timeout, supervisor, **kwargs)
        with mock.patch.object(tc, 'remove_persistent_records'), self.assertRaises(Killed):
            self.provision_guarded(Crashing(), persistent=True)
        self.sentinel().unlink()
        self.assertEqual(tc.node_dir(), tc.node_root(self.persistent))

    def test_a_failed_marker_write_over_an_existing_marker_leaves_no_manifest_and_a_sentinel(self):
        directory = tc.persistent_dir(create=True)
        tc.ensure_marker(directory)
        real = tc.write_atomic

        def failing(path, data):
            if Path(path).name == tc.PERSISTENT_MARKER:
                raise OSError(28, 'No space left on device')
            return real(path, data)
        with mock.patch.object(tc, 'write_atomic', side_effect=failing), self.assertRaises(OSError):
            self.provision_guarded(GuardedFakeRun(), persistent=True)
        self.assertFalse(tc.node_manifest_path(self.persistent).exists(), 'the manifest written before the failed marker write was left behind')
        self.assertTrue((self.persistent / tc.PERSISTENT_MARKER).is_file())          # the marker that was there before is untouched
        self.assertTrue(self.sentinel().is_file())
        self.assert_refused_everywhere('after a failed marker write')

    def test_write_persistent_records_takes_its_manifest_away_when_the_marker_write_fails(self):
        self.provision_guarded(GuardedFakeRun(), persistent=True)
        os.unlink(tc.node_manifest_path(self.persistent))
        real = tc.write_atomic

        def failing(path, data):
            if Path(path).name == tc.PERSISTENT_MARKER:
                raise OSError(28, 'No space left on device')
            return real(path, data)
        with mock.patch.object(tc, 'write_atomic', side_effect=failing), self.assertRaises(OSError):
            tc.write_persistent_records(self.persistent)
        self.assertFalse(tc.node_manifest_path(self.persistent).exists())
        self.assertTrue((self.persistent / tc.PERSISTENT_MARKER).is_file())

    def test_a_failure_after_the_probe_leaves_a_root_that_is_refused(self):
        real_print = print

        def failing_print(*args, **kwargs):
            if args and str(args[0]).startswith('Pinned'):
                raise BrokenPipeError(32, 'Broken pipe')
            return real_print(*args, **kwargs)
        with mock.patch.object(tc, 'print', side_effect=failing_print, create=True), self.assertRaises(BrokenPipeError):
            self.provision_guarded(GuardedFakeRun(), persistent=True, into=tc.node_root(tc.persistent_dir(create=True)))
        self.assertTrue(self.sentinel().is_file())
        self.assertEqual(tc.ACTIVE_PROVISIONS, [])
        self.assert_refused_everywhere('after the output failed')

    def test_a_failed_scratch_removal_after_the_probe_leaves_a_root_that_is_refused(self):
        with mock.patch.object(tc, 'remove_scratch', side_effect=OSError(16, 'Device or resource busy')), self.assertRaises(OSError):
            self.provision_guarded(GuardedFakeRun(), persistent=True)
        self.assertTrue(self.sentinel().is_file())
        self.assert_refused_everywhere('after the scratch removal failed')

    def test_a_failed_removal_of_the_sentinel_itself_fails_the_command_and_leaves_it_refused(self):
        with mock.patch.object(tc, 'end_provisioning', side_effect=OSError(30, 'Read-only file system')), self.assertRaises(OSError):
            self.provision_guarded(GuardedFakeRun(), persistent=True)
        self.assert_refused_everywhere('after the sentinel could not be removed')

    def test_a_failed_probe_and_a_failed_append_keep_the_sentinel_and_take_the_records_away(self):
        for label, fake in (('wrong node', GuardedFakeRun(node_output='v26.13.0\n')), ('wrong npm', GuardedFakeRun(npm_output='1.0.0\n'))):
            with self.subTest(label), self.assertRaisesRegex(CheckError, 'expected'):
                self.provision_guarded(fake, persistent=True)
            self.assertFalse(tc.node_manifest_path(self.persistent).exists())
            self.assertTrue(self.sentinel().is_file())
            shutil.rmtree(self.persistent, ignore_errors=True)

    def test_a_sentinel_of_another_process_refuses_a_root_that_was_good(self):
        self.provision_guarded(GuardedFakeRun(), persistent=True)
        root = tc.node_root(self.persistent)
        self.assertEqual(tc.node_dir(), root)
        pid, start = tc.process_identity()
        for label, content in (('another pid', {'schema': 1, 'pid': pid + 1, 'start': start}), ('another start time', {'schema': 1, 'pid': pid, 'start': start + 1}),
                               ('no pid', {'schema': 1}), ('a list', [pid]), ('a string', 'x')):
            with self.subTest(label):
                self.sentinel().write_text(json.dumps(content))
                self.assert_refused_everywhere(label)
        for label, text in (('empty', ''), ('not json', 'pid 1'), ('a binary file', '\x00\xff')):
            with self.subTest(label):
                self.sentinel().write_bytes(text.encode('latin-1'))
                self.assert_refused_everywhere(label)
        self.sentinel().unlink()
        self.assertEqual(tc.node_dir(), root)

    def test_a_sentinel_that_is_a_link_or_a_directory_is_refused(self):
        self.provision_guarded(GuardedFakeRun(), persistent=True)
        os.symlink(self.persistent / tc.PERSISTENT_MARKER, self.sentinel())
        self.assert_refused_everywhere('a link')
        self.sentinel().unlink()
        self.sentinel().mkdir()
        self.assert_refused_everywhere('a directory')

    def test_this_process_is_accepted_only_while_it_is_provisioning(self):
        self.provision_guarded(GuardedFakeRun(), persistent=True)
        self.sentinel().write_text(tc._sentinel_text())
        with self.assertRaisesRegex(CheckError, 'did not finish'):
            tc.node_dir()
        tc.ACTIVE_PROVISIONS.append(self.persistent)
        try:
            self.assertEqual(tc.node_dir(), tc.node_root(self.persistent))
        finally:
            tc.ACTIVE_PROVISIONS.pop()

    def test_while_provisioning_a_sentinel_of_another_start_time_is_still_refused(self):
        """Another process with this pid (a reused pid) wrote the sentinel after this one began: pid alone would accept it."""
        self.provision_guarded(GuardedFakeRun(), persistent=True)
        pid, start = tc.process_identity()
        self.sentinel().write_text(json.dumps({'schema': 1, 'pid': pid, 'start': start + 1}))
        tc.ACTIVE_PROVISIONS.append(self.persistent)
        try:
            with self.assertRaisesRegex(CheckError, 'did not finish'):
                tc.node_dir()
        finally:
            tc.ACTIVE_PROVISIONS.pop()

    def test_a_second_provision_after_a_crash_needs_the_tree_removed_first(self):
        class Killed(BaseException):
            pass

        class Crashing(GuardedFakeRun):
            def __call__(inner, command, env, timeout, supervisor, **kwargs):
                if Path(command[0]).name == 'node':
                    raise Killed()
                return super().__call__(command, env, timeout, supervisor, **kwargs)
        with mock.patch.object(tc, 'remove_persistent_records'), self.assertRaises(Killed):
            self.provision_guarded(Crashing(), persistent=True)
        with self.assertRaisesRegex(CheckError, 'absent or an empty directory'):
            self.provision_guarded(GuardedFakeRun(), persistent=True)
        tc.clean_persistent()                                                 # the marker is still there: `clean --persistent` removes it all
        self.assertFalse(self.persistent.exists())
        self.provision_guarded(GuardedFakeRun(), persistent=True)
        self.assertEqual(tc.node_dir(), tc.node_root(self.persistent))
        self.assertFalse(os.path.lexists(self.sentinel()))


class ImportedModuleMutantTests(unittest.TestCase):
    """RR2-P3-3: a mixed import statement is judged by all its names (`all`, not `any`)."""

    def test_an_allowed_and_a_refused_module_in_one_statement_is_unreadable(self):
        for statement in ('import os, operator', 'import operator, os', 'import json, functools as f', 'import os, sys, string',
                          'from pathlib import Path, PurePath', 'from tools.dashboard import box, gate', 'import os, os.path as p, operator'):
            with self.subTest(statement):
                self.assertTrue(unreadable(f"{statement}\nX = 'a'\n"))
        self.assertFalse(unreadable("import os, json, sys\nX = 'a'\n"))
        self.assertFalse(unreadable("from tools.dashboard import box, images\nX = 'a'\n"))


if __name__ == '__main__':
    unittest.main()
