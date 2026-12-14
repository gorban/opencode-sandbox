#!/usr/bin/env python3
"""Gate unit tests for ci-images-mirror.yml admission, shape validation, and MIRROR_CODE_PINS."""

import ast
from collections import Counter
import copy
import hashlib
from pathlib import Path
import re
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests import gate_support  # noqa: E402


TEMPLATE_PATH = gate.CI_IMAGES_MIRROR_TEMPLATE_PATH
WORKFLOW_PATH = gate.CI_IMAGES_MIRROR_PATH
TEMPLATE_TEXT = (ROOT / TEMPLATE_PATH).read_text(encoding='utf-8')
GATE_SOURCE = (ROOT / gate.TOOLS_GATE_PY).read_bytes()
HEX_64_RE = re.compile(r'\A[0-9a-f]{64}\Z')


def sha(data):
    return hashlib.sha256(data.encode('utf-8') if isinstance(data, str) else data).hexdigest()


class MirrorWorkflowShapeTests(unittest.TestCase):
    def test_committed_template_passes_shape_and_printable_ascii(self):
        self.assertIsNone(gate.chars_problem(TEMPLATE_TEXT.encode('utf-8')))
        doc = gate.parse_yaml(TEMPLATE_TEXT)
        self.assertEqual(gate.ci_images_mirror_problems(doc), [])
        self.assertEqual(gate.scope_problems(doc, TEMPLATE_TEXT), [])

    def test_shape_validator_rejects_triggers_permissions_secrets_unpinned_and_interpolation(self):
        base_doc = gate.parse_yaml(TEMPLATE_TEXT)
        sha40 = 'a' * 40
        mutations = [
            lambda d: d.__setitem__('name', 'spoofed workflow'),
            lambda d: d.__setitem__('name', '${{ secrets.SONAR_TOKEN }}'),
            lambda d: d.__setitem__('on', {'pull_request': {'branches': ['main']}}),
            lambda d: d.__setitem__('on', {'pull_request_target': {'branches': ['main']}}),
            lambda d: d.__setitem__('on', {'workflow_run': {'workflows': ['x'], 'types': ['completed']}}),
            lambda d: d.__setitem__('on', {**d['on'], 'workflow_dispatch': {'inputs': {'x': {'type': 'string'}}}}),
            lambda d: d.__setitem__('permissions', {'contents': 'read'}),
            lambda d: d.__setitem__('concurrency', {'group': 'ci-images-mirror-main', 'cancel-in-progress': True}),
            lambda d: d.__setitem__('jobs', {}),
            lambda d: d['jobs'].__setitem__('extra', {'runs-on': 'ubuntu-24.04'}),
            lambda d: d['jobs'].__setitem__('mirror', 'not-a-dict'),
            lambda d: d['jobs']['mirror'].__setitem__('runs-on', 'self-hosted'),
            lambda d: d['jobs']['mirror'].pop('runs-on'),
            lambda d: d['jobs']['mirror'].__setitem__('timeout-minutes', 0),
            lambda d: d['jobs']['mirror'].__setitem__('timeout-minutes', 31),
            lambda d: d['jobs']['mirror'].__setitem__('timeout-minutes', True),
            lambda d: d['jobs']['mirror'].pop('timeout-minutes'),
            lambda d: d['jobs']['mirror'].__setitem__('permissions', {'contents': 'write', 'packages': 'write'}),
            lambda d: d['jobs']['mirror'].pop('if'),
            lambda d: d['jobs']['mirror'].__setitem__('environment', 'prod'),
            lambda d: d['jobs']['mirror']['steps'][2]['env'].__setitem__('TOK', '${{ secrets.GHCR_TOKEN }}'),
            lambda d: d['jobs']['mirror'].__setitem__('steps', []),
            lambda d: d['jobs']['mirror'].__setitem__('steps', ['not-a-dict']),
            lambda d: d.__setitem__('env', {'EXTRA': '1'}),
            lambda d: d['jobs']['mirror'].__setitem__('container', 'ubuntu:latest'),
            lambda d: d['jobs']['mirror']['steps'][0].__setitem__('Uses', 'actions/checkout@v7'),
            lambda d: d['jobs']['mirror']['steps'][0].__setitem__('uses', './local@' + sha40),
            lambda d: d['jobs']['mirror']['steps'][0].__setitem__('uses', 'thirdparty/action@' + sha40),
            lambda d: d['jobs']['mirror']['steps'][0].__setitem__('uses', 'actions/checkout@v7'),
            lambda d: d['jobs']['mirror']['steps'][0].__setitem__('uses', None),
            lambda d: d['jobs']['mirror']['steps'][0].__setitem__('uses', 123),
            lambda d: d['jobs']['mirror']['steps'][0].pop('with'),
            lambda d: d['jobs']['mirror']['steps'][0].__setitem__('with', 'bad'),
            lambda d: d['jobs']['mirror']['steps'][0]['with'].__setitem__('persist-credentials', True),
            lambda d: d['jobs']['mirror']['steps'][0]['with'].pop('persist-credentials'),
            lambda d: d['jobs']['mirror']['steps'][0]['with'].__setitem__('fetch-depth', 0),
            lambda d: d['jobs']['mirror']['steps'][0].__setitem__('run', 'echo both'),
            lambda d: d['jobs']['mirror']['steps'][1].__setitem__('with', {'k': 'v'}),
            lambda d: d['jobs']['mirror']['steps'][1].pop('run'),
            lambda d: d['jobs']['mirror']['steps'][1].__setitem__('run', None),
            lambda d: d['jobs']['mirror']['steps'][1].__setitem__('run', 'echo ${{ github.sha }}'),
        ]
        for idx, mutate in enumerate(mutations):
            doc = copy.deepcopy(base_doc)
            mutate(doc)
            self.assertTrue(gate.ci_images_mirror_problems(doc), f'mutation {idx} unexpectedly passed')

    def test_spoof_workflow_validates_mirror_shape_and_refuses_workflow_run_exemption(self):
        # Valid mirror workflow pinned to template passes check_name_spoofing
        tree = gate.MemTree(gate_support.with_ci_baselines({
            WORKFLOW_PATH: TEMPLATE_TEXT,
            TEMPLATE_PATH: TEMPLATE_TEXT,
        }))
        rep = gate.Report()
        gate.check_name_spoofing(
            tree,
            rep,
            sonar_templates={WORKFLOW_PATH: gate.Templates(TEMPLATE_TEXT, None)},
        )
        self.assertEqual(rep.findings, [])

        # workflow_run on ci-images-mirror.yml is rejected by BOTH ci_images_mirror_problems AND _spoof_triggers
        bad_wf = TEMPLATE_TEXT.replace(
            '  workflow_dispatch: {}',
            '  workflow_run:\n    workflows: [oc-sandbox sonar coverage]\n    types: [completed]',
        )
        bad_tree = gate.MemTree(gate_support.with_ci_baselines({
            WORKFLOW_PATH: bad_wf,
            TEMPLATE_PATH: TEMPLATE_TEXT,
        }))
        rep = gate.Report()
        gate.check_name_spoofing(
            bad_tree,
            rep,
            sonar_templates={WORKFLOW_PATH: gate.Templates(bad_wf, None)},
        )
        self.assertTrue(any(f[0] == 'WF-SPOOF' and 'workflow_run' in f[2] for f in rep.findings), rep.findings)
        self.assertTrue(any(f[0] == 'WF-SPOOF' and 'trigger must be exactly push' in f[2] for f in rep.findings), rep.findings)

        # Bad staged template copy is rejected by _check_pinned_copy using ci_images_mirror_problems
        bad_tpl_tree = gate.MemTree({TEMPLATE_PATH: bad_wf})
        rep = gate.Report()
        gate.check_pinned_files(bad_tpl_tree, rep, lambda p: gate.Templates(TEMPLATE_TEXT, None))
        self.assertTrue(any(f[0] == 'SA-PIN' and f[1] == TEMPLATE_PATH for f in rep.findings), rep.findings)


class MirrorCodePinsTests(unittest.TestCase):
    def test_real_mirror_code_pins_schema_and_tree_integrity(self):
        self.assertEqual(set(gate.MIRROR_CODE_PINS), {gate.MIRROR_CODE_ENTRY, gate.MIRROR_MANIFEST_PATH})
        for path, versions in gate.MIRROR_CODE_PINS.items():
            self.assertIsInstance(versions, tuple, path)
            self.assertEqual(len(versions), 2, path)
            accepted = set()
            for slot in versions:
                if slot is None:
                    continue
                self.assertIsInstance(slot, tuple, path)
                self.assertEqual(len(slot), 2, path)
                digest, mode = slot
                self.assertRegex(digest, HEX_64_RE, path)
                self.assertEqual(mode, '100644', path)
                accepted.add(digest)
            self.assertTrue(accepted, f'{path} has no admitted digest')
            disk_path = ROOT / path
            if disk_path.exists():
                self.assertIn(sha(disk_path.read_bytes()), accepted, path)

    def test_mirror_code_pins_enforce_exact_hash_mode_deletion_and_stdlib_only(self):
        good_py = 'import json\nimport re\nfrom pathlib import Path\nPAT = re.compile(r"ok")\n'
        good_json = '{"schema": 1}\n'
        pins = {
            gate.MIRROR_CODE_ENTRY: (None, (sha(good_py), '100644')),
            'tools/ci_images.json': (None, (sha(good_json), '100644')),
        }

        # Matching staged files pass (including legitimate re.compile), while unbundled next-only SONAR_CODE_PINS stays refused
        head = gate.MemTree({gate.MIRROR_CODE_ENTRY: good_py, 'tools/ci_images.json': good_json})
        rep = gate.Report()
        gate.check_pinned_code(head, rep, pins={}, mirror_pins=pins)
        self.assertEqual(rep.findings, [])

        sonar_next_only = {'tools/ci/new_file.py': (None, (sha(good_py), '100644'))}
        rep = gate.Report()
        gate.check_pinned_code(gate.MemTree({'tools/ci/new_file.py': good_py}), rep, pins=sonar_next_only, mirror_pins={})
        self.assertTrue(any(f[0] == 'SA-CODE' and f[1] == 'tools/ci/new_file.py' for f in rep.findings), rep.findings)

        # Tampered manifest fails SA-CODE
        bad_head = gate.MemTree({gate.MIRROR_CODE_ENTRY: good_py, 'tools/ci_images.json': '{"schema": 2}\n'})
        rep = gate.Report()
        gate.check_pinned_code(bad_head, rep, pins={}, mirror_pins=pins)
        self.assertTrue(any(f[0] == 'SA-CODE' and f[1] == 'tools/ci_images.json' for f in rep.findings), rep.findings)

        # Deletion of a pinned mirror file in base fails pinned_code_kept
        base = gate.MemTree({gate.MIRROR_CODE_ENTRY: good_py, 'tools/ci_images.json': good_json})
        empty = gate.MemTree({})
        rep = gate.Report()
        gate.pinned_code_kept(base, empty, rep, pins={}, mirror_pins=pins)
        self.assertEqual({f[1] for f in rep.findings}, {gate.MIRROR_CODE_ENTRY, 'tools/ci_images.json'})

        # Stdlib-only closure rejects local imports, dynamic-loader stdlib, relative imports,
        # dynamic loader builtins/attrs, NUL bytes, non-UTF-8 bytes, RecursionError, bad syntax, and bad mode
        bad_cases = [
            ('local import', ('100644', 'import oc_controller\n')),
            ('from local import', ('100644', 'from oc_openai import broker\n')),
            ('relative import', ('100644', 'from . import helper\n')),
            ('bare __import__', ('100644', '__import__("os")\n')),
            ('bare eval', ('100644', 'eval("1")\n')),
            ('bare exec', ('100644', 'exec("x = 1")\n')),
            ('bare compile', ('100644', 'compile("1", "<x>", "eval")\n')),
            ('bare __builtins__', ('100644', 'x = __builtins__\n')),
            ('attr __import__', ('100644', 'obj.__import__("os")\n')),
            ('attr eval', ('100644', 'obj.eval("1")\n')),
            ('attr exec', ('100644', 'obj.exec("x = 1")\n')),
            ('attr compile', ('100644', 'obj.compile("1", "<x>", "eval")\n')),
            ('attr __builtins__', ('100644', 'x = obj.__builtins__\n')),
            ('nul byte', ('100644', b'import os\n\x00')),
            ('invalid utf8', ('100644', b'\xff\xfe')),
            ('bad syntax', ('100644', 'def (\n')),
            ('exec mode', ('100755', good_py)),
        ]
        self.assertTrue(
            {'_imp', '_frozen_importlib', '_frozen_importlib_external', '_pickle'} <= gate.MIRROR_FORBIDDEN_STDLIB
        )
        for mod in sorted(gate.MIRROR_FORBIDDEN_STDLIB):
            bad_cases.append((f'import {mod}', ('100644', f'import {mod}\n')))
            bad_cases.append((f'from {mod}', ('100644', f'from {mod} import x\n')))
        for label, entry in bad_cases:
            t = gate.MemTree({gate.MIRROR_CODE_ENTRY: entry})
            self.assertTrue(gate.mirror_stdlib_problems(t), label)
        with mock.patch.object(gate.ast, 'parse', side_effect=RecursionError('max depth')):
            self.assertTrue(gate.mirror_stdlib_problems(gate.MemTree({gate.MIRROR_CODE_ENTRY: good_py})))
        rep = gate.Report()
        gate.check_pinned_code(
            gate.MemTree({gate.MIRROR_CODE_ENTRY: ('100644', 'import oc_controller\n')}),
            rep,
            pins={},
            mirror_pins={},
        )
        self.assertTrue(any(f[0] == 'SA-CODE' and f[1] == gate.MIRROR_CODE_ENTRY for f in rep.findings), rep.findings)

    def test_mirror_code_pins_and_workflow_changes_reported_as_sa_changed(self):
        base = gate.MemTree({gate.TOOLS_GATE_PY: ('100644', GATE_SOURCE)})
        text = GATE_SOURCE.decode('utf-8')
        old_hash = gate.MIRROR_CODE_PINS['tools/ci_images.json'][1][0]
        changed = text.replace(old_hash, 'f' * 64, 1)
        head = gate.MemTree({gate.TOOLS_GATE_PY: ('100644', changed.encode('utf-8'))})
        rows = gate._pinned_code_changes(base, head)
        self.assertTrue(any(r[0] == 'tools/ci_images.json' and r[2] == 'table' for r in rows), rows)

        broken = text.replace('MIRROR_CODE_PINS = {', 'MIRROR_CODE_PINS = []\n_BROKEN_MIRROR = {', 1)
        broken_head = gate.MemTree({gate.TOOLS_GATE_PY: ('100644', broken.encode('utf-8'))})
        rows = gate._pinned_code_changes(base, broken_head)
        self.assertTrue(any(r[0] == gate.TOOLS_GATE_PY and 'mirror pin table' in r[1] for r in rows), rows)

        # Direct mirror code file change reports CI image mirror workflow meaning
        file_base = gate.MemTree({'tools/ci_images.json': ('100644', b'{"schema":1}\n')})
        file_head = gate.MemTree({'tools/ci_images.json': ('100644', b'{"schema":2}\n')})
        file_rows = gate._pinned_file_changes(file_base, file_head)
        self.assertEqual(len(file_rows), 1)
        self.assertIn('the CI image mirror workflow', file_rows[0][3])

        # Pinned workflow and template changes report the mirror workflow label, not Sonar
        wf_base = gate.MemTree({WORKFLOW_PATH: TEMPLATE_TEXT, TEMPLATE_PATH: TEMPLATE_TEXT})
        wf_head = gate.MemTree({WORKFLOW_PATH: TEMPLATE_TEXT + '# edit\n', TEMPLATE_PATH: TEMPLATE_TEXT + '# edit\n'})
        wf_rows = gate.pinned_changes(wf_base, wf_head)
        by_path = {r[0]: r[3] for r in wf_rows}
        self.assertIn('the CI image mirror workflow', by_path[WORKFLOW_PATH])
        self.assertNotIn('Sonar', by_path[WORKFLOW_PATH])
        self.assertIn('the CI image mirror workflow', by_path[TEMPLATE_PATH])
        self.assertNotIn('Sonar', by_path[TEMPLATE_PATH])

        # Mode-only change on mirror copy preserves mirror label too
        mode_base = gate.MemTree({TEMPLATE_PATH: ('100755', TEMPLATE_TEXT)})
        mode_head = gate.MemTree({TEMPLATE_PATH: ('100644', TEMPLATE_TEXT)})
        mode_rows = gate.pinned_changes(mode_base, mode_head)
        self.assertEqual(len(mode_rows), 1)
        self.assertIn('the CI image mirror workflow', mode_rows[0][3])
        self.assertNotIn('Sonar', mode_rows[0][3])

    def test_cancel_in_progress_literal_stays_below_sonar_duplicate_threshold(self):
        source = (ROOT / gate.TOOLS_GATE_PY).read_text(encoding='utf-8')
        counts = Counter(node.value for node in ast.walk(ast.parse(source))
                         if isinstance(node, ast.Constant) and isinstance(node.value, str))
        self.assertEqual(counts[gate.CANCEL_IN_PROGRESS], 1)

    def test_mirror_stdlib_problems_has_no_redundant_exception_subclasses(self):
        tree = ast.parse((ROOT / gate.TOOLS_GATE_PY).read_text(encoding='utf-8'))
        func = next(n for n in tree.body
                    if isinstance(n, ast.FunctionDef) and n.name == 'mirror_stdlib_problems')
        exc_types = {
            'UnicodeDecodeError': UnicodeDecodeError,
            'SyntaxError': SyntaxError,
            'ValueError': ValueError,
            'RecursionError': RecursionError,
        }
        redundant = []
        for node in ast.walk(func):
            if isinstance(node, ast.ExceptHandler) and isinstance(node.type, ast.Tuple):
                caught = [exc_types[e.id] for e in node.type.elts
                          if isinstance(e, ast.Name) and e.id in exc_types]
                redundant.extend(
                    (c1.__name__, c2.__name__)
                    for i, c1 in enumerate(caught) for j, c2 in enumerate(caught)
                    if i != j and issubclass(c1, c2)
                )
        self.assertEqual(redundant, [])


if __name__ == '__main__':
    unittest.main()
