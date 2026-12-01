"""The copied supervisor is the original plus a header; its process-lifetime behaviour is checked in a clean interpreter."""

import ast
import hashlib
from pathlib import Path
import sys
import unittest

from tools.dashboard.supervisor import CheckError
from tools.dashboard import box

ROOT = Path(__file__).resolve().parents[3]
ORIGINAL_SHA256 = '3c12ded90ac598a165fcdb3d65fbb722e3e14aa072d90a49ca0f28129f5d2bfb'


class CopyTests(unittest.TestCase):
    def test_the_copy_is_the_original_after_its_header(self):
        data = (ROOT / 'tools/dashboard/supervisor.py').read_bytes()
        lines = data.split(b'\n')
        header = 0
        while lines[header].startswith(b'# '):
            header += 1
        self.assertGreaterEqual(header, 3)
        self.assertEqual(hashlib.sha256(b'\n'.join(lines[header:])).hexdigest(), ORIGINAL_SHA256)

    def test_the_header_names_the_origin_commit_and_blob(self):
        from tools.dashboard import toolchain as tc
        text = (ROOT / 'tools/dashboard/supervisor.py').read_text()
        self.assertIn(tc.ORIGIN_COMMIT, text)
        self.assertIn(tc.ORIGIN_BLOBS['tools/ci/supervisor.py'], text)
        self.assertIn(tc.ORIGIN_COMMIT, (ROOT / 'tools/dashboard/toolchain.py').read_text())

    def test_nothing_is_imported_from_tools_ci(self):
        for name in ('supervisor.py', 'toolchain.py', 'treehash.py'):
            tree = ast.parse((ROOT / 'tools/dashboard' / name).read_text())
            imported = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom):
                    imported.add(node.module or '')
            self.assertFalse([item for item in imported if item.split('.')[:2] == ['tools', 'ci']], name)

    def test_checkerror_carries_a_status(self):
        self.assertEqual(CheckError('x').status, 1)
        self.assertEqual(CheckError('x', 124).status, 124)
        self.assertTrue(issubclass(CheckError, RuntimeError))


class CleanProcessTests(unittest.TestCase):
    def test_lifetime_and_ownership_cases_in_a_fresh_interpreter(self):
        helper = ROOT / 'tools' / 'dashboard' / 'tests' / 'helpers' / 'run_supervisor_cases.py'
        result = box.run_program(['/usr/bin/python3', '-I', '-B', str(helper)], cwd=ROOT, capture_output=True,
                                 text=True, timeout=240, check=False)
        self.assertEqual(result.returncode, 0, result.stderr[-3000:])


if __name__ == '__main__':
    unittest.main()
