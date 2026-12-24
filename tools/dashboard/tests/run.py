"""Run every tools/dashboard test: /usr/bin/python3 -I -B tools/dashboard/tests/run.py"""
import os
import pathlib
import sys
import unittest

os.environ['OC_DASHBOARD_NO_REAL_HOST'] = '1'     # a stubbed test never starts the real host (box.py's executor refuses; read once, at its import)

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))


def main() -> int:
    suite = unittest.defaultTestLoader.discover(
        str(ROOT / 'tools' / 'dashboard' / 'tests'), pattern='test_*.py', top_level_dir=str(ROOT))
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == '__main__':
    sys.exit(main())
