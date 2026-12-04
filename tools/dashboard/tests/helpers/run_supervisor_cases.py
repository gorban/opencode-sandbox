"""Run tests/supervisor_cases.py in a fresh interpreter: `run_supervisor_cases.py` (the process lifetime cases need a process with no other
children). Exit status 0 when at least ten cases ran and all passed."""
import os
import sys

# The repository root is this file's own: tools/dashboard/tests/helpers/<file> is five directories below it. Nothing here takes a
# root from argv or a configuration file, and the root found must be the one the executor's table names.
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))))
sys.path.append(ROOT)
from tools.dashboard import box  # noqa: E402

if box.lane_root() != ROOT:
    sys.stderr.write('refused: this helper is not in the repository the executor names\n')
    sys.exit(2)
import unittest  # noqa: E402

suite = unittest.defaultTestLoader.loadTestsFromName('tools.dashboard.tests.supervisor_cases')
result = unittest.TextTestRunner(verbosity=1).run(suite)
sys.exit(0 if result.wasSuccessful() and result.testsRun >= 10 else 1)
