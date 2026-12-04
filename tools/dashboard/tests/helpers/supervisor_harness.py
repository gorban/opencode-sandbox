"""`supervisor_harness.py SCRATCH MODE`: toolchain.run_supervised over two runs of supervisor_fixture.py (the lifetime cases of
supervisor_cases.py)."""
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
from pathlib import Path  # noqa: E402

from tools.dashboard import toolchain as tc  # noqa: E402

root, mode = Path(sys.argv[1]), sys.argv[2]
FIXTURE = os.path.join(ROOT, 'tools', 'dashboard', 'tests', 'helpers', 'supervisor_fixture.py')


def phase(supervisor):
    for name in ('first', 'second'):
        command = ('/usr/bin/python3', '-I', '-B', FIXTURE, str(root), mode if name == 'first' else 'second')
        tc.run(command, {'PATH': '/usr/bin:/bin'}, 1.5 if mode == 'timeout' else 12, supervisor, scratch=root, cwd=root)


raise SystemExit(tc.run_supervised(phase))
