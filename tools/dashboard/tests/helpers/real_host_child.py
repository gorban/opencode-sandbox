"""`real_host_child.py`: a child process that tries to reach the real host through box.py's executor. With the latch inherited it is
refused and the attempt is appended to the file OC_DASHBOARD_REAL_HOST_LOG names; prints `refused` or `started`."""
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

try:
    box.run_command(box.host_command([box.PODMAN, 'ps'], wrapper=True), timeout=5)
except box.BoxError:
    print('refused')
else:
    print('started')
