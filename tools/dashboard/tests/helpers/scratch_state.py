"""`scratch_state.py`: the scratch directories this process's registry holds when box.py has been imported (those a parent handed over through the
environment and this process re-verified) and what it dropped, as one JSON line. The parent compares it with what it recorded."""
import json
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

print(json.dumps({'scratch': sorted(box.registry_contents()['scratch']), 'dropped': [list(item) for item in box.SCRATCH_DROPPED]}))
