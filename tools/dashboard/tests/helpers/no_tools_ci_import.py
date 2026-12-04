"""`no_tools_ci_import.py REPO`: toolchain.validate and ci_notices of REPO (a repository the test made) run with every import of tools.ci blocked;
prints `ok`."""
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


class Block:
    def find_spec(self, name, path=None, target=None):
        if name == 'tools.ci' or name.startswith('tools.ci.'):
            raise ImportError('blocked ' + name)


sys.meta_path.insert(0, Block())
from tools.dashboard import toolchain as tc  # noqa: E402

tc.validate(sys.argv[1])
tc.ci_notices(sys.argv[1])
print('ok')
