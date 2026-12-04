"""The driver of the real-Podman probes of box.py (run only with OC_DASHBOARD_PODMAN=1): `podman_driver.py CONFIG.json` (a file of a scratch directory of the parent: no `root` in it) runs box.main
as a child process (real wrapper, real Podman, real signals) whose Node root holds a shell script at bin/node (cat, or an echo of its
arguments) instead of Node, so no Node and no package code is needed. Everything else is the real launcher: the exact argv, the lock,
the reaper, the create, inspect and start of the box, the relay wiring, the cleanup."""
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
import json  # noqa: E402
import pathlib  # noqa: E402
from unittest import mock  # noqa: E402

from tools.dashboard import images, mcp_filter, toolchain  # noqa: E402
from tools.dashboard.tests import box_support as support  # noqa: E402

with open(sys.argv[1]) as stream:
    cfg = json.load(stream)
if 'root' in cfg:
    sys.stderr.write('refused: a configuration does not name the repository root\n')
    sys.exit(2)
patches = [
    mock.patch.object(box, 'REPO_ROOT', pathlib.Path(cfg['repo'])),
    mock.patch.object(box, 'PRELOAD_SHA256', cfg['preload_sha']),
    mock.patch.object(box, 'default_persistent', lambda: cfg['base']),          # the probe's own persistent directory (the real HOME stays: Podman's storage)
    mock.patch.object(toolchain, 'persistent_dir', lambda: pathlib.Path(cfg['base'])),
    mock.patch.object(toolchain, 'node_dir', lambda verify='full': pathlib.Path(cfg['node'])),
    mock.patch.object(images, 'local_record', lambda kind, **kw: {'id': cfg['image']}),
    mock.patch.object(images, 'verify', lambda kind, **kw: {'id': cfg['image']}),
    mock.patch.object(mcp_filter, 'relay', support.passthrough_relay),
]
for patch in patches:
    patch.start()
os.chdir(cfg['app'])
status = box.main(cfg['argv'])
sys.stdout.flush()
os._exit(status)
