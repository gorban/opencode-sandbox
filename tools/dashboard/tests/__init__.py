"""Tests of tools/dashboard. Importing this package latches the real host: a stubbed test may never start the real distrobox-host-exec
or the real Podman (box.py's executor refuses unless a fake host is installed, or OC_DASHBOARD_PODMAN=1 was set when the process started
for the real-Podman probes). box.py reads both variables once, at its import, so they are set here before box.py is imported; a process
that imported box.py earlier is refused. The executor puts the latch (and the log named below) into the environment of every child.
Every start of the real host, and every refusal, is appended to the file OC_DASHBOARD_REAL_HOST_LOG, which the last test reads."""
import atexit
import os
import tempfile

TEMP_AT_START = frozenset(os.listdir(tempfile.gettempdir()))          # what the temporary directory held before the suite: tests/test_zzz_scratch_clean.py compares the end with it
os.environ['OC_DASHBOARD_NO_REAL_HOST'] = '1'
if not os.environ.get('OC_DASHBOARD_REAL_HOST_LOG'):
    _fd, _log = tempfile.mkstemp(prefix='oc-dashboard-real-host-log-')
    os.close(_fd)
    os.environ['OC_DASHBOARD_REAL_HOST_LOG'] = _log
    atexit.register(lambda: os.path.exists(_log) and os.unlink(_log))

from tools.dashboard import box as _box          # noqa: E402  (after the environment above: box.py reads it once, at import)

if os.environ.get('OC_DASHBOARD_PODMAN') != '1' and not _box.latch_active():
    raise ImportError('box.py was imported before tests/__init__.py set OC_DASHBOARD_NO_REAL_HOST=1: start the process through '
                      'tools/dashboard/tests/run.py or `python3 -m unittest` from the repository root')

# ---- No test may leave a child process behind: the guard is tests/child_guard.py, kept apart so this file stays the latch setter only -------
from tools.dashboard.tests import child_guard          # noqa: E402


def load_tests(loader, standard_tests, pattern):
    """Called by `unittest discover` (and tests/run.py) for this package: the discovered tests, each module followed by its child check."""
    return child_guard.guarded_suite(loader, pattern, __name__, os.path.dirname(os.path.abspath(__file__)))
