"""The process tree the supervisor cases start (a file of the repository: box.py's guard runs interpreters only on such files)."""
import os
from pathlib import Path
import signal
import sys
import time

root, mode = Path(sys.argv[1]), sys.argv[2]
if mode == 'second':
    (root / 'second-started').touch()
    raise SystemExit(0)
if mode in ('success', 'nonzero'):
    child = os.fork()
    if child == 0:
        os._exit(0)
    os.waitpid(child, 0)
    raise SystemExit(7 if mode == 'nonzero' else 0)

def ready(name):
    pending = root / (name + '.tmp')
    pending.touch()
    pending.rename(root / name)

bridge = os.fork()
if bridge == 0:
    os.setsid()
    if os.fork() != 0:
        os._exit(0)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    ready('detached')
    time.sleep(20)
    os._exit(0)
os.waitpid(bridge, 0)
deadline = time.monotonic() + 20
while time.monotonic() < deadline and not (root / 'detached').exists():
    time.sleep(0.02)
ready('primary')
while time.monotonic() < deadline and not (root / 'finish-primary').exists():
    time.sleep(0.02)
