"""Send a single real SIGINT to this probe's parent when it requests one."""
import os
import signal
import sys


def main():
    parent = os.getppid()
    if parent <= 1 or os.environ.get('OC_DASHBOARD_NO_REAL_HOST') != '1':
        return 2
    fd = os.pidfd_open(parent)
    try:
        if sys.stdin.buffer.read(1) != b'!' or os.getppid() != parent:
            return 2
        signal.pidfd_send_signal(fd, signal.SIGINT)
    finally:
        os.close(fd)
    return 0


if __name__ == '__main__':
    sys.exit(main())
