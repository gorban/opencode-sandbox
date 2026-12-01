"""A probe server that answers the first line with text that is not JSON and then waits."""
import sys
import time

sys.stdin.buffer.readline()
sys.stdout.buffer.write(b"not json\n")
sys.stdout.buffer.flush()
time.sleep(30)
