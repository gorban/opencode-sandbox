"""A probe server that answers the first line with garbage and then waits: the filter must kill it."""
import sys
import time

sys.stdin.buffer.readline()
sys.stdout.buffer.write(b"garbage\n")
sys.stdout.buffer.flush()
time.sleep(30)
