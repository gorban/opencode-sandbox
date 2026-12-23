"""A probe server for the standalone filter runner: answers every request that has an id with an empty result."""
import json
import sys

for raw in sys.stdin.buffer:
    m = json.loads(raw)
    if "id" in m:
        sys.stdout.buffer.write(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {}}).encode() + b"\n")
        sys.stdout.buffer.flush()
