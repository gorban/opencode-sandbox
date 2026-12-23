"""A tree hasher that follows links and opens every path (the control of test_treehash: it hangs on a fifo). `naive_hasher.py DIR`."""
import hashlib
import os
import sys

digest = hashlib.sha256()
for directory, names, files in os.walk(sys.argv[1], followlinks=True):
    names.sort()
    for name in sorted(files):
        try:
            with open(os.path.join(directory, name), 'rb') as stream:
                digest.update(stream.read())
        except OSError:
            pass
print(digest.hexdigest())
