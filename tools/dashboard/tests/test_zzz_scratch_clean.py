"""Post-review round N1: the suite leaves no `oc-box-scratch-*` or `oc-box-real-*` directory behind.

After a clean run the container's /tmp held four of them (made by `test_podman_guard` tests that called `box.make_scratch_dir` and never removed the directory). `box.py clean-scratch` removes such a directory after
24 hours, but a test should not need it. This module sorts after every other test; it takes a list of the /tmp directories of the two names when it is imported (discovery imports every module before the first test
runs), and the one test fails, naming each, when a directory made since then by this process (its owner marker records this process) or by anything that left no marker is still there. A test that makes one registers
its removal with `addCleanup` (or removes it itself); `box.make_scratch_dir` records the directory in the registry but does not remove it."""

import json
import os
import pathlib
import re
import tempfile
import unittest

NAME = re.compile(r'oc-box-(real|scratch)-[A-Za-z0-9_]{6,}')
MARKER = '.oc-box-owner'


def listing():
    base = tempfile.gettempdir()
    found = set()
    for entry in os.scandir(base):
        if NAME.fullmatch(entry.name) and entry.is_dir(follow_symlinks=False):
            found.add(entry.path)
    return found


BEFORE = listing()


def owner(path):
    """The PID in the directory's owner marker: None when there is no marker, 0 when it cannot be read."""
    marker = pathlib.Path(path) / MARKER
    try:
        return int(json.loads(marker.read_text())['pid'])
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError):
        return 0


class SuiteLeavesNoScratchDirectory(unittest.TestCase):
    def test_every_scratch_directory_made_by_the_suite_was_removed(self):
        mine = []
        for path in sorted(listing() - BEFORE):
            pid = owner(path)
            if pid in (None, os.getpid()):                       # this process made it, or whatever made it left no marker (a test's own stand-in)
                mine.append(path)
        self.assertEqual(mine, [], 'a test made these directories and did not remove them (addCleanup(shutil.rmtree, path, True))')


if __name__ == '__main__':
    unittest.main()
