"""The suite leaves nothing in the temporary directory.

After a clean run the container's /tmp held `oc-box-real-*` and `oc-box-scratch-*` directories (tests that called `box.make_scratch_dir` and never removed the directory) and a `fake-account-home-*` directory (made at
import by `test_zzz_home_sentinel` and never removed). `box.py clean-scratch` removes the first kind after 24 hours, but a test should not need it. The package (`tests/__init__.py`) lists the temporary directory before
any test module is imported; this module sorts after every other test, and its one test fails, naming each, when anything is there now that was not then: a directory or a file, whatever its prefix (`oc-box-`,
`fake-account-`, `gate-`, `gen-`, `lr-`, `tmp`, ...), apart from the one file the package itself makes for the real-host log and removes at exit. A test that makes one removes it on every path (`addCleanup`, a context
manager, `addModuleCleanup`, or `atexit` for what is made at import); `box.make_scratch_dir` records a directory in the registry but does not remove it."""

import os
import tempfile
import unittest

from tools.dashboard import tests as suite


def leftovers():
    base = tempfile.gettempdir()
    own = os.environ.get('OC_DASHBOARD_REAL_HOST_LOG', '')
    found = []
    for name in sorted(set(os.listdir(base)) - suite.TEMP_AT_START):
        path = os.path.join(base, name)
        if path == own:
            continue
        found.append(path)
    return found


class SuiteLeavesNothingInTheTemporaryDirectory(unittest.TestCase):
    def test_everything_the_suite_made_in_the_temporary_directory_was_removed(self):
        self.assertEqual(leftovers(), [], 'a test (or a module, at import) made these and did not remove them on every path')

    def test_the_listing_the_check_compares_with_was_taken_before_the_suite(self):
        self.assertIsInstance(suite.TEMP_AT_START, frozenset)
        self.assertTrue(all(isinstance(name, str) for name in suite.TEMP_AT_START))


if __name__ == '__main__':
    unittest.main()
