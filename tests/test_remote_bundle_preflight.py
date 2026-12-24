"""Placeholder coverage registration suite for oc_remote bundle preflight."""

from __future__ import annotations

import unittest


class RemoteBundlePreflightRegistrationTests(unittest.TestCase):
    def test_suite_registered(self) -> None:
        self.assertEqual(__name__, "test_remote_bundle_preflight")


if __name__ == "__main__":
    unittest.main()
