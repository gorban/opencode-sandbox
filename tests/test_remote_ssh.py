"""Placeholder coverage registration suite for oc_remote SSH transport."""

from __future__ import annotations

import unittest


class RemoteSshRegistrationTests(unittest.TestCase):
    def test_suite_registered(self) -> None:
        self.assertEqual(__name__, "test_remote_ssh")


if __name__ == "__main__":
    unittest.main()
