"""Placeholder coverage registration suite for oc_remote session wiring."""

from __future__ import annotations

import unittest


class RemoteSessionRegistrationTests(unittest.TestCase):
    def test_suite_registered(self) -> None:
        self.assertEqual(__name__, "test_remote_session")


if __name__ == "__main__":
    unittest.main()
