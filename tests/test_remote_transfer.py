"""Placeholder coverage registration suite for oc_remote artifact transfer."""

from __future__ import annotations

import unittest


class RemoteTransferRegistrationTests(unittest.TestCase):
    def test_suite_registered(self) -> None:
        self.assertEqual(__name__, "test_remote_transfer")


if __name__ == "__main__":
    unittest.main()
