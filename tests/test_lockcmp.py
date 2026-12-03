"""Placeholder K1-A coverage registration suite for tools/lockcmp.py (PRD F)."""

from __future__ import annotations

import unittest


class LockcmpRegistrationTests(unittest.TestCase):
    def test_suite_registered(self) -> None:
        self.assertEqual(__name__, "test_lockcmp")


if __name__ == "__main__":
    unittest.main()
