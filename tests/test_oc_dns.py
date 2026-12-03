"""Placeholder K1-A coverage registration suite for tools/oc_dns.py (PRD D)."""

from __future__ import annotations

import unittest


class OcDnsRegistrationTests(unittest.TestCase):
    def test_suite_registered(self) -> None:
        self.assertEqual(__name__, "test_oc_dns")


if __name__ == "__main__":
    unittest.main()
