"""Offline contract checks for the guest acquisition firewall text."""

import unittest

from peer_acquisition_firewall import render_firewall


def _render(**overrides):
    pins = {
        "acquisition_uid": 33001,
        "proxy_uid": 33002,
        "proxy_address": "127.0.0.1",
        "proxy_port": 32181,
        "origin_addresses": ("2606:4700::1111", "8.8.8.8", "1.1.1.1"),
    }
    pins.update(overrides)
    return render_firewall(**pins)


class AcquisitionFirewallTests(unittest.TestCase):
    def test_exact_output_policy_preserves_unrelated_traffic(self):
        # The local proxy destination drop follows the only authorized SYN path.
        # Both dedicated UIDs then get their own family-independent terminal drop.
        expected = (
            "table inet oc_peer_acquisition {\n"
            "    chain output {\n"
            "        type filter hook output priority filter; policy accept;\n"
            '        meta skuid 33001 oifname "lo" ip saddr 127.0.0.0/8 '
            "ip daddr 127.0.0.1 tcp dport 32181 ct direction original ct state { new, established } accept\n"
            "        ip daddr 127.0.0.1 tcp dport 32181 drop\n"
            "        meta skuid 33001 drop\n"
            '        meta skuid 33002 oifname "lo" ip saddr 127.0.0.1 '
            "ip daddr 127.0.0.0/8 tcp sport 32181 ct direction reply ct state established accept\n"
            "        meta skuid 33002 ip daddr 1.1.1.1 tcp dport 443 "
            "ct direction original ct state { new, established } accept\n"
            "        meta skuid 33002 ip daddr 8.8.8.8 tcp dport 443 "
            "ct direction original ct state { new, established } accept\n"
            "        meta skuid 33002 ip6 daddr 2606:4700::1111 tcp dport 443 "
            "ct direction original ct state { new, established } accept\n"
            "        meta skuid 33002 drop\n"
            "    }\n"
            "}\n"
        )
        self.assertEqual(_render(), expected)

    def test_origin_order_does_not_change_output(self):
        self.assertEqual(_render(), _render(origin_addresses=("1.1.1.1", "2606:4700::1111", "8.8.8.8")))

    def test_all_ipv6_egress_stays_closed_without_ipv6_pin(self):
        policy = _render(origin_addresses=("1.1.1.1",))
        self.assertNotIn(" ip6 ", policy)
        self.assertIn("meta skuid 33001 drop", policy)
        self.assertIn("meta skuid 33002 drop", policy)

    def test_rejects_invalid_identity_and_port_pins(self):
        cases = (
            {"acquisition_uid": 0},
            {"acquisition_uid": False},
            {"proxy_uid": "33002"},
            {"proxy_uid": 33001},
            {"proxy_uid": 2**32 - 1},
            {"proxy_uid": -1},
            {"proxy_port": True},
            {"proxy_port": 443},
            {"proxy_port": 65536},
        )
        for pins in cases:
            with self.subTest(pins=pins):
                with self.assertRaises(ValueError):
                    _render(**pins)

    def test_rejects_invalid_loopback_pins(self):
        for pin in ("::1", "localhost", "0.0.0.0", "127.0.0.01", "127.0.0.1/32", "127.0.0.1\n", "1.1.1.1"):
            with self.subTest(pin=pin):
                with self.assertRaises(ValueError):
                    _render(proxy_address=pin)

    def test_rejects_unclosed_origin_sets(self):
        for pins in ((), ["1.1.1.1"], ("1.1.1.1",) * 129, ("1.1.1.1", "1.1.1.1")):
            with self.subTest(pins=pins):
                with self.assertRaises(ValueError):
                    _render(origin_addresses=pins)

    def test_rejects_nonpublic_or_noncanonical_origins(self):
        forbidden = (
            "127.0.0.1", "169.254.169.254", "10.10.0.1", "224.0.0.1", "100.64.0.1", "240.0.0.1",
            "192.0.2.1", "::1", "ff02::1", "fc00::1", "::ffff:101:101", "64:ff9b::101:101", "2002::1",
            "2606:4700::1111%lo", "2606:4700:0:0:0:0:0:1111", "registry.example.org", "1.1.1.0/24", 1,
        )
        for pin in forbidden:
            with self.subTest(pin=pin):
                with self.assertRaises(ValueError):
                    _render(origin_addresses=(pin,))


if __name__ == "__main__":
    unittest.main()
