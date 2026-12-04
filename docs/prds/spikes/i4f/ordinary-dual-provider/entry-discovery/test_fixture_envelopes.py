"""Offline socketpair and encoding controls for the isolated rehearsal source."""

from dataclasses import replace
import json
import os
import socket
import time
import unittest

from fixture_case import FixtureRefused
from fixture_client import _bootstrap
from fixture_display import decode_display, encode_display
from fixture_peer import live_and_empty, wait_readable
from fixture_scope import _mounts
from oc_providers.catalog import (
    DiscoveryBilling, DiscoveryCatalog, DiscoveryRow, DiscoverySuggestionStatus, DiscoveryTarget,
)
from oc_providers.ordinary_discovery_config import StockDiscoveryConfig, _encode_config
from oc_providers.ordinary_entry_codec import encode_ordinary_launch_intent, parse_ordinary_launch_args


def _cutoff():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME) + 2_000_000_000


def _display():
    row = DiscoveryRow(
        DiscoveryTarget("google", "personal", "model-common"), "google--personal",
        "model-common - google/personal", DiscoveryBilling.NO_CHARGE, DiscoveryBilling.NO_CHARGE,
    )
    catalog = DiscoveryCatalog((row,), (), None, DiscoverySuggestionStatus.ABSENT)
    return StockDiscoveryConfig(_encode_config(catalog), catalog)


class FixtureEnvelopeTests(unittest.TestCase):
    def test_exact_bootstrap_uses_fixed_approved_record(self):
        intent = encode_ordinary_launch_intent(parse_ordinary_launch_args(("--mini",)))
        raw = json.dumps(
            {"attempt": "attempt-a", "cutoff_ns": _cutoff(), "intent": intent.decode("ascii")},
            separators=(",", ":"),
        ).encode("ascii")
        self.assertEqual(_bootstrap(raw).approved_record, intent)
        duplicate_attempt = raw.replace(b'"attempt":', b'"attempt":"crossed","attempt":', 1)
        with self.assertRaises(FixtureRefused):
            _bootstrap(duplicate_attempt)

    def test_private_display_retains_hidden_metadata_and_exact_config(self):
        display = _display()
        alternate = replace(display, catalog=replace(
            display.catalog, rows=(replace(display.catalog.rows[0], credit=DiscoveryBilling.KNOWN_CHARGE),),
        ))
        for result in (display, alternate):
            with self.subTest(credit=result.catalog.rows[0].credit):
                self.assertEqual(decode_display(encode_display(result)), result)
        self.assertNotEqual(encode_display(display), encode_display(alternate))

    def test_private_display_refuses_mismatched_catalog_and_trailing_record(self):
        display = _display()
        mismatched_display = replace(display, config_bytes=b"{}")
        with self.assertRaises(FixtureRefused):
            encode_display(mismatched_display)
        trailing_record = encode_display(display) + b"[]"
        with self.assertRaises(FixtureRefused):
            decode_display(trailing_record)

    def test_live_peer_with_zero_byte_packet_is_readable_and_refuses_guard(self):
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        self.addCleanup(os.close, writer)
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with left, right:
            self.assertTrue(live_and_empty(left, reader))
            self.assertEqual(right.send(b""), 0)
            wait_readable(left, reader, _cutoff())
            self.assertFalse(live_and_empty(left, reader))
            self.assertEqual(left.recv(1), b"")
            self.assertTrue(live_and_empty(left, reader))

    def test_closed_endpoint_and_retired_peer_refuse_separately(self):
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with left, right:
            try:
                right.shutdown(socket.SHUT_RDWR)
                self.assertFalse(live_and_empty(left, reader))
                cutoff = _cutoff()
                with self.assertRaises(FixtureRefused):
                    wait_readable(left, reader, cutoff)
            finally:
                os.close(writer)
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with left, right:
            self.assertFalse(live_and_empty(left, reader))

    def test_mount_inventory_refuses_shared_or_stacked_client_mount(self):
        private = "12 1 0:9 / /usr/libexec ro,nosuid - tmpfs none rw\n"
        self.assertEqual(_mounts(private)["/usr/libexec"], {"ro", "nosuid"})
        shared = private.replace(" - ", " shared:9 - ")
        with self.assertRaises(FixtureRefused):
            _mounts(shared)
        with self.assertRaises(FixtureRefused):
            _mounts(private + private)
