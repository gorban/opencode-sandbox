"""Verify the native sign-in connector pins the original callback socket."""

from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
import os
from pathlib import Path
import socket
import sys
import tempfile
import time
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.parse import urlencode
import unittest

from oc_google import native_browser
from test_google_auth_offer import offer


class NativeBrowserTest(unittest.TestCase):
    def test_callback_redirect_has_exact_local_shape(self):
        self.assertEqual(native_browser.callback_port(offer(54321)), 54321)
        for port in (1023, 65536, 9222, 8401, 8416):
            with self.subTest(port=port), self.assertRaises(ValueError):
                native_browser.callback_port(offer(54321, redirect_uri=f"http://127.0.0.1:{port}/"))
        for raw in (offer(54321) + "#fragment", offer(54321, redirect_uri="http://localhost:54321/"),
                    offer(54321) + "&" + urlencode({"redirect_uri": "http://127.0.0.1:54321/"})):
            with self.assertRaises(ValueError):
                native_browser.callback_port(raw)

    def test_replacement_listener_receives_no_callback(self):
        with tempfile.TemporaryDirectory() as directory, socket.socket(socket.AF_UNIX) as owner, \
                socket.socket(socket.AF_INET) as native, ThreadPoolExecutor(max_workers=1) as pool:
            path = Path(directory) / "browser.sock"
            owner.bind(str(path))
            owner.listen(1)
            owner.settimeout(3)
            native.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            native.bind(("127.0.0.1", 0))
            native.listen(1)
            native.settimeout(3)
            port = native.getsockname()[1]
            with patch.object(native_browser, "_CONNECTOR", str(path)), \
                    patch.object(native_browser.sys, "stdout", SimpleNamespace(buffer=BytesIO())):
                handoff = pool.submit(native_browser._handoff, offer(port))
                with owner.accept()[0] as control, native.accept()[0] as exact, socket.socket() as replacement:
                    replacement.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                    replacement.bind(("127.0.0.1", port))
                    replacement.listen(1)
                    native.close()
                    replacement.settimeout(.1)
                    exact.settimeout(2)
                    control.settimeout(2)
                    with control.makefile("rb") as stream:
                        self.assertEqual(stream.readline(), offer(port).encode() + b"\n")
                    packet = b"GET /?code=fixture HTTP/1.1\r\n\r\n"
                    control.sendall(packet)
                    self.assertEqual(exact.recv(256), packet)
                    with self.assertRaises(TimeoutError):
                        replacement.accept()
                handoff.result(timeout=3)


class _Owner:
    """An owner channel stand-in that replays scripted receives."""

    def __init__(self, *blocks):
        self.blocks = list(blocks)

    def settimeout(self, _timeout):
        pass

    def recv(self, _size):
        return self.blocks.pop(0) if self.blocks else b""


class NativeBrowserRefusalTest(unittest.TestCase):
    def test_a_link_must_be_bounded_printable_text(self):
        for link in ("", "x" * 8193, "https://accounts.google.com/o/oauth2/v2/auth?a=b c"):
            with self.subTest(size=len(link)), self.assertRaises(ValueError):
                native_browser.callback_port(link)

    def test_the_owner_callback_must_be_one_complete_query_request(self):
        future = time.monotonic() + 5
        self.assertEqual(native_browser._callback(_Owner(b"GET /?code=1 HTTP/1.1\r\n", b"\r\n"), future),
                         b"GET /?code=1 HTTP/1.1\r\n\r\n")
        for owner, deadline in ((_Owner(b"GET /?x"), time.monotonic() - 1), (_Owner(b"GET /?x"), future),
                                (_Owner(b"POST / HTTP/1.1\r\n\r\n"), future),
                                (_Owner(b"GET /?x HTTP/1.1\r\n\r\nextra"), future)):
            with self.subTest(blocks=owner.blocks), self.assertRaises(ValueError):
                native_browser._callback(owner, deadline)

    def test_a_port_without_exactly_one_loopback_listener_gets_no_handoff(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
            with self.assertRaises(ValueError):
                native_browser._handoff(offer(port))

    def handoff_with_owner(self, *, after_callback):
        with tempfile.TemporaryDirectory() as directory, socket.socket(socket.AF_UNIX) as owner, \
                socket.socket(socket.AF_INET) as native, ThreadPoolExecutor(max_workers=1) as pool:
            path = Path(directory) / "browser.sock"
            owner.bind(str(path))
            owner.listen(1)
            owner.settimeout(3)
            native.bind(("127.0.0.1", 0))
            native.listen(1)
            port = native.getsockname()[1]
            with patch.object(native_browser, "_CONNECTOR", str(path)), \
                    patch.object(native_browser.sys, "stdout", SimpleNamespace(buffer=BytesIO())):
                handoff = pool.submit(native_browser._handoff, offer(port))
                with owner.accept()[0] as control, native.accept()[0] as exact:
                    control.settimeout(2)
                    exact.settimeout(2)
                    with control.makefile("rb") as stream:
                        stream.readline()
                    after_callback(control, exact)
                    with self.assertRaises(ValueError):
                        handoff.result(timeout=3)

    def test_the_owner_must_close_without_further_bytes_before_the_deadline(self):
        request = b"GET /?c HTTP/1.1\r\n\r\n"

        def forward_then_extra(control, exact):
            control.sendall(request)
            self.assertEqual(exact.recv(64), request)
            control.sendall(b"X")

        self.handoff_with_owner(after_callback=forward_then_extra)
        clock = iter((0.0, 0.0, 1000.0))
        with patch.object(native_browser.time, "monotonic", side_effect=lambda: next(clock, 1000.0)):
            self.handoff_with_owner(after_callback=lambda control, _exact: control.sendall(request))

    def child(self, ready):
        read_end, write_end = os.pipe()
        os.write(write_end, ready)
        os.close(write_end)
        stdin_read, stdin_write = os.pipe()
        self.addCleanup(os.close, stdin_read)
        return SimpleNamespace(stdin=os.fdopen(stdin_write, "wb"), stdout=os.fdopen(read_end, "rb"),
                               poll=Mock(return_value=None), kill=Mock(), wait=Mock())

    def test_the_browser_helper_waits_for_its_owned_callback_child_to_be_ready(self):
        link = offer(54321)
        child = self.child(b"R")
        with patch.object(native_browser.subprocess, "Popen", return_value=child) as popen:
            native_browser._start_handoff(link)
        self.assertEqual(popen.call_args.args[0][-1], "--owned-callback")
        child.kill.assert_not_called()
        child = self.child(b"X")
        with patch.object(native_browser.subprocess, "Popen", return_value=child), self.assertRaises(ValueError):
            native_browser._start_handoff(link)
        child.kill.assert_called_once_with()
        exited = self.child(b"")
        exited.poll.return_value = 1
        with patch.object(native_browser.subprocess, "Popen", return_value=exited), self.assertRaises(ValueError):
            native_browser._start_handoff(link)
        exited.kill.assert_not_called()

    def test_the_script_exits_nonzero_for_malformed_arguments_or_offers(self):
        code = compile(Path(native_browser.__file__).read_text(), native_browser.__file__, "exec")
        for argv, stdin in ((["browser-offer"], b""), (["browser-offer", "not-a-link"], b""),
                            (["browser-offer", "--owned-callback"], b"no newline"),
                            (["browser-offer", "--owned-callback"], b"not-a-link\n")):
            with self.subTest(argv=argv, stdin=stdin), patch.object(sys, "argv", argv), \
                    patch.object(sys, "stdin", SimpleNamespace(buffer=BytesIO(stdin))), \
                    self.assertRaises(SystemExit) as exited:
                exec(code, {"__name__": "__main__", "__file__": native_browser.__file__})
            self.assertEqual(exited.exception.code, 1)
