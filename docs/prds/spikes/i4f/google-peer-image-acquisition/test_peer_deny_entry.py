"""Synthetic denial entrypoint tests. No socket reaches the kernel."""

from contextlib import ExitStack, redirect_stderr
import errno
import io
import socket
import unittest
from unittest.mock import MagicMock, patch

from peer_guest_identity import GuestIdentityError
import peer_deny_entry as entry
from test_peer_acquisition_plan import _load, _raw, _record


_CONTROL_PORT = 19123
_CONNECT = b"CONNECT example.invalid:443 HTTP/1.1\r\nHost: example.invalid:443\r\n\r\n"


def _fake_socket():
    client = MagicMock()
    client.__enter__.return_value = client
    client.__exit__.return_value = False
    return client


class DenyEntryTests(unittest.TestCase):
    def setUp(self):
        self.patches = ExitStack()
        self.addCleanup(self.patches.close)
        self.raw = _raw(_record())
        self.plan = _load(self.raw)
        self.argv = (self.plan.sha256, str(_CONTROL_PORT))
        self.read_plan = self.patch("_read_plan_bytes", return_value=self.raw)
        self.uid = self.patch("require_unprivileged_uid")
        self.output = self.patch("_write_stdout")
        self.direct = _fake_socket()
        self.direct.connect.side_effect = PermissionError(errno.EPERM, "synthetic drop")
        self.proxy = _fake_socket()
        self.proxy.recv.return_value = b""
        self.new_socket = self.patch("socket.socket", side_effect=(self.direct, self.proxy))
        self.dns = self.patch("socket.getaddrinfo", side_effect=AssertionError("unexpected DNS"))
        self.now = 1.0
        self.patch("time.monotonic", side_effect=lambda: self.now)

    def patch(self, name, **options):
        return self.patches.enter_context(patch(f"peer_deny_entry.{name}", **options))

    def test_exact_two_loopback_actions_and_only_fixed_result(self):
        def connect_proxy(_endpoint):
            self.direct.__exit__.assert_called_once()

        self.proxy.connect.side_effect = connect_proxy
        self.assertEqual(entry.main(self.argv), 0)
        self.uid.assert_called_once_with(self.plan.acquisition_uid)
        self.read_plan.assert_called_once_with()
        self.assertEqual([call.args for call in self.new_socket.call_args_list],
                         [(socket.AF_INET, socket.SOCK_STREAM)] * 2)
        self.direct.connect.assert_called_once_with(("127.0.0.1", _CONTROL_PORT))
        self.direct.settimeout.assert_called_once_with(0.75)
        self.direct.sendall.assert_not_called()
        self.proxy.connect.assert_called_once_with(("127.0.0.1", self.plan.proxy_port))
        self.proxy.sendall.assert_called_once_with(_CONNECT)
        self.proxy.recv.assert_called_once_with(1)
        self.proxy.__exit__.assert_called_once()
        self.dns.assert_not_called()
        self.output.assert_called_once_with(b"deny-controls-v1\n")

    def test_bounded_direct_socket_timeout_is_an_expected_observation(self):
        def times_out(_endpoint):
            self.now = 1.75
            raise TimeoutError

        self.direct.connect.side_effect = times_out
        self.assertEqual(entry.main(self.argv), 0)
        self.assertEqual([call.args for call in self.proxy.settimeout.call_args_list],
                         [(4.25,)] * 3)

    def test_unexpected_direct_outcome_never_reaches_proxy(self):
        for failure in (None, ConnectionRefusedError(errno.ECONNREFUSED, "no listener"),
                        OSError(errno.ENETUNREACH, "unexpected route")):
            with self.subTest(failure=failure), patch("peer_deny_entry.socket.socket") as factory:
                client = _fake_socket()
                client.connect.side_effect = failure
                factory.return_value = client
                self.assertEqual(entry.main(self.argv), 2)
                factory.assert_called_once()
                client.__exit__.assert_called_once()
        self.output.assert_not_called()

    def test_direct_deadline_equality_refuses_expected_errno(self):
        def late_drop(_endpoint):
            self.now = 2
            raise PermissionError(errno.EPERM, "late")

        self.direct.connect.side_effect = late_drop
        self.assertEqual(entry.main(self.argv), 2)
        self.new_socket.assert_called_once()
        self.output.assert_not_called()

    def test_proxy_must_cleanly_close_without_a_response(self):
        for data, failure in ((b"H", None), (b"", ConnectionResetError()), (b"", TimeoutError())):
            with self.subTest(data=data, failure=failure):
                direct, proxy = _fake_socket(), _fake_socket()
                direct.connect.side_effect = PermissionError(errno.EPERM, "drop")
                proxy.recv.return_value = data
                proxy.recv.side_effect = failure
                self.new_socket.side_effect = (direct, proxy)
                self.assertEqual(entry.main(self.argv), 2)
                proxy.__exit__.assert_called_once()
        self.output.assert_not_called()

    def test_final_proxy_read_crossing_original_deadline_refuses_result(self):
        def late_eof(_limit):
            self.now = 6
            return b""

        self.proxy.recv.side_effect = late_eof
        self.assertEqual(entry.main(self.argv), 2)
        self.proxy.__exit__.assert_called_once()
        self.output.assert_not_called()

    def test_plan_digest_endpoint_and_uid_are_checked_before_socket_access(self):
        for argv in (
            (), ("0" * 64, str(_CONTROL_PORT)), (self.plan.sha256, str(self.plan.proxy_port)),
            (self.plan.sha256, "09" + str(_CONTROL_PORT)), (self.plan.sha256, "1000"),
            (self.plan.sha256, "65536"), (self.plan.sha256, "127.0.0.1:19123"),
        ):
            with self.subTest(argv=argv):
                self.assertEqual(entry.main(argv), 2)
        self.uid.side_effect = GuestIdentityError("synthetic wrong UID")
        self.assertEqual(entry.main(self.argv), 2)
        self.new_socket.assert_not_called()
        self.output.assert_not_called()

    def test_fixed_connect_authority_must_be_off_list(self):
        record = _record()
        record["origins"]["example.invalid"] = ["1.1.1.1"]
        raw = _raw(record)
        plan = _load(raw)
        self.read_plan.return_value = raw
        self.assertEqual(entry.main((plan.sha256, str(_CONTROL_PORT))), 2)
        self.new_socket.assert_not_called()
        self.output.assert_not_called()

    def test_control_and_failure_status_emit_no_diagnostics(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            for problem, status in ((KeyboardInterrupt(), 130), (SystemExit(7), 125),
                                    (OSError("private synthetic detail"), 2)):
                with self.subTest(status=status):
                    self.read_plan.side_effect = problem
                    self.assertEqual(entry.main(self.argv), status)
        self.assertEqual(stderr.getvalue(), "")
        self.new_socket.assert_not_called()
        self.output.assert_not_called()


if __name__ == "__main__":
    unittest.main()
