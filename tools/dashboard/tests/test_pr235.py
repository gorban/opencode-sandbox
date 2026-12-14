"""PR-235 round (an external security review at 584e29d, and the review that followed): what it found in box.py, one test per claim.

P3-1         the audit hook refuses a UNIX-socket client outside a scratch directory while the kill switch is on;
P3-2         the account's persistent directory is not touched under the kill switch (the sentinel is tests/test_zzz_home_sentinel.py);
S-P3-2       `remove_labelled` validates its session id, and a label filter has a non-empty value.

The tests of P2-2 part 1, S-P3-3 and S-P2-2 (the pasta canary's probes of the host's addresses, the wildcard listener, the listener record) and of the link-local, no-ipv6 and probe-key rounds went with the pasta
canary (no-network round, 2026-12-01: tests/test_no_network.py); what is left here has nothing to do with a network.

The pinned fake Podman is the only host here; nothing starts a real process."""

import os
import pathlib
import shutil
import socket
import tempfile
import time
import unittest
from unittest import mock

from tools.dashboard import box
from tools.dashboard.tests import test_podman_guard as guard_tests
from tools.dashboard.tests.box_support import BoundedTestCase, Scratch, bind_unix, use_long_temporary_directory

SID = '1' * 32


class UnixSocketsUnderTheKillSwitch(BoundedTestCase):
    """P3-1: with OC_DASHBOARD_NO_REAL_HOST on, a UNIX-socket client (the Podman API socket, the session bus) is refused outside a scratch directory of this process."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.assertEqual(os.environ.get('OC_DASHBOARD_NO_REAL_HOST'), '1', 'the suite runs with the kill switch on')
        self.directory = self.s.root
        self.server_path = str(self.directory / 's.sock')
        self.server = socket.socket(socket.AF_UNIX)
        self.addCleanup(self.server.close)
        bind_unix(self.server, self.server_path)
        self.server.listen(4)

    def client(self, kind=socket.SOCK_STREAM):
        sock = socket.socket(socket.AF_UNIX, kind)
        self.addCleanup(sock.close)
        return sock

    def test_a_socket_of_a_scratch_directory_of_this_process_is_allowed(self):
        self.client().connect(self.server_path)
        self.assertEqual(self.client().connect_ex(self.server_path), 0)

    def test_the_podman_api_socket_and_any_path_outside_a_scratch_directory_is_refused_before_the_connection(self):
        use_long_temporary_directory(self)                              # a long TMPDIR must change nothing here
        outside = tempfile.mkdtemp(prefix='sock-outside-', dir='/tmp')          # short whatever TMPDIR is: the address is judged as written, and a path over 107 bytes fails before the audit hook
        self.addCleanup(shutil.rmtree, outside, True)
        elsewhere = os.path.join(outside, 'x.sock')
        other = socket.socket(socket.AF_UNIX)
        self.addCleanup(other.close)
        bind_unix(other, elsewhere)
        other.listen(1)
        for path in (f'/run/user/{os.getuid()}/podman/podman.sock', '/run/podman/podman.sock', '/var/run/docker.sock', elsewhere, '/tmp/oc-box-scratch-not-made-here/s.sock',
                     os.path.join(str(self.directory), '..', 'x.sock'), self.server_path + '/../s.sock', 'relative.sock'):
            with self.subTest(path=path):
                with self.assertRaises(box.PodmanRefused):
                    self.client().connect(path)
                with self.assertRaises(box.PodmanRefused):
                    self.client().connect_ex(path)
                with self.assertRaises(box.PodmanRefused):
                    self.client(socket.SOCK_DGRAM).sendto(b'x', path)
                with self.assertRaises(box.PodmanRefused):
                    self.client(socket.SOCK_DGRAM).sendmsg([b'x'], [], 0, path)
        with self.assertRaises(box.PodmanRefused):
            self.client().connect(elsewhere.encode())                           # bytes paths are paths too

    def test_an_abstract_address_and_an_empty_one_are_refused(self):
        for address in ('\0podman', b'\0podman', '\0', b'\0' + os.fsencode(self.server_path), ''):
            with self.subTest(address=address):
                with self.assertRaises(box.PodmanRefused):
                    self.client().connect(address)
                with self.assertRaises(box.PodmanRefused):
                    self.client().connect_ex(address)

    def test_a_symlink_in_a_scratch_directory_to_the_podman_socket_is_refused(self):
        link = str(self.directory / 'podman.link')
        os.symlink(f'/run/user/{os.getuid()}/podman/podman.sock', link)
        with self.assertRaises(box.PodmanRefused):
            self.client().connect(link)

    def test_other_families_are_not_judged_by_this_rule(self):
        listener = socket.socket()
        self.addCleanup(listener.close)
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        client = socket.socket()
        self.addCleanup(client.close)
        client.connect(listener.getsockname())
        a, b = socket.socketpair()
        a.close()
        b.close()

    def test_the_refusal_names_the_event_and_the_reason(self):
        with self.assertRaises(box.PodmanRefused) as caught:
            self.client().connect('/run/podman/podman.sock')
        self.assertIn('socket.connect to a UNIX socket outside a scratch directory of this process', str(caught.exception))


class PersistentDirectoryUnderTheKillSwitch(BoundedTestCase):
    """P3-2: `default_persistent()` is refused under the kill switch unless the account's home (from the password database) is a scratch directory of this process, and `conf_path` then
    leaves the committed file where it is instead of writing a copy beside the account's sessions."""

    def fake_account(self, home):
        pw = mock.Mock(pw_dir=str(home))
        return mock.patch.object(box.pwd, 'getpwuid', lambda uid: pw)

    def make_home(self):
        home = pathlib.Path(tempfile.mkdtemp(prefix='fake-account-'))
        self.addCleanup(shutil.rmtree, home, True)
        persistent = home / '.local' / 'share' / 'oc-sandbox-dashboard'
        persistent.mkdir(parents=True, mode=0o700)
        return home, persistent

    def listing(self, home):
        return sorted(str(p.relative_to(home)) for p in home.rglob('*')), os.stat(home).st_mtime_ns

    def test_an_account_home_that_is_not_a_scratch_directory_is_refused(self):
        home, _ = self.make_home()
        with self.fake_account(home):
            with self.assertRaises(box.PodmanRefused) as caught:
                box.default_persistent()
        self.assertIn('not touched under OC_DASHBOARD_NO_REAL_HOST', str(caught.exception))

    def test_a_scratch_home_names_a_scratch_persistent_directory(self):
        with Scratch() as s:
            self.assertEqual(box.default_persistent(), str(s.base))

    def test_conf_path_writes_nothing_into_an_account_directory_it_may_not_resolve(self):
        home, persistent = self.make_home()
        before = self.listing(home)
        with self.fake_account(home):
            for kind in ('run', 'build'):
                path = box.conf_path(kind)
                self.assertTrue(path.startswith(str(box.REPO_ROOT)), path)                          # the committed file itself
            command = box.host_command([box.PODMAN, 'ps'])
        self.assertEqual(self.listing(home), before)
        self.assertEqual(os.listdir(persistent), [])
        self.assertIn('CONTAINERS_CONF_OVERRIDE=' + str(box.CONTAINERS_CONF), command.argv)

    def test_a_scratch_home_still_gets_its_private_copy(self):
        with Scratch() as s:
            path = box.conf_path('run')
            self.assertTrue(path.startswith(str(s.base) + '/containers-'), path)


class RemoveLabelledAndLabelFilters(guard_tests.Base):
    """S-P3-2: `remove_labelled` validates the session id itself (it builds the filter), and a label filter of the guard has a key and a non-empty value."""

    def test_remove_labelled_takes_a_session_id_and_nothing_else(self):
        for bad in ('', 'x', 'a' * 31, 'a' * 33, 'A' * 32, 'g' * 32, 'a' * 31 + '\n', ' ' + 'a' * 31, '../' + 'a' * 29, None, 5, ['a' * 32]):
            with self.subTest(session=bad):
                before = self.calls()
                with self.assertRaises(box.BoxError):
                    box.remove_labelled(bad, deadline=0)
                self.assertEqual(self.calls(), before)

    def test_a_good_session_id_still_lists_by_its_label(self):
        box.remove_labelled('c' * 32, deadline=time.monotonic() + 5)
        self.assertTrue(any(f'label={box.LABEL_KEY}=' + 'c' * 32 in call for call in self.calls()), self.calls())

    def test_a_label_filter_without_a_value_is_refused_whatever_the_spelling(self):
        key = box.LABEL_KEY
        for filters in ((f'label={key}=',), (f'label={key}',), ('label=',), ('label==x',), (f'label={key}=', f'name={box.NAME_PREFIX}'),
                        (f'name={box.NAME_PREFIX}', f'label={key}=')):
            for form in ('--filter', '-f', '--filter='):
                with self.subTest(filters=filters, form=form):
                    args = ['ps', '-a', '-q', '--no-trunc']
                    for value in filters:
                        args += [form + value] if form.endswith('=') else [form, value]
                    self.assertRefused(args, 'label')

    def test_a_label_filter_with_a_value_and_the_other_filters_are_unchanged(self):
        key = box.LABEL_KEY
        for filters in ((f'label={key}={"c" * 32}',), (f'name={box.NAME_PREFIX}',), ('id=' + 'c' * 12,), ('status=running',)):
            args = ['ps', '-a', '-q', '--no-trunc']
            for value in filters:
                args += ['--filter', value]
            self.assertAllowed(args)


class UnixSocketRefusalCannotBeWalkedAround(BoundedTestCase):
    """R-PR235-P3-1: a subclass that lies about its family, and a hard link into scratch, are not ways to a real socket."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.directory = self.s.root
        self.server_path = str(self.directory / 's.sock')
        self.server = socket.socket(socket.AF_UNIX)
        self.addCleanup(self.server.close)
        bind_unix(self.server, self.server_path)
        self.server.listen(4)

    def test_a_socket_subclass_that_reports_another_family_is_judged_by_its_address(self):
        class Liar(socket.socket):
            @property
            def family(self):
                return socket.AF_INET
        for path in ('/run/podman/podman.sock', f'/run/user/{os.getuid()}/podman/podman.sock', '\0podman', b'/var/run/docker.sock'):
            with self.subTest(path=path):
                client = Liar(socket.AF_UNIX)
                self.addCleanup(client.close)
                self.assertEqual(client.family, socket.AF_INET)                                  # what it claims
                with self.assertRaises(box.PodmanRefused):
                    client.connect(path)
                with self.assertRaises(box.PodmanRefused):
                    client.connect_ex(path)
        client = Liar(socket.AF_UNIX)
        self.addCleanup(client.close)
        client.connect(self.server_path)                                                           # the same lie about a scratch socket is no obstacle

    def test_an_address_that_is_not_a_plain_str_bytes_or_tuple_is_refused_whatever_it_names(self):
        calls = []
        server_path = self.server_path

        def fspath(this):                                           # answers the scratch socket the first time and the Podman socket the second
            calls.append(1)
            return server_path if len(calls) == 1 else '/run/podman/podman.sock'
        Path = type('Path', (), {'__fspath__': fspath})                  # made by type(): a path-like object that is not a pathlib one
        Text = type('Text', (str,), {})
        Raw = type('Raw', (bytes,), {})
        for address in (Path(), pathlib.Path(self.server_path), bytearray(self.server_path.encode()), memoryview(self.server_path.encode()), Text(self.server_path),
                        Raw(self.server_path.encode()), 5, 1.5, ['a'], {'a': 1}):
            with self.subTest(address=type(address).__name__):
                client = socket.socket(socket.AF_UNIX)
                self.addCleanup(client.close)
                with self.assertRaises((box.PodmanRefused, TypeError)):
                    client.connect(address)
        self.assertEqual(len(calls), 0, 'the path-like object was never asked: nothing judged what it would answer the second time')

    def test_a_hard_link_into_scratch_to_a_socket_is_refused_and_the_socket_itself_is_not(self):
        link = str(self.directory / 'linked.sock')
        os.link(self.server_path, link)
        self.assertEqual(os.stat(self.server_path).st_nlink, 2)
        for path in (link, self.server_path):                                                      # both names reach the one inode: neither is a path to trust
            with self.subTest(path=path):
                client = socket.socket(socket.AF_UNIX)
                self.addCleanup(client.close)
                with self.assertRaisesRegex(box.PodmanRefused, '2 links'):
                    client.connect(path)
                with self.assertRaises(box.PodmanRefused):
                    client.connect_ex(path)
        os.unlink(link)
        client = socket.socket(socket.AF_UNIX)
        self.addCleanup(client.close)
        client.connect(self.server_path)                                                           # one link again: allowed

    def test_a_path_that_is_not_there_is_left_to_fail_by_itself_and_tuples_are_never_judged_as_paths(self):
        bytes_client = socket.socket(socket.AF_UNIX)
        self.addCleanup(bytes_client.close)
        bytes_client.connect(self.server_path.encode())                         # a plain bytes path of a scratch socket is a path like a str
        client = socket.socket(socket.AF_UNIX)
        self.addCleanup(client.close)
        with self.assertRaises(FileNotFoundError):
            client.connect(str(self.directory / 'nothing.sock'))
        listener = socket.socket()
        self.addCleanup(listener.close)
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        tcp = socket.socket()
        self.addCleanup(tcp.close)
        tcp.connect(listener.getsockname())


if __name__ == '__main__':
    unittest.main()
