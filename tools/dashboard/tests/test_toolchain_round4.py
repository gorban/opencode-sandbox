"""Fix round 4 for toolchain.py (S1 re-review 3: RR3-P2-1, RR3-P3-1; the last class pins the neutral wording of the reader comment).

RR3-P2-1: a bare CR on the first lines made `tokenize.detect_encoding` and the interpreter's own tokenizer disagree about which line holds the
coding cookie, so a codec such as utf-7 got in. The reader now refuses any CR byte and also requires that the interpreter's own decoding
(`ast.parse(bytes)`: the string tokenizer importlib and runpy use) builds the very same tree as the strict UTF-8 text it analysed.
RR3-P3-1: the marker is written when provisioning begins, and `clean --node` removes only what an unfinished provision made.

Nothing here starts a process, and no test uses `exec`/`compile`: "what the interpreter binds" is read from `ast.parse(bytes)`, which is the
interpreter's decoder and tokenizer (the constants in these sources are plain assignments, so the last one is the bound value).
"""

import ast
import codecs
import contextlib
import io
import itertools
import json
import os
from pathlib import Path
import shutil
import unittest
from unittest import mock

from tools.dashboard import toolchain as tc
from tools.dashboard.supervisor import CheckError
from tools.dashboard.tests.test_toolchain import CI_SOURCE
from tools.dashboard.tests.test_toolchain_round2 import GENERATE_SOURCE, GuardedFakeRun, OWN_SOURCE, UnderTheGuard

GOOD = tc.MISE_URL
EVIL = 'https://evil.example/m.tar.xz'
# The four sources of re-review 3. The interpreter binds EVIL in each; the reader used to say GOOD.
CR_SOURCES = {
    'utf-7: "+AAo-" is a newline that only the interpreter sees': (
        b"\r# coding: utf-7\r" + f"MISE_URL = {GOOD!r}\r".encode() + f"#+AAo-MISE_URL = {EVIL!r}\r".encode()),
    'utf-7 with LF after the first two lines': (
        b"\r# coding: utf-7\r\n" + f"MISE_URL = {GOOD!r}\n".encode() + f"#+AAo-MISE_URL = {EVIL!r}\n".encode()),
    'raw_unicode_escape: "\\u000a" in a comment': (
        b"\r# coding: raw_unicode_escape\r" + f"MISE_URL = {GOOD!r}\r".encode() + b"# \\u000a" + f"MISE_URL = {EVIL!r}\r".encode()),
    'unicode_escape: "\\x0a" in a comment': (
        b"\r# coding: unicode_escape\r" + f"MISE_URL = {GOOD!r}\r".encode() + b"# \\x0a" + f"MISE_URL = {EVIL!r}\r".encode()),
}


def interpreter_binds(source, name):
    """The value of the last plain `NAME = <literal>` in the tree the interpreter builds from the bytes (cookie honoured), or an error name."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError) as exc:
        return f'error {type(exc).__name__}'
    value = None
    for node in tree.body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and node.targets[0].id == name
                and isinstance(node.value, ast.Constant)):
            value = node.value.value
    return value


FUZZ_COOKIES = [b'', b'# -*- coding: latin-1 -*-', b'# coding=latin-1', b'#coding:latin-1', b'# vim: set fileencoding=latin-1 :',
                b'\x0c# coding: latin-1', b' \t# coding: latin-1', b'# coding: utf-8', b'# coding: utf8', b'#!/x', b'', b'\\',
                b'x = 1', b'# coding: iso-8859-1-x', b'# coding: latin-1-foo', b'# coding: utf-8-sig', b'# coding: UTF_8', b'#\x0bcoding: latin-1',
                b'# coding: utf-7', b'# coding: unicode_escape']


def fuzz_layouts(name):
    """The 4800 sources of the fuzz: BOM x newline (LF, CRLF, CR) x two first lines x two tails, the constant called `name` (bytes)."""
    tails = [name + b" = 'caf\xc3\xa9'", name + b" = 'good'%s#+AAo-" + name + b" = 'evil'"]
    for bom, newline, first, second, tail in itertools.product([b'', codecs.BOM_UTF8], [b'\n', b'\r\n', b'\r'], FUZZ_COOKIES, FUZZ_COOKIES, tails):
        yield bom + first + newline + second + newline + (tail.replace(b'%s', newline) if b'%s' in tail else tail) + newline


def reader_says(source, name='MISE_URL', kind=str):

    try:
        return 'value', tc.read_constant(source, name, kind)
    except CheckError as exc:
        assert 'Unreadable constant' in str(exc), exc
        return 'unreadable', str(exc)


class CarriageReturnTests(unittest.TestCase):
    """RR3-P2-1."""

    def test_the_interpreter_really_binds_the_other_value_in_each_source(self):
        """The control: these are bypasses of the old reader, not strings that merely look odd."""
        for label, source in CR_SOURCES.items():
            with self.subTest(label):
                self.assertEqual(interpreter_binds(source, 'MISE_URL'), EVIL)

    def test_the_four_sources_are_unreadable(self):
        for label, source in CR_SOURCES.items():
            with self.subTest(label):
                kind, said = reader_says(source)
                self.assertEqual(kind, 'unreadable', said)

    def test_a_bare_cr_on_line_one_is_unreadable_even_for_plain_utf8(self):
        for label, source in {'CR first': b"\rX = 'a'\n", 'CR as the line end': b"X = 'a'\r", 'CR in the middle': b"X = 'a'\rY = 'b'\n",
                              'CR inside a comment': b"# a\rb\nX = 'a'\n", 'CR inside a string': b"X = 'a\rb'\nY = 1\n"}.items():
            with self.subTest(label):
                self.assertEqual(reader_says(source, 'X')[0], 'unreadable')

    def test_crlf_is_unreadable_and_the_same_file_with_lf_is_read(self):
        self.assertEqual(reader_says(b"X = 'a'\r\nY = 'b'\r\n", 'X')[0], 'unreadable')
        self.assertEqual(reader_says(b"X = 'a'\nY = 'b'\n", 'X'), ('value', 'a'))
        self.assertEqual(reader_says(b"# coding: utf-8\r\nX = 'a'\r\n", 'X')[0], 'unreadable')

    def test_the_three_real_files_have_no_cr_and_stay_readable(self):
        """Keeps it that way: a CR in any of them would make its constants unreadable (red)."""
        for path, source, name in (('tools/ci/toolchain.py', CI_SOURCE, 'MISE_URL'), ('tools/dashboard/toolchain.py', OWN_SOURCE, 'NODE_VERSION'),
                                   ('tools/dashboard/generate.py', GENERATE_SOURCE, 'SV_VERSION')):
            with self.subTest(path):
                self.assertNotIn(b'\r', source)
                self.assertEqual(reader_says(source, name)[0], 'value')

    def test_a_cr_added_to_a_real_file_makes_its_constants_unreadable(self):
        for suffix in (b'\r', b'\r\n', b'# x\r'):
            with self.subTest(suffix):
                self.assertEqual(reader_says(CI_SOURCE + suffix)[0], 'unreadable')

    def test_a_form_feed_before_the_cookie_and_a_bom_with_a_cookie(self):
        value = f"X = {GOOD!r}\n".encode()
        cases = {
            'form feed, utf-8 cookie': (b"\x0c# coding: utf-8\n" + value, ('value', GOOD)),
            'form feed, utf-7 cookie': (b"\x0c# coding: utf-7\n" + value, 'unreadable'),
            'form feed, latin-1 cookie on line 2': (b"# a\n\x0c# coding: latin-1\n" + value, 'unreadable'),
            'form feed alone on line 1, utf-7 cookie on line 2': (b"\x0c\n# coding: utf-7\n" + value, 'unreadable'),
            'BOM, utf-8 cookie': (codecs.BOM_UTF8 + b"# coding: utf-8\n" + value, ('value', GOOD)),
            'BOM, no cookie': (codecs.BOM_UTF8 + value, ('value', GOOD)),
            'BOM, utf-7 cookie': (codecs.BOM_UTF8 + b"# coding: utf-7\n" + value, 'unreadable'),
            'BOM, latin-1 cookie': (codecs.BOM_UTF8 + b"# coding: latin-1\n" + value, 'unreadable'),
            'BOM, CR, utf-7 cookie': (codecs.BOM_UTF8 + b"\r# coding: utf-7\r" + value, 'unreadable'),
        }
        for label, (source, expected) in cases.items():
            with self.subTest(label):
                said = reader_says(source, 'X')
                self.assertEqual(said if expected != 'unreadable' else said[0], expected)

    def test_every_other_codec_is_refused_outright_even_when_the_file_is_plain_ascii(self):
        for codec in ('utf-7', 'raw_unicode_escape', 'unicode_escape', 'latin-1', 'ascii', 'cp1252', 'utf-16', 'nonsense'):
            with self.subTest(codec):
                self.assertEqual(reader_says(f"# coding: {codec}\nX = 'a'\n".encode(), 'X')[0], 'unreadable')
        for codec in ('utf-8', 'utf8', 'UTF-8', 'utf_8'):
            with self.subTest(codec):
                self.assertEqual(reader_says(f"# coding: {codec}\nX = 'a'\n".encode(), 'X'), ('value', 'a'))

    def test_the_trees_are_compared_when_the_decoder_check_alone_would_pass(self):
        """The second layer, on its own: decode_source is made to say "UTF-8" for a utf-7 file, as it did for a bare CR."""
        source = b"# coding: utf-7\n" + f"MISE_URL = {GOOD!r}\n".encode() + f"#+AAo-MISE_URL = {EVIL!r}\n".encode()
        self.assertEqual(interpreter_binds(source, 'MISE_URL'), EVIL)
        with mock.patch.object(tc, 'decode_source', side_effect=lambda data, name='source': data.decode('utf-8')):
            kind, said = reader_says(source)
        self.assertEqual(kind, 'unreadable', said)
        self.assertIn('different syntax tree', said)

    def test_parse_source_accepts_the_same_tree_and_refuses_a_different_one_or_a_failure(self):
        text = "X = 'a'\n"
        self.assertIsInstance(tc.parse_source(text.encode(), text), ast.Module)
        self.assertRaises(CheckError, tc.parse_source, b"X = 'b'\n", text)
        self.assertRaises(CheckError, tc.parse_source, b"X = 'a'\n\n\n# x\nY = 1\n", text)        # the same bindings, other positions and statements
        self.assertRaises(CheckError, tc.parse_source, b"X = (\n", "X = 'a'\n")
        self.assertRaises(CheckError, tc.parse_source, text.encode(), "X = (\n")
        self.assertRaises(CheckError, tc.parse_source, b"# coding: nonsense\nX = 'a'\n", text)

    def test_the_reader_never_disagrees_with_the_interpreter_over_every_layout_of_cookies_and_newlines(self):
        """4800 layouts of BOM, newline, two first lines and two tails (the reviewer's fuzz of 'café' under latin-1, and an ASCII tail with a
        utf-7 newline): a value the reader returns is the value `ast.parse(bytes)` binds. (That oracle is the reader's own second layer, so
        `test_toolchain_round5.ChildInterpreterOracleTests` runs the same layouts through a child interpreter.)"""
        disagreements, cases, evil_bound = [], 0, 0
        for source in fuzz_layouts(b'X'):
            cases += 1
            said = reader_says(source, 'X')
            bound = interpreter_binds(source, 'X')
            evil_bound += bound == 'evil'
            if said[0] == 'value' and said[1] != bound:
                disagreements.append((source, said, bound))
        self.assertEqual(cases, 4800)
        self.assertGreater(evil_bound, 0, 'the fuzz has no layout in which the interpreter binds the hidden value: it proves nothing')
        self.assertEqual(disagreements, [])


class AllowlistRound4Tests(unittest.TestCase):
    def test_the_names_the_round_added_are_in_the_allowlists_and_in_the_real_file(self):
        names = set()
        for node in ast.walk(ast.parse(OWN_SOURCE)):
            if isinstance(node, ast.Attribute):
                names.add(node.attr)
            elif isinstance(node, ast.keyword):
                names.add(node.arg)
        self.assertLessEqual({'dump', 'node', 'include_attributes'}, names)
        self.assertLessEqual({'dump', 'node'}, tc.READABLE_ATTRIBUTES)
        self.assertIn('include_attributes', tc.READABLE_KEYWORDS)


# ---------------------------------------------------------------------------------------------
# RR3-P3-1

class Killed(BaseException):
    """A SIGKILL: nothing after it runs (modelled by an exception no handler of the code under test catches, and records not cleaned up)."""


class KilledAfter(GuardedFakeRun):
    def __init__(self, when, **kwargs):
        super().__init__(**kwargs)
        self.when = when

    def __call__(self, command, env, timeout, supervisor, **kwargs):
        output = super().__call__(command, env, timeout, supervisor, **kwargs)
        if self.when(command):
            raise Killed()
        return output


def at_install(command):
    return list(command[3:]) == ['install', '--locked', 'node']


def at_probe(command):
    return Path(command[0]).name == 'node'


class WatchingFirstCall(GuardedFakeRun):
    def __init__(self, persistent, **kwargs):
        super().__init__(**kwargs)
        self.persistent, self.first = persistent, None

    def __call__(self, command, env, timeout, supervisor, **kwargs):
        if self.first is None:
            self.first = ((self.persistent / tc.PERSISTENT_MARKER).is_file(), (self.persistent / tc.PROVISIONING_SENTINEL).is_file())
        return super().__call__(command, env, timeout, supervisor, **kwargs)


class RecoveryBase(UnderTheGuard):
    def sentinel(self):
        return self.persistent / tc.PROVISIONING_SENTINEL

    def marker(self):
        return self.persistent / tc.PERSISTENT_MARKER

    def make_owner_dead(self):
        """The test process stands in for the provisioner that was killed; recovery runs in another process, so the sentinel must name a dead one."""
        if os.path.lexists(self.sentinel()):
            self.sentinel().write_text(json.dumps({'schema': 1, 'pid': 4194305, 'start': 5}))

    def crash(self, fake):
        with mock.patch.object(tc, 'remove_persistent_records'), self.assertRaises(Killed):
            self.provision_guarded(fake, persistent=True)
        self.make_owner_dead()

    def crash_in_write(self, number):
        """The `number`th write_atomic of the provision never happens: the process dies before it."""
        real, calls = tc.write_atomic, []

        def write(path, data):
            calls.append(path.name)
            if len(calls) == number:
                raise Killed()
            return real(path, data)
        with mock.patch.object(tc, 'write_atomic', side_effect=write), self.assertRaises(Killed):
            self.provision_guarded(GuardedFakeRun(), persistent=True)
        self.make_owner_dead()
        return calls

    def add_user_state(self):
        """What lives beside the Node root and must survive: images.json, a session lock, a run directory (and the marker)."""
        (self.persistent / 'images.json').write_text('{"schema": 1, "images": {}}\n')
        (self.persistent / 'locks').mkdir(exist_ok=True)
        (self.persistent / 'locks' / 'session-1.lock').write_text('held')
        (self.persistent / 'runs' / 'session-1').mkdir(parents=True, exist_ok=True)
        (self.persistent / 'runs' / 'session-1' / 'out.log').write_text('log')

    def user_state(self):
        found = {}
        for path in sorted(self.persistent.rglob('*')):
            relative = path.relative_to(self.persistent).as_posix()
            if relative == 'installs' or relative.startswith('installs/') or path.name in (tc.node_manifest_path(self.persistent).name, tc.PROVISIONING_SENTINEL):
                continue
            found[relative] = path.read_bytes() if path.is_file() and not path.is_symlink() else None
        return found

    def crashed_during_install(self):
        """A fresh directory, a SIGKILL right after mise installed the tree: marker, sentinel and a partly installed root, no manifest."""
        self.crash(KilledAfter(at_install))
        self.add_user_state()

    def other_live_process(self):
        """This process stands in for "another live process": `process_identity` says someone else is running."""
        pid, start = tc.process_identity()
        return pid, start, mock.patch.object(tc, 'process_identity', return_value=(pid + 1, start + 7))


class MarkerAtBeginTests(RecoveryBase):
    """Write the marker when provisioning begins."""

    def test_the_marker_and_the_sentinel_are_there_before_mise_is_asked_anything(self):
        fake = WatchingFirstCall(self.persistent)
        self.provision_guarded(fake, persistent=True)
        self.assertEqual(fake.first, (True, True))

    def test_a_crash_during_the_install_leaves_a_marked_directory_that_clean_persistent_can_remove(self):
        self.crash(KilledAfter(at_install))
        self.assertTrue(self.marker().is_file())
        self.assertTrue(self.sentinel().is_file())
        self.assertTrue((tc.node_root(self.persistent) / 'bin/node').is_file())              # a partly installed tree
        self.assertFalse(tc.node_manifest_path(self.persistent).exists())
        self.assertEqual(tc.clean_persistent(), self.persistent)                             # the marker is there: this is allowed
        self.assertFalse(self.persistent.exists())

    def test_the_refusal_names_the_sentinel_and_the_recovery_not_a_missing_marker(self):
        self.crash(KilledAfter(at_install))
        for verify in ('full', 'quick', 'none'):
            with self.subTest(verify), self.assertRaises(CheckError) as caught:
                tc.node_dir(verify)
            self.assertIn('provisioning', str(caught.exception))
            self.assertIn(tc.RECOVER_COMMAND, str(caught.exception))
            self.assertNotIn('marker', str(caught.exception))
            self.assertNotIn('clean --persistent', str(caught.exception))

    def test_the_sentinel_message_wins_over_a_missing_marker_in_a_directory_an_older_run_left(self):
        self.crash(KilledAfter(at_install))
        self.marker().unlink()
        with self.assertRaises(CheckError) as caught:
            tc.node_dir()
        self.assertIn(tc.RECOVER_COMMAND, str(caught.exception))

    def test_a_crash_before_the_marker_write_leaves_nothing_and_provisioning_again_works(self):
        calls = self.crash_in_write(1)
        self.assertEqual(calls, [tc.PERSISTENT_MARKER])
        self.assertEqual(sorted(path.name for path in self.persistent.iterdir()), [tc.PROVISIONING_LOCK])      # round 5: the empty lock file, nothing else
        self.assertEqual(tc.clean_node(), [])                                                # nothing was made, nothing to remove
        self.provision_guarded(GuardedFakeRun(), persistent=True)
        self.assertEqual(tc.node_dir(), tc.node_root(self.persistent))

    def test_a_crash_after_the_marker_write_and_before_the_sentinel_leaves_only_the_marker(self):
        calls = self.crash_in_write(2)
        self.assertEqual(calls, [tc.PERSISTENT_MARKER, tc.PROVISIONING_SENTINEL])
        self.assertEqual(sorted(path.name for path in self.persistent.iterdir()), [tc.PERSISTENT_MARKER, tc.PROVISIONING_LOCK])
        with self.assertRaises(CheckError):
            tc.node_dir()                                                                    # no Node root, no manifest: nothing a box could trust
        self.assertEqual(tc.clean_node(), [])
        self.assertTrue(self.marker().is_file())
        self.provision_guarded(GuardedFakeRun(), persistent=True)                            # the root is absent: a second provision may start
        self.assertEqual(tc.node_dir(), tc.node_root(self.persistent))

    def test_a_crash_after_the_install_and_before_the_manifest_write_is_recovered_by_clean_node(self):
        calls = self.crash_in_write(3)                                                       # the third write is the manifest: the install is done, no record is
        self.assertEqual(calls[:2], [tc.PERSISTENT_MARKER, tc.PROVISIONING_SENTINEL])
        self.assertTrue(self.sentinel().is_file())
        removed = tc.clean_node()
        self.assertEqual(removed, [tc.node_root(self.persistent), self.sentinel()])
        self.assertTrue(self.marker().is_file())

    def test_a_failure_that_is_not_a_crash_keeps_the_marker_and_the_sentinel_and_takes_the_manifest_away(self):
        with self.assertRaisesRegex(CheckError, 'expected'):
            self.provision_guarded(GuardedFakeRun(node_output='v1.0.0\n'), persistent=True)
        self.assertTrue(self.marker().is_file())
        self.assertTrue(self.sentinel().is_file())
        self.assertFalse(tc.node_manifest_path(self.persistent).exists())
        with self.assertRaises(CheckError):
            tc.node_dir()

    def test_a_marker_that_was_there_is_not_replaced_by_a_provision(self):
        directory = tc.persistent_dir(create=True)
        tc.ensure_marker(directory)
        before = self.marker().read_bytes()
        self.provision_guarded(GuardedFakeRun(), persistent=True)
        self.assertEqual(self.marker().read_bytes(), before)


class CleanNodeTests(RecoveryBase):
    """`clean --node`: removes the Node install, its manifest and the sentinel, and nothing else; refuses while the provisioner is alive."""

    def test_it_removes_only_the_three_things_and_provisioning_works_again(self):
        self.crashed_during_install()
        before = self.user_state()
        self.assertIn('images.json', before)
        self.assertIn('locks/session-1.lock', before)
        self.assertIn('runs/session-1/out.log', before)
        self.assertIn(tc.PERSISTENT_MARKER, before)
        removed = tc.clean_node()
        self.assertEqual(removed, [tc.node_root(self.persistent), self.sentinel()])
        self.assertFalse(os.path.lexists(tc.node_root(self.persistent)))
        self.assertFalse(os.path.lexists(self.sentinel()))
        self.assertEqual(self.user_state(), before, 'recovery touched something that is not the Node install, its manifest or the sentinel')
        self.provision_guarded(GuardedFakeRun(), persistent=True)
        self.assertEqual(tc.node_dir(), tc.node_root(self.persistent))
        self.assertEqual(self.user_state(), before)

    def test_it_removes_the_manifest_too_when_a_crash_left_one(self):
        self.crash(KilledAfter(at_probe))
        self.add_user_state()
        self.assertTrue(tc.node_manifest_path(self.persistent).is_file())
        before = self.user_state()
        self.assertEqual(tc.clean_node(), [tc.node_root(self.persistent), tc.node_manifest_path(self.persistent), self.sentinel()])
        self.assertEqual(self.user_state(), before)

    def test_a_root_that_no_longer_matches_its_manifest_is_recovered_the_same_way(self):
        """The mismatch message advertises the recovery too: a changed file, no sentinel."""
        self.provision_guarded(GuardedFakeRun(), persistent=True)
        self.add_user_state()
        (tc.node_root(self.persistent) / 'bin/node').write_bytes(b'something else')
        with self.assertRaises(CheckError) as caught:
            tc.node_dir()
        self.assertIn(tc.RECOVER_COMMAND, str(caught.exception))
        before = self.user_state()
        self.assertEqual(tc.clean_node(), [tc.node_root(self.persistent), tc.node_manifest_path(self.persistent)])
        self.assertEqual(self.user_state(), before)
        self.provision_guarded(GuardedFakeRun(), persistent=True)
        self.assertEqual(tc.node_dir(), tc.node_root(self.persistent))

    def test_nothing_to_remove_is_not_an_error(self):
        tc.persistent_dir(create=True)
        self.assertEqual(tc.clean_node(), [])

    def test_a_directory_that_does_not_exist_is_refused_by_the_directory_check(self):
        with self.assertRaises(CheckError):
            tc.clean_node()

    def test_a_directory_an_older_run_left_without_a_marker_can_be_recovered(self):
        self.crashed_during_install()
        self.marker().unlink()
        before = self.user_state()
        self.assertEqual(tc.clean_node(), [tc.node_root(self.persistent), self.sentinel()])
        self.assertEqual(self.user_state(), before)
        self.assertFalse(self.marker().exists())                                             # recovery never writes or removes the marker
        self.provision_guarded(GuardedFakeRun(), persistent=True)
        self.assertTrue(self.marker().is_file())                                             # the next provision marks it

    def test_a_marker_that_is_there_but_wrong_refuses(self):
        self.crashed_during_install()
        self.marker().write_text('not ours')
        with self.assertRaisesRegex(CheckError, 'marker'):
            tc.clean_node()
        self.assertTrue(os.path.lexists(tc.node_root(self.persistent)))
        self.assertTrue(self.sentinel().is_file())

    def test_it_refuses_while_the_process_in_the_sentinel_is_alive(self):
        self.crashed_during_install()
        pid, start, other = self.other_live_process()
        self.sentinel().write_text(json.dumps({'schema': 1, 'pid': pid, 'start': start}))
        before = self.user_state()
        with other, self.assertRaisesRegex(CheckError, 'still provisioning'):
            tc.clean_node()
        self.assertTrue(os.path.lexists(tc.node_root(self.persistent)))
        self.assertTrue(self.sentinel().is_file())
        self.assertEqual(self.user_state(), before)

    def test_it_refuses_when_the_sentinel_names_this_process(self):
        self.crashed_during_install()
        self.sentinel().write_text(tc._sentinel_text())
        with self.assertRaisesRegex(CheckError, 'still provisioning'):
            tc.clean_node()
        self.assertTrue(os.path.lexists(tc.node_root(self.persistent)))

    def test_it_refuses_while_this_process_is_provisioning_that_directory(self):
        self.crashed_during_install()
        tc.ACTIVE_PROVISIONS.append(self.persistent)
        try:
            with self.assertRaisesRegex(CheckError, 'provisioning that directory'):
                tc.clean_node()
        finally:
            tc.ACTIVE_PROVISIONS.pop()
        self.assertTrue(os.path.lexists(tc.node_root(self.persistent)))

    def test_a_dead_process_or_a_reused_pid_does_not_block_it(self):
        pid, start, _other = self.other_live_process()
        for label, content in (('a reused pid (same pid, another start time)', {'schema': 1, 'pid': pid, 'start': start + 1}),
                               ('no such pid', {'schema': 1, 'pid': 4194305, 'start': 5})):
            with self.subTest(label):
                shutil.rmtree(self.persistent, ignore_errors=True)
                self.crashed_during_install()
                self.sentinel().write_text(json.dumps(content))
                with self.other_live_process()[2]:
                    self.assertEqual(tc.clean_node(), [tc.node_root(self.persistent), self.sentinel()])

    def test_a_sentinel_this_tool_did_not_write_is_refused_and_nothing_is_removed(self):
        self.crashed_during_install()
        for label, content in (('not json', b'pid 1'), ('empty', b''), ('binary', b'\x00\xff'), ('a list', b'[1]'), ('a string', b'"x"'),
                               ('extra key', b'{"schema": 1, "pid": 99999999, "start": 1, "x": 1}'), ('no start', b'{"schema": 1, "pid": 99999999}'),
                               ('a bool pid', b'{"schema": 1, "pid": true, "start": 1}'), ('a float pid', b'{"schema": 1, "pid": 99999999.0, "start": 1}'),
                               ('pid zero', b'{"schema": 1, "pid": 0, "start": 1}'), ('negative pid', b'{"schema": 1, "pid": -5, "start": 1}'),
                               ('a string pid', b'{"schema": 1, "pid": "99999999", "start": 1}'), ('schema 2', b'{"schema": 2, "pid": 99999999, "start": 1}'),
                               ('too long', b'{"schema": 1, "pid": 99999999, "start": 1, "pad": "' + b'x' * 300 + b'"}')):
            with self.subTest(label):
                self.sentinel().write_bytes(content)
                with self.assertRaises(CheckError):
                    tc.clean_node()
                self.assertTrue(os.path.lexists(tc.node_root(self.persistent)), label)
                self.assertTrue(self.sentinel().is_file(), label)

    def test_a_sentinel_that_is_a_link_or_a_directory_is_refused(self):
        self.crashed_during_install()
        self.sentinel().unlink()
        os.symlink(self.marker(), self.sentinel())
        with self.assertRaises(CheckError):
            tc.clean_node()
        self.sentinel().unlink()
        self.sentinel().mkdir()
        with self.assertRaises(CheckError):
            tc.clean_node()
        self.assertTrue(os.path.lexists(tc.node_root(self.persistent)))

    def test_an_unreadable_proc_is_not_taken_for_a_dead_process(self):
        self.crashed_during_install()
        pid, start, other = self.other_live_process()
        self.sentinel().write_text(json.dumps({'schema': 1, 'pid': pid, 'start': start}))
        with other, mock.patch.object(tc, 'open', create=True, side_effect=PermissionError(13, 'denied')), self.assertRaisesRegex(CheckError, 'nothing was removed'):
            tc.clean_node()
        self.assertTrue(os.path.lexists(tc.node_root(self.persistent)))
        with mock.patch.object(tc, 'process_identity', side_effect=CheckError('no /proc')), self.assertRaises(CheckError):
            tc.clean_node()                                                                  # no /proc at all: every pid would look dead
        self.assertTrue(os.path.lexists(tc.node_root(self.persistent)))

    def test_a_proc_that_is_not_there_does_not_make_every_process_look_dead(self):
        """Without /proc every `/proc/<pid>/stat` is "no such file": the sentinel's owner would read as gone. The recovery must refuse instead."""
        self.crashed_during_install()
        with mock.patch.object(tc, 'open', create=True, side_effect=FileNotFoundError(2, 'no /proc')):
            self.assertFalse(tc.process_is_running(*tc.sentinel_owner(self.sentinel())))     # the premise: the owner reads as gone
            with self.assertRaisesRegex(CheckError, 'identity of this process'):
                tc.clean_node()
        self.assertTrue(os.path.lexists(tc.node_root(self.persistent)))
        self.assertTrue(self.sentinel().is_file())

    def test_process_is_running_judges_pid_and_start_time(self):
        pid, start = tc.process_identity()
        self.assertTrue(tc.process_is_running(pid, start))
        self.assertFalse(tc.process_is_running(pid, start + 1))
        self.assertFalse(tc.process_is_running(4194305, start))
        with mock.patch.object(tc, 'open', create=True, side_effect=PermissionError(13, 'denied')), self.assertRaises(CheckError):
            tc.process_is_running(pid, start)
        with mock.patch.object(tc, 'open', create=True, side_effect=OSError(5, 'io')), self.assertRaises(CheckError):
            tc.process_is_running(pid, start)

    def test_the_sentinel_goes_last_so_an_interrupted_recovery_leaves_the_root_refused(self):
        self.crashed_during_install()
        with mock.patch.object(tc.shutil, 'rmtree', side_effect=OSError(5, 'disk')), self.assertRaises(OSError):
            tc.clean_node()
        self.assertTrue(self.sentinel().is_file())
        with self.assertRaisesRegex(CheckError, 'provisioning'):
            tc.node_dir()
        self.assertEqual(tc.clean_node(), [tc.node_root(self.persistent), self.sentinel()])      # and running it again finishes the job

    def test_a_link_in_place_of_the_node_root_is_removed_as_a_name_and_never_followed(self):
        self.crashed_during_install()
        outside = self.tmp / 'outside'
        outside.mkdir()
        (outside / 'keep').write_text('keep')
        shutil.rmtree(tc.node_root(self.persistent))
        os.symlink(outside, tc.node_root(self.persistent))
        removed = tc.clean_node()
        self.assertEqual(removed, [tc.node_root(self.persistent), self.sentinel()])
        self.assertFalse(os.path.lexists(tc.node_root(self.persistent)))
        self.assertEqual((outside / 'keep').read_text(), 'keep')

    def test_a_link_in_the_path_to_the_node_root_is_refused_and_nothing_outside_is_touched(self):
        self.crashed_during_install()
        outside = self.tmp / 'outside'
        (outside / 'node' / tc.NODE_VERSION).mkdir(parents=True)
        (outside / 'node' / tc.NODE_VERSION / 'keep').write_text('keep')
        shutil.move(self.persistent / 'installs', self.tmp / 'moved')
        os.symlink(outside, self.persistent / 'installs')
        with self.assertRaises(CheckError):
            tc.clean_node()
        self.assertEqual((outside / 'node' / tc.NODE_VERSION / 'keep').read_text(), 'keep')
        self.assertTrue(self.sentinel().is_file())

    def test_it_never_starts_a_process(self):
        self.crashed_during_install()
        with mock.patch.object(tc, 'run', side_effect=AssertionError('a process was started')):
            tc.clean_node()


class CleanNodeCommandTests(RecoveryBase):
    def main(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = tc.main(list(argv))
        return code, out.getvalue()

    def test_clean_node_recovers_and_names_the_next_step(self):
        self.crashed_during_install()
        code, out = self.main('clean', '--node')
        self.assertEqual(code, 0, out)
        self.assertIn(f'OK removed {tc.node_root(self.persistent)}', out)
        self.assertIn(f'OK removed {self.sentinel()}', out)
        self.assertIn(tc.PROVISION_COMMAND, out)
        self.assertFalse(os.path.lexists(tc.node_root(self.persistent)))

    def test_clean_node_with_nothing_to_remove_says_so_and_exits_zero(self):
        tc.persistent_dir(create=True)
        code, out = self.main('clean', '--node')
        self.assertEqual(code, 0, out)
        self.assertIn('nothing to remove', out)

    def test_clean_node_refuses_while_the_provisioner_is_alive_and_exits_one(self):
        self.crashed_during_install()
        pid, start, other = self.other_live_process()
        self.sentinel().write_text(json.dumps({'schema': 1, 'pid': pid, 'start': start}))
        with other:
            code, out = self.main('clean', '--node')
        self.assertEqual(code, 1)
        self.assertIn('FAIL', out)
        self.assertIn('still provisioning', out)
        self.assertTrue(os.path.lexists(tc.node_root(self.persistent)))

    def test_node_and_persistent_are_exclusive(self):
        self.crashed_during_install()
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            tc.main(['clean', '--node', '--persistent'])
        self.assertTrue(os.path.lexists(tc.node_root(self.persistent)))

    def test_clean_persistent_and_the_plain_clean_are_unchanged(self):
        self.crashed_during_install()
        code, out = self.main('clean', '--persistent')
        self.assertEqual(code, 0, out)
        self.assertFalse(self.persistent.exists())


class DocumentationCorrectionTests(unittest.TestCase):
    """The source does not claim the reader closes every way a file could bind a name, and says only what it reports."""

    def source(self):
        return OWN_SOURCE.decode()

    def test_the_source_says_the_reader_reports_values_and_change_detection_does_not_rely_on_it(self):
        text = self.source()
        self.assertIn('The reader reports constant values for review; change detection for these files does not rely on it.', text)
        self.assertIn('It reports the value for review; change detection for these files does not rely on it.', text)

    def test_the_comment_between_rule_4_and_the_name_sets_is_exactly_the_neutral_text(self):
        lines = self.source().split('\n')
        end_of_rule_4 = [i for i, line in enumerate(lines) if line.endswith('is not a name bound to a display.')]
        start_of_names = [i for i, line in enumerate(lines) if line.startswith('DYNAMIC_NAMES = ')]
        self.assertEqual(len(end_of_rule_4), 1)
        self.assertEqual(len(start_of_names), 1)
        self.assertEqual(lines[end_of_rule_4[0] + 1:start_of_names[0]], [
            '#',
            '# The reader reports constant values for review; change detection for these files does not rely on it.',
            "# What it promises is only this: the bytes it reads parse, by the interpreter's own decoder, to the same tree as the text it",
            '# analysed (`parse_source`), and that tree has the single plain `NAME = <literal>` it returns, under the four rules.',
        ])

    def test_the_old_promises_are_gone(self):
        text = self.source()
        self.assertNotIn('any way to rebind a name dynamically) raises', text)
        self.assertNotIn('r11 accepts it', text)


if __name__ == '__main__':
    unittest.main()
