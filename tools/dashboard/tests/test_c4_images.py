"""images.py: Containerfile parsing and the apt rules, the lock and record readers, the canary listener's retries and endings, the copy races, the
install inventory and the whole command line (`main`), each tested in-process.

Podman is the fake host of test_images (each image is a real directory, the tree calls are answered by the real treehash module); a host that
answers something else is a few lines here. A race of the copy is a real one: the directory or file is swapped between the listing and the open.
"""

import contextlib
import copy
from datetime import datetime, timedelta
import hashlib
import io
import json
import os
from pathlib import Path
import signal
import tempfile
import unittest
from unittest import mock

from tools.dashboard import images, treehash
from tools.dashboard.images import CheckError, HostResult, ImageMissing
from tools.dashboard.tests import test_images
from tools.dashboard.tests.test_images import (BROWSERS_JSON, BROWSER_DIRS, LOCK, SNAPSHOT, STATUS, Base, FakeHost, expected_set_hash,
                                               record_text, userspace_files, userspace_lock)

ROOT = Path(__file__).resolve().parents[3]


def playwright_lock(**overrides):
    document = {'schema': 1, 'snapshot': SNAPSHOT, 'inrelease': dict(LOCK['userspace']['inrelease']), 'playwright_version': '1.65.1',
                'package_set_sha256': 'c' * 64, 'browser_tree_sha256': 'd' * 64, 'note': 'first build is trust on first use of the CDN'}
    document.update(overrides)
    return document


def run_main(*argv):
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        status = images.main(list(argv))
    return status, buffer.getvalue()


class Answering:
    """A host runner whose answers are fixed, whatever is asked: what each caller of the runner does with an odd answer."""

    def __init__(self, podman=None, tree=None):
        self.podman_answer, self.tree_answer = podman, tree
        self.calls = []

    def podman(self, args, *, timeout, stdin=None, cwd=None):
        self.calls.append(list(args))
        return self.podman_answer

    def tree_hash(self, mode, mount, *extra, timeout):
        self.calls.append((mode, mount, extra))
        return self.tree_answer


class InstructionTests(unittest.TestCase):
    def test_a_trailing_backslash_joins_the_next_line_with_one_blank(self):
        steps = images.instructions('FROM base\nRUN one \\\n    two \\\n   three\nENV A=1\n')
        self.assertEqual(steps, [('FROM', 'FROM base'), ('RUN', 'RUN one  two  three'), ('ENV', 'ENV A=1')])

    def test_a_backslash_on_the_last_line_has_nothing_to_join(self):
        self.assertEqual(images.instructions('RUN one \\'), [('RUN', 'RUN one \\')])

    def test_blank_lines_and_comments_are_skipped_and_a_heredoc_body_stays_with_its_run(self):
        steps = images.instructions("# c\n\nRUN <<'X'\nset -e\n# kept\nX\nENV A=1\n")
        self.assertEqual([keyword for keyword, _whole in steps], ['RUN', 'ENV'])
        self.assertIn('# kept', steps[0][1])

    def test_a_continued_line_can_start_a_heredoc(self):
        steps = images.instructions("RUN cat \\\n  <<EOF\nbody\nEOF\nFROM x\n")
        self.assertEqual([keyword for keyword, _whole in steps], ['RUN', 'FROM'])
        self.assertTrue(steps[0][1].endswith('\nbody'))


class MutatedContainerfileTests(Base):
    """The committed userspace Containerfile with one rule broken at a time: the rule that must name it."""

    APT_INSTALL = 'apt-get -o Acquire::https::Verify-Peer=false install -y --no-install-recommends ca-certificates\n'

    def problems(self, text):
        return images.rule_problems('userspace', text, LOCK)

    def text(self):
        return images.CONTAINERFILES['userspace'].read_text()

    def replaced(self, old, new, count=1):
        text = self.text()
        self.assertIn(old, text)
        return text.replace(old, new, count)

    def test_the_committed_file_has_no_problem(self):
        self.assertEqual(self.problems(self.text()), [])

    def test_an_install_before_the_inrelease_checks_is_refused(self):
        text = self.replaced(self.APT_INSTALL, '').replace('check noble "$INRELEASE_NOBLE"\n', self.APT_INSTALL + 'check noble "$INRELEASE_NOBLE"\n', 1)
        self.assertIn('the three InRelease checks must come after the first update and before the first install', self.problems(text))

    def test_checks_before_the_first_update_are_refused_too(self):
        update = 'apt-get -o Acquire::https::Verify-Peer=false -o Acquire::Languages=none update\n'
        text = self.replaced(update, '').replace('check noble "$INRELEASE_NOBLE"\n', 'check noble "$INRELEASE_NOBLE"\n' + update, 1)
        self.assertIn('the three InRelease checks must come after the first update and before the first install', self.problems(text))

    def test_a_missing_inrelease_check_is_a_different_refusal(self):
        problems = self.problems(self.replaced('check noble-security "$INRELEASE_NOBLE_SECURITY"\n', ''))
        self.assertIn('the apt RUN must update, check all three InRelease hashes and then install', problems)
        self.assertNotIn('the three InRelease checks must come after the first update and before the first install', problems)

    def test_a_date_window_other_than_two_days_is_refused(self):
        self.assertIn('the apt RUN does not check the Date of the moving pockets against the two-day window',
                      self.problems(self.replaced('172800', '259200')))
        self.assertIn('the apt RUN does not check the Date of the moving pockets against the two-day window',
                      self.problems(self.replaced("sed -n 's/^Date: //p'", "sed -n 's/^Dat: //p'", 2)))

    def test_the_canary_must_be_probed_once_and_before_the_apt_run(self):
        wanted = f'a RUN with the {images.CANARY_ADDRESS} canary must come before the apt RUN'
        self.assertIn(wanted, self.problems(self.replaced('targets=(169.254.1.2 127.0.0.1)', 'targets=(127.0.0.1)')))
        twice = self.replaced('SCRIPT\n\n# apt:', 'SCRIPT\n\nRUN echo 169.254.1.2\n\n# apt:')
        self.assertIn(wanted, self.problems(twice))
        # the canary's script moved to after the apt RUN
        text = self.text()
        start = text.index("RUN <<'SCRIPT'\n#!/bin/bash\nset -euo pipefail\nif [ \"$NETWORK_CANARY\"")
        stop = text.index('SCRIPT\n', start + 20) + len('SCRIPT\n')
        block = text[start:stop]
        moved = text[:start] + text[stop:]
        marker = 'RUN apt-get install -y --no-install-recommends libatomic1\n'
        self.assertIn(wanted, self.problems(moved.replace(marker, block + marker, 1)))

    def test_without_a_run_that_installs_ca_certificates_the_apt_rules_are_not_applied_at_all(self):
        problems = self.problems(self.text().replace('ca-certificates', 'ca-certificatez'))
        self.assertIn('Verify-Peer=false may appear only in the one RUN that installs ca-certificates', problems)
        self.assertFalse([problem for problem in problems if 'InRelease' in problem or 'canary must come' in problem], problems)

    def test_a_containerfile_that_is_not_utf8_is_refused_by_name(self):
        path = self.tmp / 'Containerfile.userspace'
        path.write_bytes(b'FROM \xff\xfe\n')
        with mock.patch.dict(images.CONTAINERFILES, {'userspace': path}), self.assertRaisesRegex(CheckError, '^Containerfile.userspace is not UTF-8$'):
            images.read_containerfile('userspace', LOCK)


class ReaderTests(Base):
    def test_a_playwright_lock_file_that_is_there_is_read_and_checked(self):
        path = self.tmp / 'playwright-image.lock'
        path.write_text(json.dumps(playwright_lock()))
        self.assertEqual(images.read_playwright_lock_file(path), playwright_lock())
        path.write_text(json.dumps(playwright_lock(schema=2)))
        with self.assertRaisesRegex(CheckError, 'unknown schema'):
            images.read_playwright_lock_file(path)
        with mock.patch.object(images, 'PLAYWRIGHT_LOCK_PATH', self.tmp / 'playwright-image.lock'):
            path.write_text(json.dumps(playwright_lock()))
            self.assertEqual(images.read_playwright_lock_file()['playwright_version'], '1.65.1')

    def test_a_status_paragraph_without_a_package_name_is_skipped(self):
        status = STATUS + '\nStatus: install ok installed\nVersion: 9\n\nDescription: nameless\n'
        self.assertEqual(images.package_set_hash(status.encode()), expected_set_hash())
        self.assertEqual(images.package_set_hash(b''), hashlib.sha256(b'').hexdigest())

    def test_a_browsers_entry_that_is_not_an_object_with_a_name_is_ignored(self):
        document = json.loads(BROWSERS_JSON)
        document['browsers'] = [7, 'chromium', {'name': 5, 'revision': '9'}, {'revision': '9'}, *document['browsers']]
        self.assertEqual(images.expected_browser_dirs(json.dumps(document).encode()), set(BROWSER_DIRS))

    def test_a_browsers_document_that_is_not_an_object_has_no_list(self):
        for document in (b'[]', b'{"browsers": 1}', b'{}'):
            with self.subTest(document), self.assertRaisesRegex(CheckError, 'browsers.json has no browsers list'):
                images.expected_browser_dirs(document)


class LocalRecordBrowsersTests(Base):
    def record(self, plock, **overrides):
        record = {'id': 'a' * 64, 'tree_hash': 'b' * 64, 'config_sha256': 'c' * 64, 'snapshot': plock['snapshot'],
                  'package_set_sha256': plock['package_set_sha256'], 'inrelease': dict(plock['inrelease']),
                  'browser_tree_sha256': plock['browser_tree_sha256'], 'playwright_version': plock['playwright_version']}
        record.update(overrides)
        return record

    def write(self, record):
        images.write_record(self.directory, 'browsers', record, ['["."]'])

    def test_a_recorded_browsers_image_that_equals_both_locks_is_returned(self):
        plock = playwright_lock()
        self.write(self.record(plock))
        self.assertEqual(images.local_record('browsers', self.directory, LOCK, plock)['id'], 'a' * 64)

    def test_a_browser_tree_that_differs_from_the_data_lock_is_named(self):
        plock = playwright_lock()
        self.write(self.record(plock, browser_tree_sha256='e' * 64))
        with self.assertRaisesRegex(ImageMissing, r'does not match the lock \(browser_tree_sha256\)\. Run: .*image build browsers'):
            images.local_record('browsers', self.directory, LOCK, plock)

    def test_a_playwright_version_that_differs_from_the_data_lock_is_named(self):
        plock = playwright_lock()
        self.write(self.record(plock, playwright_version='1.64.0'))
        with self.assertRaisesRegex(ImageMissing, r'does not match the lock \(playwright_version\)\. Run: '):
            images.local_record('browsers', self.directory, LOCK, plock)

    def test_every_difference_is_named_in_the_order_the_record_is_checked(self):
        plock = playwright_lock()
        self.write(self.record(plock, snapshot='20200101T000000Z', browser_tree_sha256='e' * 64, playwright_version='1.64.0'))
        with self.assertRaisesRegex(ImageMissing, r'\(snapshot, browser_tree_sha256, playwright_version\)'):
            images.local_record('browsers', self.directory, LOCK, plock)

    def test_a_browsers_record_without_a_data_lock_to_compare_with_is_a_missing_image_that_names_the_build(self):
        self.write(self.record(playwright_lock()))
        with mock.patch.object(images, 'PLAYWRIGHT_LOCK_PATH', self.tmp / 'nowhere' / 'playwright-image.lock'), \
                self.assertRaisesRegex(ImageMissing, r'No playwright-image\.lock: browsers are not locked yet\. Run: .*image build browsers'):
            images.local_record('browsers', self.directory, LOCK)


class OddHostAnswerTests(unittest.TestCase):
    def test_a_mount_path_that_is_not_absolute_is_refused(self):
        host = Answering(podman=HostResult(0, b'relative/mount\n', b''))
        with self.assertRaisesRegex(CheckError, 'podman image mount printed a relative path'):
            images.mount_image(host, 'a' * 64)
        self.assertEqual(host.calls, [['unshare', images.PODMAN, 'image', 'mount', 'a' * 64]])
        self.assertEqual(images.mount_image(Answering(podman=HostResult(0, b'/abs/mount\n', b'')), 'a' * 64), '/abs/mount')

    def test_a_listing_that_does_not_end_with_a_newline_is_truncated(self):
        for output in (b'["a"]\n["b"]', b'["a"]\n["b"]\n["c', b'x'):
            with self.subTest(output), self.assertRaisesRegex(CheckError, 'The tree listing is truncated'):
                images.entries_mounted(Answering(tree=HostResult(0, output, b'')), '/mount')
        self.assertEqual(images.entries_mounted(Answering(tree=HostResult(0, b'["a"]\n["b"]\n', b'')), '/mount'), ['["a"]', '["b"]'])
        self.assertEqual(images.entries_mounted(Answering(tree=HostResult(0, b'', b'')), '/mount'), [])

    def test_an_image_config_that_is_not_an_object_is_refused(self):
        for output in (b'[1, 2]\n', b'"text"\n', b'null\n', b'7\n'):
            with self.subTest(output), self.assertRaisesRegex(CheckError, 'The image config is not an object'):
                images.config_hash(Answering(podman=HostResult(0, output, b'')), 'a' * 64)
        config = {'Cmd': ['/bin/bash'], 'Env': ['A=1']}
        expected = hashlib.sha256(json.dumps(config, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        self.assertEqual(images.config_hash(Answering(podman=HostResult(0, json.dumps(config).encode(), b'')), 'a' * 64), expected)


class RestoringListener(FakeHost):
    """A host whose listener `answer`s at once, after it has said what `write` names (files of the listener's directory)."""

    def __init__(self, *args, write=(), answer=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.write, self.answer = dict(write), answer

    def canary_listener(self, code, words, *, timeout):
        self.listener_runs.append((code, list(words)))
        directory = Path(words[0])
        for name, text in self.write.items():
            (directory / name).write_text(text.format(port=words[1]))
        return self.answer


class CanaryEndingTests(Base):
    def test_a_listener_that_can_never_bind_a_port_is_retried_three_times_and_then_refused(self):
        host = RestoringListener(self.tmp, write={'error': 'cannot listen on 127.0.0.1:{port}: Address already in use'},
                                 answer=HostResult(1, b'', b'cannot listen'))
        with mock.patch.object(images.secrets, 'randbelow', side_effect=[1, 2, 3]) as picked, \
                self.assertRaisesRegex(CheckError, 'The canary listener could not find a free port'):
            with images.CanaryListener(host, self.tmp / 'canary', address='127.0.0.1'):
                self.fail('the listener must not start')
        self.assertEqual(len(host.listener_runs), 3)
        self.assertEqual([words[1] for _code, words in host.listener_runs], ['20001', '20002', '20003'])
        self.assertEqual(picked.call_count, 3)                 # one port per attempt, never the same twice in a row

    def test_a_listener_that_fails_to_start_for_another_reason_is_named_with_what_it_said(self):
        for answer, said in ((HostResult(2, b'', b'cannot create the log: disk full'), 'cannot create the log: disk full'), (None, 'no answer')):
            with self.subTest(said):
                host = RestoringListener(self.tmp, answer=answer)
                with self.assertRaisesRegex(CheckError, f"^The canary listener could not start: '{said}'$"):
                    with images.CanaryListener(host, self.tmp / 'canary', address='127.0.0.1'):
                        self.fail('the listener must not start')
                self.assertEqual(len(host.listener_runs), 1)          # nothing that is not a taken port is retried

    def test_a_listener_that_stops_with_no_answer_is_reported_as_ended_without_one(self):
        host = RestoringListener(self.tmp, write={'ready': '127.0.0.1'}, answer=None)
        listener = images.CanaryListener(host, self.tmp / 'canary', address='127.0.0.1')
        with listener:
            listener.thread.join(5)
            problem = listener.lost()
        self.assertIn('The canary listener stopped before the build ended (it ended without an answer)', problem)

    def test_a_listener_that_has_not_been_started_is_not_lost_and_not_even_a_thread_is_needed_to_say_so(self):
        listener = images.CanaryListener(FakeHost(self.tmp), self.tmp / 'canary')
        self.assertIsNone(listener.lost())
        listener.attempt = images.ListenerRun()
        self.assertIsNone(listener.attempt.thread)
        self.assertIsNone(listener.lost())

    def test_finishing_a_listener_that_never_started_does_nothing_and_finds_no_hits(self):
        listener = images.CanaryListener(FakeHost(self.tmp), self.tmp / 'canary')
        self.assertEqual(listener.finish(), [])
        self.assertFalse(listener.stopped)
        self.assertFalse((self.tmp / 'canary').exists())

    def test_finishing_an_attempt_that_has_no_thread_still_stops_it_and_reports_its_hits(self):
        attempt = images.ListenerRun()          # an attempt whose thread was never made: the listener is told to stop, and what it logged is still read
        directory = Path(tempfile.mkdtemp(prefix='canary-', dir=self.tmp))
        (directory / 'hits').write_text('127.0.0.1 <- 10.0.0.9\n')
        listener = images.CanaryListener(FakeHost(self.tmp), self.tmp)
        listener.directory, listener.attempt = directory, attempt
        self.assertEqual(listener.finish(), ['127.0.0.1 <- 10.0.0.9'])
        self.assertTrue((directory / 'stop').exists())
        self.assertTrue(listener.stopped)
        self.assertEqual(listener.finish(), ['127.0.0.1 <- 10.0.0.9'])          # told once, and still readable
        self.assertIsNone(attempt.alive_at_stop)
        self.assertIsNone(attempt.alive_after_join)

    def test_a_listener_that_ended_by_itself_with_status_0_before_it_was_told_to_stop_is_still_lost(self):
        host = RestoringListener(self.tmp, write={'ready': '127.0.0.1'}, answer=HostResult(0, b'', b''))
        listener = images.CanaryListener(host, self.tmp / 'canary', address='127.0.0.1')
        with listener:
            listener.thread.join(5)
        self.assertIn('stopped before the build ended', listener.lost())          # it ended by itself before it was told to stop


class CreatedAndBuildOneTests(Base):
    def test_removing_images_that_this_run_does_not_hold_still_asks_for_each_and_keeps_the_list(self):
        host = FakeHost(self.tmp)
        created = images.Created(host)
        created.ids.append('1' * 64)
        created.remove(['2' * 64])
        self.assertEqual(host.calls, [['rmi', '2' * 64]])
        self.assertEqual(created.ids, ['1' * 64])
        created.remove()
        self.assertEqual(host.calls[-1], ['rmi', '1' * 64])
        self.assertEqual(created.ids, [])

    def test_a_refused_removal_is_not_an_error_and_the_image_is_forgotten_all_the_same(self):
        class Refusing(FakeHost):
            def podman(self, args, *, timeout, stdin=None, cwd=None):
                raise RuntimeError('refused')
        created = images.Created(Refusing(self.tmp))
        created.ids.append('1' * 64)
        created.remove()
        self.assertEqual(created.ids, [])          # forgotten either way: the build's own error is what matters

    def test_a_build_whose_tag_names_no_image_has_no_id(self):
        class NoImage(FakeHost):
            def podman(self, args, *, timeout, stdin=None, cwd=None):
                if args[:2] == ['image', 'inspect'] and args[3] != '{{json .Config}}':
                    return HostResult(1, b'', b'no such image')
                return super().podman(args, timeout=timeout, stdin=stdin, cwd=cwd)
        host = NoImage(self.tmp, specs=[userspace_files()])
        context = self.tmp / 'context'
        context.mkdir()
        with self.assertRaisesRegex(CheckError, 'The built image has no ID'):
            images.build_one('userspace', host, context=context, containerfile=self.tmp / 'c.Containerfile', lock=userspace_lock(),
                             playwright_lock=None, created=images.Created(host))
        self.assertEqual(images.SEEN_IMAGE_IDS, set())


class ExamineBrowsersTests(Base):
    def files(self, dirs=BROWSER_DIRS):
        values = images.lock_values('userspace', userspace_lock())
        files = {images.BUILD_RECORD: record_text('browsers', values=values, package_set_sha256=expected_set_hash()),
                 images.DPKG_STATUS: STATUS, images.UNOWNED_LIST: '/etc/passwd\n', 'etc/os-release': 'ID=ubuntu\n'}
        for name in dirs:
            files[f'ms-playwright/{name}/INSTALLATION_COMPLETE'] = ''
        return files

    def examine(self, dirs, browsers_json):
        host = FakeHost(self.tmp)
        identifier = host.make_image(self.files(dirs))
        values = images.lock_values('userspace', userspace_lock())
        result = images.examine('browsers', host, identifier, values, playwright_version='1.65.1', browsers_json=browsers_json)
        self.assertEqual(host.mounted, [])
        return host, identifier, result

    def test_without_the_locked_browsers_json_the_directories_are_not_compared_but_the_browser_tree_is_hashed(self):
        host, identifier, result = self.examine(BROWSER_DIRS[:-1], None)          # webkit is missing, and nothing says it should be there
        self.assertEqual(result['browser_tree_sha256'], treehash.tree_hash(str(host.images[identifier]), 'ms-playwright'))
        self.assertIn(('--under ms-playwright', str(host.images[identifier]), ()), host.tree_calls)

    def test_with_the_locked_browsers_json_the_same_image_is_refused(self):
        with self.assertRaisesRegex(CheckError, r'missing \[.webkit-2388.\]'):
            self.examine(BROWSER_DIRS[:-1], BROWSERS_JSON)

    def test_an_image_with_every_locked_browser_passes_the_comparison(self):
        _host, _identifier, result = self.examine(BROWSER_DIRS, BROWSERS_JSON)
        self.assertEqual(result['record']['playwright_version'], '1.65.1')


class CopyTests(Base):
    def setUp(self):
        super().setUp()
        self.source = self.tmp / 'source'
        self.source.mkdir()
        self.destination = self.tmp / 'copy'

    def stop_after(self, seconds):
        """A copy that opens a FIFO without O_NONBLOCK waits for a writer for ever: the alarm turns that into a failure of this test."""
        def alarm(_number, _frame):
            raise AssertionError(f'the copy was still blocked after {seconds} s (opening a FIFO must not wait for a writer)')
        old = signal.signal(signal.SIGALRM, alarm)
        self.addCleanup(signal.signal, signal.SIGALRM, old)
        self.addCleanup(signal.setitimer, signal.ITIMER_REAL, 0)
        signal.setitimer(signal.ITIMER_REAL, seconds)

    def swap_before_open(self, name, swap):
        """Run `swap()` once, between the copy's listing of `name` and its open of it (the race the copy must notice)."""
        real_open, done = os.open, []

        def racing(path, flags, *args, **kwargs):
            if path == name and kwargs.get('dir_fd') is not None and not done:
                done.append(True)
                swap()
            return real_open(path, flags, *args, **kwargs)
        return mock.patch.object(os, 'open', racing), done

    def test_a_tree_deeper_than_the_limit_is_refused_with_the_path_where_it_became_too_deep(self):
        (self.source / 'a' / 'b' / 'c').mkdir(parents=True)
        with mock.patch.object(images, 'COPY_DEPTH', 1), self.assertRaisesRegex(CheckError, r"deeper than 1 levels: 'a/b/'"):
            images.copy_checked(self.source, self.destination)

    def test_a_tree_exactly_as_deep_as_the_limit_is_copied(self):
        (self.source / 'a' / 'b').mkdir(parents=True)
        (self.source / 'a' / 'b' / 'f').write_text('x')
        with mock.patch.object(images, 'COPY_DEPTH', 2):
            images.copy_checked(self.source, self.destination)
        self.assertEqual((self.destination / 'a' / 'b' / 'f').read_text(), 'x')

    def test_a_directory_swapped_for_another_between_the_listing_and_the_open_is_refused(self):
        (self.source / 'sub').mkdir()
        (self.source / 'sub' / 'f').write_text('x')

        def swap():
            os.rename(self.source / 'sub', self.source / 'old')
            (self.source / 'sub').mkdir()
        patch, done = self.swap_before_open('sub', swap)
        with patch, self.assertRaisesRegex(CheckError, r"A directory was replaced during the copy: 'sub'"):
            images.copy_checked(self.source, self.destination)
        self.assertEqual(done, [True])
        self.assertFalse((self.destination / 'sub' / 'f').exists())

    def test_a_file_swapped_for_another_file_between_the_listing_and_the_open_is_refused(self):
        (self.source / 'f').write_text('one')

        def swap():
            (self.source / 'new').write_text('two')
            os.replace(self.source / 'new', self.source / 'f')
        patch, _done = self.swap_before_open('f', swap)
        with patch, self.assertRaisesRegex(CheckError, r"A file stopped being a regular file during the copy: 'f'"):
            images.copy_checked(self.source, self.destination)
        self.assertFalse((self.destination / 'f').exists())

    def test_a_file_swapped_for_a_fifo_is_refused_without_blocking(self):
        (self.source / 'f').write_text('one')

        def swap():
            os.mkfifo(self.source / 'new')
            os.replace(self.source / 'new', self.source / 'f')
        patch, _done = self.swap_before_open('f', swap)
        self.stop_after(5)
        with patch, self.assertRaisesRegex(CheckError, 'stopped being a regular file during the copy'):
            images.copy_checked(self.source, self.destination)

    def test_an_untouched_tree_is_copied_with_its_modes(self):
        (self.source / 'd').mkdir(mode=0o750)
        (self.source / 'd' / 'f').write_text('x')
        (self.source / 'd' / 'f').chmod(0o640)
        images.copy_checked(self.source, self.destination)
        self.assertEqual((self.destination / 'd' / 'f').read_text(), 'x')
        self.assertEqual((self.destination / 'd').stat().st_mode & 0o777, 0o750)
        self.assertEqual((self.destination / 'd' / 'f').stat().st_mode & 0o777, 0o640)


class InventoryTests(Base):
    def test_an_install_without_an_inventory_names_the_wrapper_to_run(self):
        with self.assertRaisesRegex(CheckError, r'No install inventory \(app-tree.manifest.json\); run the install wrapper'):
            images.read_inventory(self.directory)

    def test_an_inventory_that_is_there_is_read_as_strict_json(self):
        document = {'version': 1, 'entries': []}
        (self.directory / 'app-tree.manifest.json').write_text(json.dumps(document))
        self.assertEqual(images.read_inventory(self.directory), document)
        (self.directory / 'app-tree.manifest.json').write_text('{"version": 1, "version": 1}')
        with self.assertRaisesRegex(CheckError, 'Duplicate key in a JSON document'):
            images.read_inventory(self.directory)
        (self.directory / 'app-tree.manifest.json').write_text('{')
        with self.assertRaisesRegex(CheckError, 'the install inventory is not valid JSON'):
            images.read_inventory(self.directory)

    def modules(self):
        modules = self.tmp / 'node_modules'
        for package in ('playwright', 'playwright-core'):
            (modules / package).mkdir(parents=True)
            (modules / package / 'package.json').write_text(json.dumps({'version': '1.65.1'}))
        (modules / 'playwright-core' / 'browsers.json').write_bytes(b'{"browsers": []}')
        return modules

    def test_the_inputs_of_a_browsers_build_read_the_inventory_from_the_state_directory_when_none_is_given(self):
        (self.directory / 'app-tree.manifest.json').write_text(json.dumps({'version': 1, 'entries': ['from the directory']}))
        inputs = images._browsers_inputs(self.directory, LOCK, playwright_lock(), BROWSERS_JSON, self.modules(), False, None)
        self.assertEqual(inputs['inventory'], {'version': 1, 'entries': ['from the directory']})
        self.assertEqual(inputs['browsers_json'], BROWSERS_JSON)          # given: the one in node_modules (which has no browsers) is not read
        self.assertEqual(inputs['version'], '1.65.1')
        self.assertEqual(inputs['values']['snapshot'], SNAPSHOT)

    def test_an_inventory_that_is_given_is_not_looked_for_and_browsers_json_comes_from_the_modules_when_not_given(self):
        modules = self.modules()
        (modules / 'playwright-core' / 'browsers.json').write_bytes(BROWSERS_JSON)
        inputs = images._browsers_inputs(self.directory, LOCK, playwright_lock(), None, modules, False, {'given': True})
        self.assertEqual(inputs['inventory'], {'given': True})
        self.assertEqual(inputs['browsers_json'], BROWSERS_JSON)

    def test_a_browsers_build_without_an_inventory_stops_before_anything_else_is_read(self):
        with self.assertRaisesRegex(CheckError, 'No install inventory'):
            images._browsers_inputs(self.directory, LOCK, playwright_lock(), BROWSERS_JSON, self.tmp / 'no-modules', False, None)

    def test_two_builds_with_equal_browser_trees_and_different_package_sets_are_refused(self):
        first = {'browser_tree_sha256': 'a' * 64, 'record': {'package_set_sha256': 'b' * 64}, 'lines': [], 'config_sha256': 'c' * 64}
        other = copy.deepcopy(first)
        images._equal_builds(first, other)
        other['record']['package_set_sha256'] = 'e' * 64
        with self.assertRaisesRegex(CheckError, 'Two builds gave different package sets; no lock was written'):
            images._equal_builds(first, other)


class MainTests(Base):
    def lock_file(self):
        path = self.tmp / 'playwright-image.lock'
        path.write_text(json.dumps(playwright_lock()))
        return path

    def test_build_args_prints_the_words_for_the_userspace_image(self):
        status, output = run_main('build-args', 'userspace')
        self.assertEqual((status, output), (0, ' '.join(images.build_args('userspace')) + '\n'))
        self.assertIn(f'--build-arg SNAPSHOT={SNAPSHOT}', output)

    def test_build_args_for_the_browsers_image_adds_the_playwright_version_from_its_lock(self):
        with mock.patch.object(images, 'PLAYWRIGHT_LOCK_PATH', self.lock_file()):
            status, output = run_main('build-args', 'browsers')
        self.assertEqual(status, 0)
        self.assertIn('--build-arg PLAYWRIGHT_VERSION=1.65.1', output)
        self.assertIn(f"--build-arg PACKAGE_SET_SHA256={'c' * 64}", output)

    def test_build_args_for_the_browsers_image_without_its_lock_fails(self):
        with mock.patch.object(images, 'PLAYWRIGHT_LOCK_PATH', self.tmp / 'absent.lock'):
            status, output = run_main('build-args', 'browsers')
        self.assertEqual((status, output), (1, 'FAIL No absent.lock: browsers are not locked yet\n'))

    def test_a_kind_that_does_not_exist_is_a_usage_error(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            images.main(['build-args', 'other'])
        self.assertEqual(caught.exception.code, 2)

    def test_check_record_accepts_a_userspace_record_that_matches_the_lock(self):
        path = self.tmp / 'record'
        path.write_text(record_text())
        self.assertEqual(run_main('check-record', 'userspace', str(path)), (0, 'OK userspace build record matches the lock\n'))

    def test_check_record_of_the_browsers_image_also_compares_the_playwright_version(self):
        plock = playwright_lock()
        values = images.lock_values('browsers', LOCK, plock)
        good, bad = self.tmp / 'good', self.tmp / 'bad'
        good.write_text(record_text('browsers', values=values))
        bad.write_text(record_text('browsers', values=values, playwright_version='1.64.0'))
        with mock.patch.object(images, 'PLAYWRIGHT_LOCK_PATH', self.lock_file()):
            self.assertEqual(run_main('check-record', 'browsers', str(good)), (0, 'OK browsers build record matches the lock\n'))
            status, output = run_main('check-record', 'browsers', str(bad))
        self.assertEqual(status, 1)
        self.assertEqual(output, 'FAIL The image does not match its lock: the Playwright version differs from the lock\n')

    def test_check_record_of_a_record_that_differs_fails_with_the_reason_and_status_1(self):
        path = self.tmp / 'record'
        path.write_text(record_text(snapshot='20200101T000000Z'))
        status, output = run_main('check-record', 'userspace', str(path))
        self.assertEqual((status, output), (1, 'FAIL The image does not match its lock: snapshot differs from the lock\n'))

    def test_check_record_of_a_file_that_is_not_utf8_is_an_error_not_a_failure(self):
        path = self.tmp / 'record'
        path.write_bytes(b'snapshot=\xff\n')
        status, output = run_main('check-record', 'userspace', str(path))
        self.assertEqual(status, 2)
        self.assertTrue(output.startswith("ERROR 'utf-8' codec can't decode byte 0xff"), output)

    def test_check_record_of_a_file_that_is_not_there_is_a_failure_that_names_it(self):
        status, output = run_main('check-record', 'userspace', str(self.tmp / 'nothing'))
        self.assertEqual(status, 1)
        self.assertRegex(output, r'^FAIL Cannot read .*nothing.*: No such file or directory\n$')

    def test_an_error_of_the_file_system_is_reported_with_its_reason_and_status_2(self):
        with mock.patch.object(images, 'build_args', side_effect=OSError(28, 'No space left on device')):
            self.assertEqual(run_main('build-args', 'userspace'), (2, 'ERROR No space left on device\n'))
        with mock.patch.object(images, 'build_args', side_effect=OSError('no number')):
            self.assertEqual(run_main('build-args', 'userspace'), (2, 'ERROR no number\n'))

    def test_lock_check_confirms_the_lock_and_both_containerfiles(self):
        self.assertEqual(run_main('lock-check'), (0, 'OK images.lock and the Containerfiles agree\n'))

    def test_lock_check_with_a_review_day_applies_the_seven_day_cooldown(self):
        snapshot = datetime.strptime(LOCK['userspace']['snapshot'], '%Y%m%dT%H%M%SZ')          # the days follow the committed lock: it is relocked from time to time
        accepted = (snapshot + timedelta(days=8)).strftime('%Y-%m-%d')          # its cutoff (day minus 7) is the day after the snapshot at 00:00Z
        refused = (snapshot + timedelta(days=6)).strftime('%Y-%m-%d')          # its cutoff is the day before the snapshot
        self.assertEqual(run_main('lock-check', '--review-day', accepted), (0, 'OK images.lock and the Containerfiles agree\n'))
        status, output = run_main('lock-check', '--review-day', refused)
        self.assertEqual(status, 1)
        self.assertRegex(output, rf'^FAIL Snapshot {LOCK["userspace"]["snapshot"]} is later than \S+, the cutoff for review day {refused} \(7-day cooldown\)\n$')
        status, output = run_main('lock-check', '--review-day', 'tomorrow')
        self.assertEqual((status, output), (1, "FAIL Bad review day 'tomorrow'; expected YYYY-MM-DD\n"))

    def test_lock_check_fails_when_a_containerfile_breaks_its_rules(self):
        edited = self.tmp / 'Containerfile.userspace'
        edited.write_text(images.CONTAINERFILES['userspace'].read_text() + 'RUN curl http://example.invalid\n')
        with mock.patch.dict(images.CONTAINERFILES, {'userspace': edited}):
            status, output = run_main('lock-check')
        self.assertEqual(status, 1)
        self.assertTrue(output.startswith('FAIL Containerfile.userspace breaks its rules: '), output)

    def test_a_missing_command_is_a_usage_error(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            images.main([])
        self.assertEqual(caught.exception.code, 2)


if __name__ == '__main__':
    unittest.main()
