"""The code-quality round for toolchain.py, images.py and treehash.py: what a refactor must keep, and the one behaviour that changed.

Changed: when the removal of a scratch directory fails while a command is already failing, the failure of the removal becomes a note on the error that is
raised (as before); an interrupt (KeyboardInterrupt, SystemExit) during that removal is no longer swallowed (it used to be caught with everything else). The
other changes of the round move code into helpers and must not change an answer; the tests that pin the answers (the rules of the Containerfiles, the build
flow, the constant reader, the walk of a Node root, the tree hash) are the existing ones, and a few more are here for what no test named.
"""

import re
import unittest
from pathlib import Path
from unittest import mock

from tools.dashboard import images, toolchain
from tools.dashboard.tests import test_images


class TheRemovalAfterAFailure(unittest.TestCase):
    def test_a_failed_removal_is_a_note_on_the_error_that_is_raised(self):
        error = RuntimeError('the command failed')
        with mock.patch.object(toolchain, 'remove_scratch', side_effect=OSError(16, 'Device or resource busy')):
            toolchain._remove_after_failure(error, Path('/x'), object(), object())
        self.assertEqual(notes(error), ['[Errno 16] Device or resource busy'])

    def test_a_clean_removal_adds_no_note(self):
        error = RuntimeError('the command failed')
        with mock.patch.object(toolchain, 'remove_scratch') as removed:
            toolchain._remove_after_failure(error, Path('/x'), 'identity', 'supervisor')
        removed.assert_called_once_with(Path('/x'), 'identity', 'supervisor')
        self.assertEqual(notes(error), [])

    def test_an_interrupt_during_the_removal_is_not_swallowed(self):
        for interrupt in (KeyboardInterrupt, SystemExit):
            with self.subTest(interrupt.__name__):
                error = RuntimeError('the command failed')
                with mock.patch.object(toolchain, 'remove_scratch', side_effect=interrupt()), self.assertRaises(interrupt):
                    toolchain._remove_after_failure(error, Path('/x'), object(), object())
                self.assertEqual(notes(error), [])

    def test_the_three_commands_use_it(self):
        """install_node, lock_scratch and relock_check hand a failure to it and re-raise the original error."""
        source = Path(toolchain.__file__).read_text()
        self.assertEqual(len(re.findall(r'^\s+_remove_after_failure\(exc, scratch, identity, supervisor\)$', source, re.M)), 3)
        self.assertNotIn('except BaseException as cleanup', source)


def notes(error):
    return list(getattr(error, '__notes__', []))


class TheBuildStillStopsOnABrokenImagesJson(test_images.Base):
    """`images.build` reads an existing images.json before it builds (the value is not used; a broken file must still stop the build)."""

    def test_a_broken_images_json_stops_the_build_before_any_host_call(self):
        (self.directory / 'images.json').write_text('{ not json')
        host = test_images.FakeHost(self.tmp, specs=[test_images.userspace_files()])
        with self.assertRaises(images.CheckError) as caught:
            test_images.build_image('userspace', host=host, directory=self.directory, lock=test_images.userspace_lock())
        self.assertNotIsInstance(caught.exception, images.ImageMissing)
        self.assertEqual(host.calls, [])

    def test_a_missing_images_json_does_not(self):
        host = test_images.FakeHost(self.tmp, specs=[test_images.userspace_files()])
        record = test_images.build_image('userspace', host=host, directory=self.directory, lock=test_images.userspace_lock())
        self.assertIn(record['id'], host.built)


class TheContainerfileRulesKeepTheirOrder(unittest.TestCase):
    """rule_problems is a sequence of checks; the list it returns keeps the order of the checks, which the messages of a build refusal show. One problem of every step is made at once, so that two steps that swap places change the order of the list."""

    def positions(self, kind, spoiled, order):
        problems = images.rule_problems(kind, spoiled, images.read_images_lock())
        found = [[index for index, problem in enumerate(problems) if marker in problem] for marker in order]
        self.assertTrue(all(found), (order, problems))
        return [first[0] for first in found], problems

    def test_the_problems_of_a_spoiled_userspace_file_come_in_the_order_of_the_checks(self):
        text = images.CONTAINERFILES['userspace'].read_text()
        spoiled = re.sub(r'^FROM .*$', 'FROM ubuntu:24.04', text, count=1, flags=re.M)
        spoiled = '# syntax=docker/dockerfile:1\n' + spoiled.replace('/proc/net/route', '/proc/net/dev').replace('ARG CANARY_PORT=0\n', '')
        spoiled = spoiled.replace('libatomic1', 'libatomic').replace('dpkg --verify', 'true')
        spoiled += '\nRUN echo wget\nCOPY . /x\nRUN echo /etc/apt/extra\nRUN echo Verify-Peer\nRUN echo oops >&2\n'
        order = ['parser directive', 'FROM lines must be', "forbidden text 'wget'", 'COPY is limited', 'only these apt paths',
                 'Verify-Peer=false may appear only', 'must stop the build', 'the canary must run', 'missing ARG CANARY_PORT',
                 'must install libatomic1', 'the build record step is missing']
        positions, problems = self.positions('userspace', spoiled, order)
        self.assertEqual(positions, sorted(positions), problems)
        self.assertEqual(len(set(positions)), len(order), problems)

    def test_the_problems_of_a_spoiled_browsers_file_come_in_the_order_of_the_checks(self):
        text = images.CONTAINERFILES['browsers'].read_text()
        spoiled = text.replace('libatomic1', 'libatomic').replace('playwright_version=', 'pw_version=').replace('dpkg --verify', 'true')
        order = ['must install libatomic1', 'does not name the Playwright version', 'the build record step is missing']
        positions, problems = self.positions('browsers', spoiled, order)
        self.assertEqual(positions, sorted(positions), problems)

    def test_the_committed_files_have_no_problem(self):
        for kind in images.KINDS:
            with self.subTest(kind):
                self.assertEqual(images.rule_problems(kind, images.CONTAINERFILES[kind].read_text(), images.read_images_lock()), [])


class TheDownloadsFollowOnlyHttpsLinks(unittest.TestCase):
    """The bootstrap of mise is a helper copied from the origin commit, held to it by a test that skips when git cannot read that commit; these tests hold its curl flags in every checkout, and the download of the two signature inputs with it."""

    def flags(self, command):
        index = command.index('--proto')
        return tuple(command[index:index + 4]), command.count('--proto'), command.count('--proto-redir')

    def test_the_bootstrap_of_mise_allows_only_https_links_and_five_redirects(self):
        with mock.patch.object(toolchain, 'run') as run, mock.patch.object(toolchain, 'extract_mise'):
            toolchain.bootstrap_mise(Path('/s'), {}, object())
        command = list(run.call_args.args[0])
        self.assertEqual(self.flags(command), (('--proto', '=https', '--proto-redir', '=https'), 1, 1))
        self.assertEqual(command[command.index('--max-redirs'):][:2], ['--max-redirs', '5'])
        self.assertEqual(command[-2:], ['--', toolchain.MISE_URL])

    def test_the_download_of_the_signature_inputs_uses_the_same_flags(self):
        with mock.patch.object(toolchain, 'run') as run:
            toolchain.bounded_download('https://example.invalid/x', Path('/s/x'), 100, object(), {}, Path('/s'))
        command = list(run.call_args.args[0])
        self.assertEqual(self.flags(command), (toolchain.CURL_HTTPS_ONLY, 1, 1))
        self.assertEqual(toolchain.CURL_HTTPS_ONLY, ('--proto', '=https', '--proto-redir', '=https'))


class TheContainerfileScriptsFollowTheShellRules(unittest.TestCase):
    """The shell rules the build scripts are held to (quoted expansions, a default case, no bare positional parameter, no overlong line); the two files must also stay acceptable to the guard."""

    def texts(self):
        return {kind: images.CONTAINERFILES[kind].read_text() for kind in images.KINDS}

    def test_no_line_is_longer_than_120_characters(self):
        for kind, text in self.texts().items():
            with self.subTest(kind):
                self.assertEqual([number for number, line in enumerate(text.split('\n'), 1) if len(line) > 120], [])

    def test_the_canary_probes_a_quoted_list_that_has_the_gateway_only_when_there_is_one(self):
        for kind, text in self.texts().items():
            with self.subTest(kind):
                self.assertNotIn('${gateway}', text)
                self.assertIn('targets=(169.254.1.2 127.0.0.1)', text)
                self.assertIn('if [ -n "$gateway" ]; then\n        targets+=("$gateway")\n    fi\n    for target in "${targets[@]}"; do', text)

    def test_the_canary_case_has_a_default_branch(self):
        for kind, text in self.texts().items():
            with self.subTest(kind):
                self.assertIn('                ;;\n            *)\n                ;;\n        esac', text)

    def test_the_check_function_names_its_positional_parameters(self):
        for kind, text in self.texts().items():
            with self.subTest(kind):
                body = text.split('check() {\n', 1)[1].split('\n}\n', 1)[0]
                self.assertEqual(re.findall(r'\$\{?[0-9]', body), ['$1', '$2'], body)
                self.assertIn('local release="$1"', body)
                self.assertIn('local expected="$2"', body)

    def test_the_files_pass_the_rules_and_the_guard_and_their_pins(self):
        from tools.dashboard import box
        lock = images.read_images_lock()
        for kind, path in images.CONTAINERFILES.items():
            with self.subTest(kind):
                data = path.read_bytes()
                self.assertEqual(images.containerfile_problems(kind, data.decode('ascii'), lock), [])
                self.assertIsNone(box.containerfile_problem(data))


if __name__ == '__main__':
    unittest.main()
