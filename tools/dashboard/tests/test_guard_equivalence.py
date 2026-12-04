"""The simplified patterns of box.py match exactly what the ones they replaced matched.

Each rewrite below is a pure simplification of a security pattern (a character class that listed both cases under IGNORECASE, a regular expression with a backtracking tail): the old and the new
pattern are compared on every single character of the first 0x3000 code points, on the characters that fold onto ASCII letters (the Kelvin sign, the long s), and on every string of a small alphabet
up to a length that covers the pattern's cases."""

import itertools
import re
import unittest

from tools.dashboard import box

OLD_ENGINE_NAME = re.compile(r'(podman|buildah|skopeo|docker|nerdctl|crictl|runc|crun|conmon|ctr|lxc|lxd|incus)([-_.][A-Za-z0-9._-]*)?', re.IGNORECASE)
OLD_ENGINE_TOKEN = re.compile(r'(?<![A-Za-z0-9_])(podman|buildah|skopeo|docker|nerdctl|crictl|distrobox|host-spawn|flatpak-spawn|systemd-run|nsenter)(?![A-Za-z0-9_])', re.IGNORECASE)
OLD_HEREDOC_RUN = re.compile(r"RUN(?:[ \t]+--mount=[^ \t]+)*[ \t]+<<'([A-Za-z_][A-Za-z0-9_]*)'", re.IGNORECASE | re.ASCII)
OLD_STAGE_NUMBER = re.compile(r'0|[1-9][0-9]{0,3}', re.ASCII)
OLD_COPY_SOURCE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_./-]*', re.ASCII)
OLD_COPY_DESTINATION = re.compile(r'/?[A-Za-z0-9_][A-Za-z0-9_./-]*', re.ASCII)
OLD_ALL_FLAG = re.compile(r'--(all|latest)|-[A-Za-z]*[al][A-Za-z]*')
CHARACTERS = [chr(code) for code in range(0x3000)] + ['K', 'ſ', '\U0001d41a', 'ａ', 'Ａ', 'İ', 'ı']


def pattern_starting(prefix):
    """The one pattern of the Containerfile parse whose text starts with `prefix` (found by its text, not by its place in the tuple)."""
    found = [p for p in (*box.CONTAINERFILE_PATTERNS, *box.CONTAINERFILE_COPY_PATTERNS) if p.pattern.startswith(prefix)]
    assert len(found) == 1, prefix
    return found[0]


class SimplifiedPatternsMatchTheSameStrings(unittest.TestCase):
    def same(self, old, new, text, method='fullmatch'):
        a, b = getattr(old, method)(text), getattr(new, method)(text)
        self.assertEqual(bool(a), bool(b), repr(text))
        if a and b:
            self.assertEqual(a.groups(), b.groups(), repr(text))

    def test_the_engine_name_class_without_the_upper_case_range(self):
        for character in CHARACTERS:
            for text in ('podman-' + character, 'podman_x' + character, 'crun.' + character + 'a', 'incus-a' + character + 'b'):
                self.same(OLD_ENGINE_NAME, box.ENGINE_NAME, text)
        for text in ('podman', 'PODMAN-X', 'Podman_A.b-c', 'docker.', 'lxc-', 'runc-1.2', 'conmon-K', 'ctr-ſ', 'podmans', 'xpodman', 'podman x', 'podman--', 'podman-A-Z-a-z'):
            self.same(OLD_ENGINE_NAME, box.ENGINE_NAME, text)

    def test_the_engine_token_lookarounds_without_the_upper_case_range(self):
        for character in CHARACTERS:
            for text in (character + 'podman', 'podman' + character, 'x' + character + 'docker ' + character, 'a podman' + character + ' b'):
                self.same(OLD_ENGINE_TOKEN, box.ENGINE_TOKEN, text, 'search')
        for text in ('podman', 'xpodman', 'podmanx', 'Podman', 'a Podman b', 'a_Podman', '9docker', 'docker9', 'systemd-run', 'flatpak-spawnX', '-nsenter-', 'host-spawn_'):
            self.same(OLD_ENGINE_TOKEN, box.ENGINE_TOKEN, text, 'search')

    def test_the_heredoc_tag_classes_without_the_upper_case_range(self):
        for character in CHARACTERS:
            for tag in (character, 'a' + character, '_' + character, 'A' + character + 'z', character + '0'):
                self.same(OLD_HEREDOC_RUN, pattern_starting('RUN'), "RUN <<'" + tag + "'")
        for tag in ('EOF', 'eof', 'Script_1', '_', '1x', 'A-B', 'tag', 'TAG0'):
            self.same(OLD_HEREDOC_RUN, pattern_starting('RUN'), "RUN <<'" + tag + "'")

    def test_the_ascii_shorthand_classes_of_the_containerfile_patterns(self):
        for character in CHARACTERS:
            self.same(OLD_STAGE_NUMBER, pattern_starting('0|'), '1' + character)
            self.same(OLD_STAGE_NUMBER, pattern_starting('0|'), character)
            for text in (character, 'a' + character, '/' + character, '/a' + character + 'b', 'a/' + character, 'a.' + character + '-'):
                self.same(OLD_COPY_SOURCE, box.CONTAINERFILE_COPY_PATTERNS[0], text)
                self.same(OLD_COPY_DESTINATION, box.CONTAINERFILE_COPY_PATTERNS[1], text)
        for text in ('0', '00', '10', '9999', '10000', '01', '', '٣', '１'):
            self.same(OLD_STAGE_NUMBER, pattern_starting('0|'), text)
        for text in ('node', '/node', 'a/b.c-d_e', '.a', '-a', '//a', 'a b', 'a:b', '', '/', 'é'):
            self.same(OLD_COPY_SOURCE, box.CONTAINERFILE_COPY_PATTERNS[0], text)
            self.same(OLD_COPY_DESTINATION, box.CONTAINERFILE_COPY_PATTERNS[1], text)

    def test_the_all_flag_pattern_without_a_backtracking_tail(self):
        alphabet = ['-', 'a', 'l', 'b', 'A', 'L', 'z', '1', '=']
        for length in range(0, 7):
            for combination in itertools.product(alphabet, repeat=length):
                self.same(OLD_ALL_FLAG, box.ALL_FLAG, ''.join(combination))
        for text in ('--all', '--latest', '--alll', '-al', '-la', '-xyz', '-xlz', '-' + 'x' * 5000, '-' + 'x' * 5000 + 'a', '-' + 'x' * 5000 + '1'):
            self.same(OLD_ALL_FLAG, box.ALL_FLAG, text)

    def test_the_new_all_flag_pattern_is_linear_on_a_long_refusal(self):
        import time
        started = time.monotonic()
        self.assertIsNone(box.ALL_FLAG.fullmatch('-' + 'b' * 200000 + '1'))
        self.assertLess(time.monotonic() - started, 2.0)


if __name__ == '__main__':
    unittest.main()
