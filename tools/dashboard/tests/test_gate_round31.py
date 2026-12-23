"""Regression tests for S4 round 31 (N36: a change of SONAR_RETRY_JOB_HASHES gets an SA-CHANGED advisory line).

The two tables of the pinned code (`SONAR_CODE_PINS`, `SONAR_CI_LISTING`) are named by the advisory `toolchain-changed` job when a tools pull request
changes them; the retry job's hashes were not, so a change of which versions of the retry job main's gate accepts was silent there. It is named now,
by the same rule: head's `gate.py` is read as data, and a pair that differs from main's, or that cannot be read as a pair of hashes, is one line.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.test_gate_round21 import GATE_SOURCE, REAL, advisory  # noqa: E402

CURRENT = gate.SONAR_RETRY_JOB_HASHES[0]
LINE = "SONAR_RETRY_JOB_HASHES = ('%s', None)" % CURRENT
NAMED = "the versions of the retry job that main's gate will accept change"


def head_with(new_line):
    text = GATE_SOURCE.decode()
    assert LINE in text
    return dict(REAL, **{'tools/dashboard/gate.py': ('100644', text.replace(LINE, new_line, 1).encode())})


def base():
    return dict(REAL, **{'tools/dashboard/gate.py': ('100644', GATE_SOURCE)})


def retry_lines(found):
    return [(p, m) for p, m in found if 'retry job' in m]


class TheAdvisoryNamesTheRetryHashes(unittest.TestCase):
    def test_a_next_hash_is_named(self):
        found = retry_lines(advisory(base(), head_with("SONAR_RETRY_JOB_HASHES = ('%s', '%s')" % (CURRENT, 'e' * 64))))
        self.assertEqual([p for p, _m in found], ['tools/dashboard/gate.py'])
        self.assertTrue(found[0][1].startswith('the retry job hashes: the accepted versions of the retry job differ from main\'s'), found)
        self.assertIn(NAMED, found[0][1])

    def test_the_current_hash_replaced_or_the_pair_emptied_is_named(self):
        for label, line in (('another current', "SONAR_RETRY_JOB_HASHES = ('%s', None)" % ('d' * 64)),
                            ('the pair swapped', "SONAR_RETRY_JOB_HASHES = (None, '%s')" % CURRENT),
                            ('an empty current', "SONAR_RETRY_JOB_HASHES = (None, None)")):
            with self.subTest(label):
                self.assertEqual(len(retry_lines(advisory(base(), head_with(line)))), 1)

    def test_an_unreadable_constant_is_named_and_an_unchanged_gate_is_not(self):
        for label, line in (('a call', "SONAR_RETRY_JOB_HASHES = tuple(['%s', None])" % CURRENT),
                            ('three items', "SONAR_RETRY_JOB_HASHES = ('%s', None, None)" % CURRENT),
                            ('a list', "SONAR_RETRY_JOB_HASHES = ['%s', None]" % CURRENT),
                            ('a number', "SONAR_RETRY_JOB_HASHES = ('%s', 1)" % CURRENT)):
            with self.subTest(label):
                found = retry_lines(advisory(base(), head_with(line)))
                self.assertEqual(len(found), 1, found)
                self.assertIn('cannot be read from head', found[0][1])
        self.assertEqual(retry_lines(advisory(base(), base())), [])

    def test_the_same_pair_written_another_way_is_not_a_change(self):
        self.assertEqual(retry_lines(advisory(base(), head_with("SONAR_RETRY_JOB_HASHES = (\n    '%s',\n    None,\n)" % CURRENT))), [])

    def test_the_line_is_named_beside_a_table_change_and_beside_a_file_that_does_not_parse(self):
        text = GATE_SOURCE.decode()
        path = 'tools/ci/sonar_exec.py'
        old = gate.SONAR_CODE_PINS[path]
        new = (('c' * 64, old[0][1]), old[1])
        self.assertIn(f'{path!r}: {old!r}', text)
        both = text.replace(LINE, "SONAR_RETRY_JOB_HASHES = ('%s', '%s')" % (CURRENT, 'e' * 64), 1).replace(f'{path!r}: {old!r}', f'{path!r}: {new!r}', 1)
        found = advisory(base(), dict(REAL, **{'tools/dashboard/gate.py': ('100644', both.encode())}))
        self.assertEqual(len(retry_lines(found)), 1, found)
        self.assertTrue([1 for _p, m in found if m.startswith('the pin table:')], found)
        parses = text.replace(LINE, "SONAR_RETRY_JOB_HASHES = ('%s', '%s')" % (CURRENT, 'e' * 64), 1).replace("\nSONAR_CODE_PINS = {", "\nSONAR_CODE_PINS_RENAMED = {", 1)
        found = advisory(base(), dict(REAL, **{'tools/dashboard/gate.py': ('100644', parses.encode())}))
        self.assertEqual(len(retry_lines(found)), 1, found)
        self.assertTrue([1 for _p, m in found if m.startswith('the pin table')], found)
        broken = text.replace(LINE, "SONAR_RETRY_JOB_HASHES = ('%s', '%s')" % (CURRENT, 'e' * 64), 1) + "\n(\n"
        found = advisory(base(), dict(REAL, **{'tools/dashboard/gate.py': ('100644', broken.encode())}))
        self.assertEqual(retry_lines(found), [], found)       # one line for the file, by the table line
        self.assertEqual(len(found), 1, found)


if __name__ == '__main__':
    unittest.main()
