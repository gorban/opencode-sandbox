"""Three rules of box.py that had no test of their own: an absolute symlink part-way through the link walk of an install tree, an `ONBUILD FROM`
in a Containerfile, and a value on a true/false option of a read-only Podman command that is neither `true` nor `false`."""

import unittest

from tools.dashboard import box
from tools.dashboard.tests.test_box import refused


def link(target):
    return {'type': 'symlink', 'target': target}


class AbsoluteLinkInTheWalk(unittest.TestCase):
    def test_an_absolute_link_met_part_way_leaves_the_tree(self):
        entries = {'a/start': link('../b'), 'b': link('/etc')}
        self.assertFalse(box.link_stays_inside('a/start', entries))

    def test_an_absolute_link_in_the_middle_of_a_longer_target_leaves_the_tree(self):
        entries = {'start': link('hop/file'), 'hop': link('/usr/lib')}
        self.assertFalse(box.link_stays_inside('start', entries))

    def test_the_same_walk_with_a_relative_link_stays_inside(self):
        entries = {'a/start': link('../b'), 'b': link('c'), 'c': {'type': 'file'}}
        self.assertTrue(box.link_stays_inside('a/start', entries))
        self.assertTrue(box.link_stays_inside('start', {'start': link('hop/file'), 'hop': link('lib')}))

    def test_the_first_link_being_absolute_still_leaves_the_tree(self):
        self.assertFalse(box.link_stays_inside('start', {'start': link('/etc/passwd')}))


class OnbuildFrom(unittest.TestCase):
    def test_a_from_after_onbuild_is_refused(self):
        for text in ('FROM scratch\nONBUILD FROM scratch\n', 'FROM scratch\nonbuild from scratch\n', 'FROM scratch\nONBUILD ONBUILD FROM scratch\n'):
            with self.subTest(text=text):
                self.assertIsNotNone(box.containerfile_problem(text.encode()))

    def test_the_same_from_without_onbuild_is_accepted(self):
        self.assertIsNone(box.containerfile_problem(b'FROM scratch\nFROM scratch\n'))


class BooleanOptionValues(unittest.TestCase):
    def test_a_value_that_is_not_true_or_false_is_refused(self):
        for word in ('--quiet=maybe', '--quiet=', '--quiet=1', '--quiet=True', '--all=yes'):
            with self.subTest(word=word):
                refused(self, box.host_command, [box.PODMAN, 'ps', word])

    def test_true_and_false_and_no_value_are_accepted(self):
        for word in ('--quiet', '--quiet=true', '--quiet=false'):
            with self.subTest(word=word):
                box.host_command([box.PODMAN, 'ps', word])


if __name__ == '__main__':
    unittest.main()
