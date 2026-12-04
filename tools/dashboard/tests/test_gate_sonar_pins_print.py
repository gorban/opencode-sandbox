"""Prints the table of tools.dashboard.gate.SONAR_CODE_PINS for the tree under test (the output of `gate.py sonar-pins`), and what the
closure names outside tools/ci/. Always passes. To regenerate the table after a rebase, run the RESUME container command with the pattern
`test_gate_sonar_pins_print` (the printed lines appear in its output), then paste the block over SONAR_CODE_PINS with `next` set as needed:

    ... -m unittest discover -s tools/dashboard/tests -p 'test_gate_sonar_pins_print*.py' -t .
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import gate  # noqa: E402


class PrintThePins(unittest.TestCase):
    def test_print_the_table_of_the_tree_under_test(self):
        args = gate.build_parser().parse_args(['sonar-pins', '--dir', str(ROOT)])
        rep, code = gate.run(args)
        print('\n----- sonar-pins (gate.py sonar-pins --dir .) -----')
        for line in rep.lines():
            print(line[5:] if line.startswith('PLAN ') else line)
        tree = gate.DirTree(ROOT)
        paths, other, problems = gate.sonar_code_closure(tree)
        print('----- closure: %d files; named outside tools/ci/: %s; problems: %s -----' % (len(paths), sorted(other), problems))
        self.assertIsNone(code)


if __name__ == '__main__':
    unittest.main()
