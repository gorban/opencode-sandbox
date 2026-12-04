"""The rule-ID meta-test for lock_review.py and the command line as a process."""
import inspect
import ast
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import box, lock_review as lr  # noqa: E402
from tools.dashboard.tests import lock_review_support as sup  # noqa: E402
from tools.dashboard.tests.lock_review_support import CASES, TODAY, uncovered_rules  # noqa: E402
# Importing the test modules registers their negative cases.
from tools.dashboard.tests import test_lock_review_l, test_lock_review_review1, test_lock_review_round1, test_lock_review_s  # noqa: E402,F401

SCRIPT = ROOT / 'tools' / 'dashboard' / 'lock_review.py'


def cli(*args):
    proc = box.run_program(['/usr/bin/python3', '-I', '-B', str(SCRIPT), *args], capture_output=True, text=True,
                          env={'PATH': '/usr/bin:/bin'}, cwd='/')
    return proc.returncode, proc.stdout, proc.stderr


class RuleIdMeta(unittest.TestCase):
    def test_every_rule_id_has_a_negative_case(self):
        self.assertEqual(uncovered_rules(lr.RULES, CASES), [], 'rule IDs without a negative test')

    def test_the_meta_test_fails_when_a_rule_has_no_test(self):
        rules = dict(lr.RULES, **{'XX-NEW-RULE': 'untested'})
        self.assertEqual(uncovered_rules(rules, CASES), ['XX-NEW-RULE'])
        without = {k: v for k, v in CASES.items() if k != 'S-LOCK-KEY'}
        self.assertEqual(uncovered_rules(lr.RULES, without), ['S-LOCK-KEY'])

    def test_every_case_is_a_real_test_method(self):
        for rule_id, fns in CASES.items():
            self.assertIn(rule_id, lr.RULES)
            for fn in fns:
                cls_name, _, name = fn.__qualname__.partition('.')
                cls = getattr(inspect.getmodule(fn), cls_name, None)
                self.assertTrue(isinstance(cls, type) and issubclass(cls, unittest.TestCase), fn.__qualname__)
                self.assertIn(rule_id, getattr(getattr(cls, name), 'rule_ids', ()), fn.__qualname__)

    def test_unregistered_rule_ids_cannot_be_reported(self):
        with self.assertRaises(ValueError):
            lr.Report().fail('NOT-A-RULE')
        with self.assertRaises(ValueError):
            lr.rule('S-LOCK-KEY', 'duplicate')

    def test_rule_ids_in_the_source_are_all_registered(self):
        source = SCRIPT.read_text()
        used = set(re.findall(r"rule\('([A-Z]+-[A-Z0-9-]+)'", source))
        self.assertEqual(used, set(lr.RULES))

    def test_the_exception_rules_map_to_registered_ids(self):
        for rule_name, rule_id in lr.EXCEPTION_RULE_IDS.items():
            self.assertIn(rule_id, lr.RULES)
            self.assertIn(rule_name, lr.EXCEPTION_REASONS)
        self.assertEqual(set(lr.EXCEPTION_REASONS), {'age', 'licence', 'deprecated-direct'})
        self.assertEqual(set(lr.EXCEPTION_REASONS.values()), {'fix-forward', 'licence-reviewed', 'deprecation-accepted'})


class SourceProperties(unittest.TestCase):
    def setUp(self):
        self.source = SCRIPT.read_text()
        self.tree = ast.parse(self.source)

    def imported(self):
        names = set()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                names.update(a.name.split('.')[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                names.add((node.module or '').split('.')[0])
        return names

    def test_nothing_is_imported_from_tools_ci_and_no_process_is_started(self):
        self.assertNotIn('tools.ci', self.source)
        self.assertNotIn('tools', self.imported())
        for module in ('subprocess', 'ctypes', 'importlib', 'pickle', 'shelve', 'marshal', 'runpy'):
            self.assertNotIn(module, self.imported())
        for call in ('os.system', 'os.popen', 'os.exec', 'os.spawn', 'eval(', 'exec('):
            self.assertNotIn(call, self.source)

    def test_standard_library_only(self):
        std = set(sys.stdlib_module_names)
        self.assertEqual({m for m in self.imported() if m and m not in std}, set())

    def test_only_the_two_registry_hosts_are_named(self):
        hosts = set(re.findall(r'https?://([A-Za-z0-9.-]+)', self.source))
        self.assertEqual(hosts, {'registry.npmjs.org', 'api.osv.dev'})

    def test_the_http_client_has_no_proxy_redirect_or_credential_path(self):
        self.assertIn('ProxyHandler({})', self.source)
        self.assertIn('_NoRedirect', self.source)
        self.assertNotIn('Authorization', self.source)
        self.assertNotIn('getenv', self.source)
        env_reads = re.findall(r"environ(?:\.get)?\(?\[?'([A-Z_]+)'", self.source)
        self.assertEqual(sorted(set(env_reads)), ['GITHUB_ACTIONS', 'HOME'])

    def test_a_generic_user_agent(self):
        self.assertEqual(lr.USER_AGENT, 'dashboard-lock-review/1')
        for word in ('claude', 'anthropic', '@'):
            self.assertNotIn(word, lr.USER_AGENT.lower())


class AsAProcess(unittest.TestCase):
    def test_help_and_usage_errors_are_exit_codes_two(self):
        code, out, err = cli()
        self.assertEqual(code, 2)
        code, out, err = cli('--offline', '--policy', '/nonexistent', '--today', TODAY)
        self.assertEqual(code, 2)
        self.assertIn('CANNOT-CHECK', out)

    def test_the_committed_policy_passes_offline_as_a_script(self):
        code, out, err = cli('--offline', '--ci', '--today', TODAY, '--policy', str(sup.REAL_POLICY))
        self.assertEqual((code, out, err), (0, 'PASS lock_review offline\n', ''))

    def test_a_blocking_lock_exits_one_with_fixed_lines(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            w = sup.World()
            w.add('ms', '2.1.3')
            obj = w.lock()
            obj['packages']['node_modules/ms']['resolved'] = sup.CLEAR + 'registry.npmjs.org/ms/-/ms-2.1.3.tgz'
            lock = pathlib.Path(d) / 'lock.json'
            stamp = pathlib.Path(d) / 'stamp.json'
            lock.write_bytes(sup.dump(obj))
            stamp.write_bytes(sup.dump(sup.make_stamp(w, lock.read_bytes())))
            code, out, err = cli('--offline', '--ci', '--today', TODAY, '--policy', str(sup.REAL_POLICY), '--lock', str(lock),
                                 '--stamp', str(stamp))
            self.assertEqual(code, 1)
            self.assertTrue(out.startswith('FAIL S-ENTRY-RESOLVED node_modules/ms: '), out)

    def test_the_script_is_executable_python_with_the_isolated_shebang(self):
        self.assertEqual(SCRIPT.read_text().splitlines()[0], '#!/usr/bin/python3 -I -B')


if __name__ == '__main__':
    unittest.main()
