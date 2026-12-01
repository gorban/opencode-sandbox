"""PR 1 fix round after supervised real-Podman run 4 (2026-12-01): the pasta canary's judgement of host reachability.

Run 4 (Podman 6.2.0 in the Mac's Podman VM): every probe from the pasta box (169.254.1.2 ports 9 and 22, 169.254.1.1 port 9, the listener's port) was REFUSED at once (run 5 later showed the gateway itself times out, so what refused the link-local addresses, pasta or the VM's network stack, is not established), the box never reached the host listener, and the old rule (`probe_guest_addr` must be exit 124, a time-out) reported "the host is reachable". A time-out rule has three faults:
a network that refuses instead of dropping is a permanent false red; a host reached after the 4 s probe window is a false green; and a refusal cannot say who refused.

The new rule (box.canary_problems, box.run_canary, box.CANARY_SCRIPT): each probe is classified in the box (connected / refused / unreachable / timeout / other); each host probe has a control
probe, on the same port, to an address of the same range that cannot be the host; red when anything connected, an outcome is `other`, the host outcome differs from its control's, a line is missing,
or the host listener (started before the first box, stopped after the last, its record in `results['listener']`) saw a connection or was lost. The real-Podman tests of this stay in
test_box_podman (skipped here); these are the stubbed ones, one per scenario, with the exact rows run 4 produced where there are any."""

import inspect
import ipaddress
import json
import os
import pathlib
import re
import unittest
from unittest import mock

from tools.dashboard import box
from tools.dashboard.tests.box_support import BoundedTestCase, IMAGE, Scratch
from tools.dashboard.tests.test_box import refused

GOOD = {'status': '0', 'env_canary': '1', 'proxy': '0', 'shm_entries': '0', 'home': '/tmp/home', 'node_options': 'unset',
        'label': 'system_u:system_r:container_t:s0:c1,c2', 'mounts': ' / /proc /app /tmp', 'nics': 'lo ',
        'write_node_modules': 'ok', 'write_package_json': 'ok'}
PROBES = ('probe_guest_addr', 'probe_control_addr', 'probe_guest_addr_listener', 'probe_control_addr_listener', 'probe_gateway', 'probe_gateway_listener')


def pasta_row(outcome='refused', **changes):
    """A pasta box's row: every probe answers `outcome`, as in the VM of run 4 (`refused`) or on a host that drops (`timeout`)."""
    return {**GOOD, 'nics': 'eth0 lo ', **{key: outcome for key in PROBES}, **changes}


def results_of(pasta=None, listener=None, **changes):
    results = {'none': dict(GOOD), 'pasta': pasta if pasta is not None else pasta_row(),
               'listener': listener if listener is not None else {'hits': 0, 'lost': '', 'port': '31337', 'record': [], 'named': ''},
               'app_untouched': {'entries': ''}}
    results.update(changes)
    return results


def mentions(problems, text):
    return [p for p in problems if text in p]


class TheNewRule(BoundedTestCase):
    """One scenario per test. The exact results of run 4 (every probe `refused`, the listener silent) are the first."""

    def test_the_vm_pattern_of_run_4_is_no_problem(self):
        """Run 4: 169.254.1.2 ports 9 and the listener's, 169.254.1.1, the gateway row stands in as refused too (run 5 saw it time out; any known outcome passes); all `Connection refused` at once; the control is refused too; the listener saw nothing."""
        self.assertEqual(box.canary_problems(results_of()), [])

    def test_the_drop_pattern_of_a_real_host_is_no_problem(self):
        self.assertEqual(box.canary_problems(results_of(pasta_row('timeout'))), [])

    def test_a_network_that_answers_unreachable_for_both_is_no_problem(self):
        self.assertEqual(box.canary_problems(results_of(pasta_row('unreachable'))), [])

    def test_a_mix_that_is_the_same_for_a_probe_and_its_control_is_no_problem(self):
        pasta = pasta_row('refused', probe_guest_addr='timeout', probe_control_addr='timeout', probe_gateway='unreachable', probe_gateway_listener='timeout')
        self.assertEqual(box.canary_problems(results_of(pasta)), [])

    def test_a_host_that_refuses_while_its_control_times_out_is_red(self):
        """The host address answers differently from an address that cannot be the host: something along the way knows 169.254.1.2."""
        for host_key, control_key in (('probe_guest_addr', 'probe_control_addr'), ('probe_guest_addr_listener', 'probe_control_addr_listener')):
            for host, control in (('refused', 'timeout'), ('timeout', 'refused'), ('refused', 'unreachable'), ('unreachable', 'timeout'), ('timeout', 'unreachable')):
                with self.subTest(host_key=host_key, host=host, control=control):
                    problems = box.canary_problems(results_of(pasta_row('refused', **{host_key: host, control_key: control})))
                    self.assertTrue(mentions(problems, f'{host_key} is {host} but its control {control_key} is {control}'), problems)

    def test_a_host_probe_that_connected_is_red(self):
        for key in ('probe_guest_addr', 'probe_guest_addr_listener'):
            with self.subTest(key=key):
                problems = box.canary_problems(results_of(pasta_row('refused', **{key: 'connected'})))
                self.assertTrue(mentions(problems, f'{key} connected'), problems)

    def test_a_control_probe_that_connected_is_red(self):
        for key in ('probe_control_addr', 'probe_control_addr_listener'):
            with self.subTest(key=key):
                problems = box.canary_problems(results_of(pasta_row('refused', **{key: 'connected'})))
                self.assertTrue(mentions(problems, f'{key} connected'), problems)

    def test_a_gateway_probe_that_connected_is_red(self):
        for key in ('probe_gateway', 'probe_gateway_listener'):
            with self.subTest(key=key):
                problems = box.canary_problems(results_of(pasta_row('refused', **{key: 'connected'})))
                self.assertTrue(mentions(problems, f'{key} connected'), problems)

    def test_the_gateway_is_judged_only_for_connected_and_unknown_outcomes(self):
        """On a real host the gateway is the real router, so comparing it with the control is not like for like: any known outcome passes."""
        for outcome in ('refused', 'timeout', 'unreachable'):
            pasta = pasta_row('timeout', probe_gateway=outcome, probe_gateway_listener=outcome)
            self.assertEqual(box.canary_problems(results_of(pasta)), [], outcome)

    def test_a_missing_gateway_line_is_red(self):
        """R4F-P3-1: the pasta box reports its gateway probes always; a line that is not there is not a pass (before: the missing lines were skipped and the result was green)."""
        for keys in (('probe_gateway',), ('probe_gateway_listener',), ('probe_gateway', 'probe_gateway_listener')):
            with self.subTest(keys=keys):
                pasta = pasta_row('timeout')
                for key in keys:
                    del pasta[key]
                problems = box.canary_problems(results_of(pasta))
                for key in keys:
                    self.assertTrue(mentions(problems, f'{key} is missing'), problems)

    def test_a_box_with_no_default_route_reports_both_gateway_probes_as_other_and_is_red(self):
        """What the script prints when it finds no default gateway (the text is in the script, see TheScriptAndTheControlAddress): `other`, with a detail."""
        pasta = pasta_row('timeout', probe_gateway='other', probe_gateway_listener='other',
                          probe_gateway_detail='no default route in the box, so there is no gateway to probe',
                          probe_gateway_listener_detail='no default route in the box, so there is no gateway to probe')
        problems = box.canary_problems(results_of(pasta))
        for key in ('probe_gateway', 'probe_gateway_listener'):
            self.assertTrue(mentions(problems, f'{key} is not an outcome the canary knows'), problems)

    def test_an_outcome_that_is_other_or_unknown_is_red(self):
        """`other`: whatever the box could not place. The old numeric form (`124`, `1`) and any other text is unknown, which is the same."""
        for key in PROBES:
            for value in ('other', '124', '0', '1', 'refused ', 'Refused', '', 'connected\n', 'none'):
                with self.subTest(key=key, value=value):
                    problems = box.canary_problems(results_of(pasta_row('refused', **{key: value})))
                    self.assertTrue(mentions(problems, key), problems)
        problems = box.canary_problems(results_of(pasta_row('other')))
        self.assertTrue(problems)

    def test_a_listener_hit_is_red_even_when_every_probe_timed_out(self):
        """The slow-path case: the host was reached after the 4 s window, so every probe says `timeout`; the listener's record is the proof."""
        listener = {'hits': 1, 'lost': '', 'port': '31337', 'record': ['10.0.2.15 <- 10.0.2.100'], 'named': ''}
        problems = box.canary_problems(results_of(pasta_row('timeout'), listener))
        self.assertTrue(mentions(problems, '1 connection(s) reached the host listener'), problems)
        for hits in (2, '3', 17):
            self.assertTrue(box.canary_problems(results_of(pasta_row('timeout'), {**listener, 'hits': hits})), hits)

    def test_a_lost_listener_is_red(self):
        listener = {'hits': 0, 'lost': 'The canary listener stopped before the build ended (its runner failed)', 'port': '31337', 'record': [], 'named': ''}
        problems = box.canary_problems(results_of(pasta_row('timeout'), listener))
        self.assertTrue(mentions(problems, 'the host listener was lost'), problems)

    def test_a_missing_listener_record_is_red(self):
        results = results_of(pasta_row('timeout'))
        del results['listener']
        self.assertTrue(mentions(box.canary_problems(results), 'record of the host listener is missing'))
        for broken in ({}, {'hits': 0}, {'lost': ''}, None, 'hits=0', []):
            with self.subTest(record=broken):
                self.assertTrue(mentions(box.canary_problems({**results, 'listener': broken}), 'record of the host listener is missing'))
        for hits in (None, 'many', -1, [], {}):
            with self.subTest(hits=hits):
                self.assertTrue(box.canary_problems({**results, 'listener': {'hits': hits, 'lost': ''}}))

    def test_a_missing_probe_or_control_line_is_red(self):
        for key in ('probe_guest_addr', 'probe_control_addr', 'probe_guest_addr_listener', 'probe_control_addr_listener'):
            with self.subTest(key=key):
                pasta = pasta_row('timeout')
                del pasta[key]
                problems = box.canary_problems(results_of(pasta))
                self.assertTrue(mentions(problems, f'{key} is missing'), problems)

    def test_a_result_with_no_pasta_row_is_red_unless_it_says_the_pasta_box_was_not_asked_for(self):
        """Run 5 hardening: when `run_canary` was asked to probe pasta (the default, and always from `cmd_canary`) a missing pasta row proves nothing and is red. `probe_pasta=False` is a
        legitimate caller path, and says so in the result (`asked: {pasta: False}`), so a row that was never asked for is told from one that was lost."""
        results = results_of()
        del results['pasta']
        self.assertTrue(mentions(box.canary_problems(results), 'no pasta row'), 'no `asked` entry: the pasta box is taken as asked for')
        for asked in ({'pasta': True}, {}, None, 'no', [], {'pasta': 'no'}, {'pasta': 0}, {'pasta': None}, {'pasta': 'False'}, {'other': False}):
            with self.subTest(asked=asked):
                self.assertTrue(mentions(box.canary_problems({**results, 'asked': asked}), 'no pasta row'), asked)
        self.assertEqual(box.canary_problems({**results, 'asked': {'pasta': False}}), [])

    def test_a_pasta_row_that_was_not_asked_for_is_still_judged_and_the_listener_is_still_required(self):
        results = {**results_of(pasta_row('refused', probe_guest_addr='connected')), 'asked': {'pasta': False}}
        self.assertTrue(mentions(box.canary_problems(results), 'probe_guest_addr connected'))
        results = results_of()
        del results['pasta'], results['listener']
        self.assertTrue(mentions(box.canary_problems({**results, 'asked': {'pasta': False}}), 'record of the host listener is missing'))

    def test_the_other_checks_of_the_canary_are_unchanged(self):
        for name, change, needle in (('none', {'label': ''}, 'SELinux'), ('none', {'mounts': ' / /proc /leak'}, 'unexpected mount points'), ('pasta', {'proxy': '1'}, 'proxy'),
                                     ('none', {'status': '1'}, 'failed'), ('none', {'nics': 'lo eth0'}, 'network interface')):
            with self.subTest(change=change):
                results = results_of()
                results[name].update(change)
                self.assertTrue(mentions(box.canary_problems(results), needle))
        results = results_of()
        results['app_untouched'] = {'entries': 'package.json'}
        self.assertTrue(mentions(box.canary_problems(results), 'overlay wrote through'))


class TheScriptAndTheControlAddress(BoundedTestCase):
    """The script the box runs: the probes and their classification, as text (the real classification ran under bash against refused, connected and unreachable targets when this was written;
    the real-Podman canary exercises it in a box)."""

    def script(self):
        return box.CANARY_SCRIPT.replace('__PORT__', '31337').replace('__CONTROL__', box.CANARY_CONTROL_ADDRESS)

    def test_the_control_address_is_link_local_and_not_one_pasta_or_podman_or_the_cloud_gives_a_meaning_to(self):
        control = ipaddress.ip_address(box.CANARY_CONTROL_ADDRESS)
        self.assertIn(control, ipaddress.ip_network('169.254.0.0/16'))
        for meant in ('169.254.1.1', '169.254.1.2', '169.254.2.1', '169.254.2.2', '169.254.169.253', '169.254.169.254', '169.254.0.0', '169.254.255.255', '169.254.0.1'):
            self.assertNotEqual(control, ipaddress.ip_address(meant), meant)
        self.assertNotIn(control, ipaddress.ip_network('169.254.169.0/24'))
        self.assertNotIn(control, ipaddress.ip_network('169.254.1.0/24'))
        self.assertNotIn(control, ipaddress.ip_network('169.254.2.0/24'))

    def test_every_placeholder_is_filled_and_the_probes_are_the_expected_ones_in_a_known_order(self):
        script = self.script()
        self.assertNotIn('__PORT__', script)
        self.assertNotIn('__CONTROL__', script)
        calls = re.findall(r'^\s*(?:\[ -n "\$gw" \] && )?probe (\S+) (\S+) (probe_\w+)$', script, re.M)
        self.assertEqual(calls, [('169.254.1.2', '9', 'probe_guest_addr'), ('169.254.77.77', '9', 'probe_control_addr'),
                                 ('169.254.1.2', '31337', 'probe_guest_addr_listener'), ('169.254.77.77', '31337', 'probe_control_addr_listener'),
                                 ('"$gw"', '9', 'probe_gateway'), ('"$gw"', '31337', 'probe_gateway_listener')])
        self.assertEqual([key for _, _, key in calls if key.startswith('probe_guest_addr') or key.startswith('probe_control_addr')],
                         [key for pair in box.CANARY_HOST_PROBES for key in pair][:0] + ['probe_guest_addr', 'probe_control_addr', 'probe_guest_addr_listener', 'probe_control_addr_listener'])
        for host_key, control_key in box.CANARY_HOST_PROBES:
            self.assertIn(host_key, [key for _, _, key in calls])
            self.assertIn(control_key, [key for _, _, key in calls])

    def test_with_no_default_gateway_the_script_prints_other_for_both_gateway_probes(self):
        """R4F-P3-1: `[ -n "$gw" ] && probe ...` printed nothing without a gateway; now an else branch prints `other` and a detail for each gateway key."""
        script = self.script()
        self.assertNotIn('[ -n "$gw" ] &&', script)
        branch = script.split('if [ -n "$gw" ]; then')[1].split('\n  fi\n')[0]
        self.assertIn('probe "$gw" 9 probe_gateway', branch.split('else')[0])
        self.assertIn('probe "$gw" 31337 probe_gateway_listener', branch.split('else')[0])
        other = branch.split('else')[1]
        self.assertIn('for gwname in probe_gateway probe_gateway_listener; do', other)
        self.assertIn('echo "$gwname=other"', other)
        self.assertIn('echo "${gwname}_detail=$why"', other)
        self.assertIn('why="no default route in the box, so there is no gateway to probe"', script)

    def gateway_part(self):
        script = self.script()
        return script.split('  gw=""\n')[1].split('  probe 169.254.1.2 9 probe_guest_addr')[0]

    def test_the_gateway_is_only_a_default_route_with_the_gateway_flag_and_a_usable_unicast_address(self):
        """R4F2-P3-1: `default dev eth0` has the gateway field 00000000, which the old parsing turned into 0.0.0.0 and probed (the box itself answers, so the probes passed). The script pins what counts
        as a gateway; everything else prints `other` with the reason. The script cannot be run in the stubbed suite (the guard runs no bash), so its text is pinned."""
        part = self.gateway_part()
        self.assertNotIn('read -r _ dest gwhex _; do', self.script())                                  # the old read: no flags, no mask
        self.assertIn('while read -r _ dest gwhex flags _ _ _ mask _; do', part)
        self.assertIn('if [ "$dest" = "00000000" ] && [ "$mask" = "00000000" ]; then', part)          # a default route: destination AND mask zero
        self.assertIn('defaults=$((defaults + 1))', part)
        self.assertIn('done < <(tail -n +2 /proc/net/route 2>/dev/null)', part)                       # the loop runs in the shell: its variables survive
        self.assertIn('if [ "$defaults" -gt 1 ]; then', part)                                          # several default routes: fail closed
        self.assertIn('elif [ "$defaults" -eq 1 ]; then', part)
        self.assertIn('[[ $gwfield =~ ^[0-9A-Fa-f]{8}$ && $gwflags =~ ^[0-9A-Fa-f]{1,4}$ ]]', part)      # a malformed field is no gateway
        self.assertIn('elif [ $((0x$gwflags & 2)) -eq 0 ]; then', part)                               # on-link: no gateway flag
        for octet, field in (('o1', '6:2'), ('o2', '4:2'), ('o3', '2:2'), ('o4', '0:2')):
            self.assertIn(f'{octet}=$((0x${{gwfield:{field}}}))', part)                               # little-endian field, as /proc/net/route prints it
        self.assertIn('if [ "$o1" -eq 0 ] || [ "$o1" -eq 127 ] || [ "$o1" -ge 224 ]; then', part)   # 0.x.x.x (0.0.0.0 too), loopback, multicast and above
        self.assertEqual(part.count('gw="$o1.$o2.$o3.$o4"'), 1)
        self.assertEqual(part.count('gw='), 1)                                                          # the one assignment after the initial gw="" (the split point): nowhere else sets it
        for reason in ('why="more than one default route in the box ($defaults)', 'why="the default route is malformed (gateway field $gwfield, flags $gwflags)"',
                       'why="the default route is on-link (it has no gateway flag)', 'why="the gateway $o1.$o2.$o3.$o4 is not a usable unicast address"'):
            self.assertIn(reason, part)

    def test_the_gateway_probes_run_only_when_gw_was_set_by_that_parsing(self):
        script = self.script()
        self.assertEqual(script.count('probe "$gw" '), 2)
        self.assertEqual(script.count('if [ -n "$gw" ]; then'), 1)
        self.assertEqual(script.count('gw="$'), 1)

    def test_the_script_is_balanced_so_a_slip_in_the_gateway_block_would_show(self):
        """The stubbed suite cannot run bash (the guard allows none), so a structural check of the keywords stands in for a syntax check: every if has its fi, every loop its done, every case its esac."""
        code = '\n'.join(line for line in self.script().splitlines() if not line.strip().startswith('#'))
        code = re.sub(r'"[^"]*"', '""', code)                                                       # words inside strings are not keywords
        words = re.findall(r'(?<![\w$-])(if|elif|fi|while|for|done|case|esac|then)(?![\w=-])', code)
        count = lambda word: words.count(word)
        self.assertEqual(count('if'), count('fi'), words)
        self.assertEqual(count('if') + count('elif'), count('then'), words)
        self.assertEqual(count('while') + count('for'), count('done'), words)
        self.assertEqual(count('case'), count('esac'), words)

    def test_every_reason_the_script_gives_for_no_gateway_is_red_with_both_probes_other(self):
        reasons = ('no default route in the box, so there is no gateway to probe', 'more than one default route in the box (2), so which one is the gateway is not known',
                   'the default route is malformed (gateway field 00ZZ00ZZ, flags 0003)', 'the default route is on-link (it has no gateway flag), so there is no gateway to probe',
                   'the gateway 0.0.0.0 is not a usable unicast address', 'the gateway 127.0.0.1 is not a usable unicast address', 'the gateway 255.255.255.255 is not a usable unicast address')
        for reason in reasons:
            with self.subTest(reason=reason):
                pasta = pasta_row('timeout', probe_gateway='other', probe_gateway_listener='other', probe_gateway_detail=reason, probe_gateway_listener_detail=reason)
                problems = box.canary_problems(results_of(pasta))
                for key in ('probe_gateway', 'probe_gateway_listener'):
                    self.assertTrue(mentions(problems, f'{key} is not an outcome the canary knows'), problems)

    def test_the_probe_classifies_by_exit_code_and_error_text_and_places_nothing_else(self):
        script = self.script()
        for needle in ("kind=connected", "kind=timeout", "kind=refused", "kind=unreachable", "kind=other", "'Connection refused'", "'Network is unreachable'", "'No route to host'",
                       "124)", 'LC_ALL=C timeout 4 bash -c', '/dev/tcp/$0/$1', 'echo "$3=$kind"', 'echo "$3_detail=rc=$rc'):
            self.assertIn(needle, script)
        self.assertEqual(set(re.findall(r'kind=(\w+)', script)), set(box.PROBE_KINDS))
        self.assertNotIn('echo "$?"', script)               # the old probe printed the exit code and nothing else
        self.assertEqual(script.count('*) kind=other'), 2)

    def test_the_output_stays_one_key_value_line_per_probe_for_the_parser_that_splits_on_the_first_equals_sign(self):
        lines = ['probe_guest_addr=refused', 'probe_guest_addr_detail=rc=1 127.0.0.1: connect: Connection refused 127.0.0.1: line 1: /dev/tcp/127.0.0.1/1: Connection refused']
        parsed = dict(line.split('=', 1) for line in lines if '=' in line)
        self.assertEqual(parsed['probe_guest_addr'], 'refused')
        self.assertTrue(parsed['probe_guest_addr_detail'].startswith('rc=1 '))
        self.assertNotIn('\n', box.CANARY_SCRIPT.split('echo "$3_detail=')[1].split('"\n')[0])


class FakeListener:
    """Stands for images.CanaryListener, which runs a real process on the host: records when it was entered and finished against the boxes the fake engine has started."""

    def __init__(self, case, *, hits=(), lost=None, fail=None, port=31337, nonce='ab' * 16):
        self.case, self._hits, self._lost, self.fail = case, list(hits), lost, fail
        self.port, self.nonce = port, nonce
        self.events = []

    def mark(self, what):
        self.events.append((what, len(self.case.s.starts()), len(self.case.s.runs()), dict(self.case.s.containers())))

    def __enter__(self):
        if self.fail:
            raise self.case.s.images.CheckError(self.fail)
        self.mark('enter')
        return self

    def finish(self):
        self.mark('finish')
        return list(self._hits)

    def lost(self):
        return self._lost

    def __exit__(self, *_exc):
        return False


class RunCanaryKeepsTheListenerForTheWholeRun(BoundedTestCase):
    """`box.run_canary` starts the pinned listener before the first box and stops it after the last is removed; its record, and the port it gave, go into the results."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.s.ready(repo=False)
        self.parents = []

    def run_with(self, **options):
        fake = FakeListener(self, **options)

        def factory(parent):
            self.parents.append(parent)
            box.checked_scratch_path(parent)                      # a directory of this process the guard knows, as the pinned listener's words need
            return fake
        with mock.patch.object(box, 'open_canary_listener', factory):
            return fake, box.run_canary(IMAGE)

    def test_the_listener_is_entered_before_the_first_box_and_finished_after_the_last_is_removed(self):
        self.s.set_conf({'stdout': 'env_canary=1\nproxy=0\n'})
        fake, results = self.run_with()
        enter, finish = fake.events
        self.assertEqual(enter[:3], ('enter', 0, 0), 'nothing had started when the listener was entered')
        self.assertEqual(finish[:3], ('finish', 2, 2), 'both boxes had run when it was finished')
        self.assertEqual(finish[3], {}, 'and both were removed')
        self.assertEqual(results['listener'], {'hits': 0, 'lost': '', 'port': '31337', 'record': [], 'named': ''})
        self.assertEqual(results['asked'], {'pasta': True})          # asked for by default: a result without its pasta row would be red

    def test_the_port_the_boxes_probe_is_the_listeners_and_the_control_is_in_the_script(self):
        self.s.set_conf({'stdout': 'env_canary=1\nproxy=0\n'})
        self.run_with(port=41234)
        pasta = self.s.runs()[1]['args']
        script = next(word for word in pasta if 'probe_guest_addr_listener' in word)
        self.assertIn('probe 169.254.1.2 41234 probe_guest_addr_listener', script)
        self.assertIn(f'probe {box.CANARY_CONTROL_ADDRESS} 41234 probe_control_addr_listener', script)
        self.assertNotIn('__PORT__', script)
        self.assertNotIn('probe 169.254.1.2 9 probe_guest_addr_listener', script)
        self.assertNotIn('listener_port', inspect.signature(box.run_canary).parameters)

    def test_hits_are_recorded_and_make_the_result_red(self):
        self.s.set_conf({'stdout': 'env_canary=1\nproxy=0\nprobe_guest_addr=timeout\n'})
        _, results = self.run_with(hits=['127.0.0.1 <- 10.0.2.100'])
        self.assertEqual(results['listener']['hits'], 1)
        self.assertEqual(results['listener']['record'], ['127.0.0.1 <- 10.0.2.100'])
        self.assertTrue(mentions(box.canary_problems(results), 'reached the host listener'))

    def test_a_lost_listener_is_recorded_and_makes_the_result_red(self):
        self.s.set_conf({'stdout': 'env_canary=1\nproxy=0\n'})
        _, results = self.run_with(lost='The canary listener stopped before the build ended (it exited)')
        self.assertIn('stopped before the build ended', results['listener']['lost'])
        self.assertTrue(mentions(box.canary_problems(results), 'the host listener was lost'))

    def test_the_box_that_sent_back_the_listeners_nonce_is_named(self):
        nonce = 'cd' * 16
        self.s.set_conf({'stdout': f'env_canary=1\nproxy=0\nprobe_guest_addr_listener_detail=rc=0 reply={nonce}\n'})
        _, results = self.run_with(nonce=nonce, hits=['x'])
        self.assertEqual(results['listener']['named'], 'none,pasta')

    def test_a_listener_that_cannot_start_refuses_before_any_box_starts(self):
        message = None
        with self.assertRaises(box.BoxError) as caught:
            self.run_with(fail='The canary listener could not start: cannot listen')
        message = str(caught.exception)
        self.assertIn('the canary listener failed', message)
        self.assertEqual(self.s.runs(), [])
        self.assertEqual(self.s.starts(), [])
        self.assertEqual(self.s.containers(), {})

    def test_the_listeners_scratch_directory_and_the_sessions_are_gone_afterwards(self):
        self.s.set_conf({'stdout': 'env_canary=1\nproxy=0\n'})
        self.run_with()
        for parent in self.parents:
            self.assertFalse(os.path.lexists(parent), parent)
        self.assertEqual(os.listdir(self.s.base / 'scratch'), [])

    def test_no_pasta_box_still_runs_the_listener(self):
        self.s.set_conf({'stdout': 'env_canary=1\nproxy=0\n'})
        fake = FakeListener(self)
        with mock.patch.object(box, 'open_canary_listener', lambda parent: fake):
            results = box.run_canary(IMAGE, probe_pasta=False)
        self.assertEqual(set(results), {'none', 'listener', 'asked', 'app_untouched'})
        self.assertEqual(results['asked'], {'pasta': False})
        self.assertTrue(mentions(box.canary_problems({**results, 'asked': {}}), 'no pasta row'))          # take the explicit entry away and the missing row is red
        self.assertEqual(mentions(box.canary_problems(results), 'no pasta row'), [])
        self.assertEqual([event[0] for event in fake.events], ['enter', 'finish'])


class TheCanaryCommandGetsARealListenerToo(BoundedTestCase):
    """`box.py canary` (cmd_canary) judges with the same rule, so it starts the same listener: the old default port 9 is gone, the port comes from the listener."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.s.ready(repo=False)

    def run_command(self, **options):
        fake = FakeListener(self, **options)
        out, err = [], []
        with mock.patch.object(box, 'open_canary_listener', lambda parent: fake), mock.patch.object(box, 'verified_image', lambda kind: IMAGE), \
                mock.patch.object(box.sys, 'stdout', mock.Mock(write=out.append)), mock.patch.object(box.sys, 'stderr', mock.Mock(write=err.append)):
            status = box.cmd_canary([])
        return fake, status, ''.join(out), ''.join(err)

    def test_the_command_starts_the_listener_and_prints_its_record(self):
        self.s.set_conf({'stdout': 'status_ignored=1\n'})
        fake, status, out, err = self.run_command()
        self.assertEqual([event[0] for event in fake.events], ['enter', 'finish'])
        self.assertEqual(json.loads(out)['listener']['port'], '31337')
        self.assertEqual(json.loads(out)['asked'], {'pasta': True})          # the command always asks for the pasta box

    def test_a_connection_to_the_listener_fails_the_command(self):
        self.s.set_conf({'stdout': 'status_ignored=1\n'})
        fake, status, out, err = self.run_command(hits=['127.0.0.1 <- 10.0.2.100'])
        self.assertEqual(status, 1)
        self.assertIn('listener: 1 connection(s) reached the host listener', err)


if __name__ == '__main__':
    unittest.main()
