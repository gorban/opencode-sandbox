"""Synthetic numeric nft readback and transaction tests. No nft invocation."""

from dataclasses import FrozenInstanceError, replace
import json
import time
import unittest
from unittest.mock import Mock, patch

import peer_guest_firewall as guest_firewall
from peer_guest_firewall import GuestFirewall, GuestFirewallError, NetNamespace, NftResult
from test_peer_acquisition_plan import _load, _raw, _record


_NS = NetNamespace(13, 155)
_FOREIGN_NS = NetNamespace(13, 156)
_VERSION = "1.1.6"
_TABLE = "oc_peer_acquisition"
_FLAGS = ("--json", "--numeric", "--handle")
_LIST_TABLES = (*_FLAGS, "list", "tables", "inet")
_LIST_POLICY = (*_FLAGS, "list", "table", "inet", _TABLE)
_DELETE = ("delete", "table", "inet", "handle", "27")


def _match(key, selector, right, op="=="):
    return {"match": {"left": {key: selector}, "right": right, "op": op}}


def _meta(key, expected):
    return _match("meta", {"key": key}, expected)


def _address(protocol, field, expected):
    return _match("payload", {"protocol": protocol, "field": field}, expected)


def _ct(key, expected, op="=="):
    return _match("ct", {"key": key}, expected, op)


def _table(name=_TABLE, handle=27, **extras):
    return {"table": {"family": "inet", "name": name, "handle": handle, **extras}}


def _policy():
    """Schema-1 fixture with both address families and all ordered policy rules."""
    local_range = {"prefix": {"addr": "127.0.0.0", "len": 8}}
    owner = _meta("skuid", 33001)
    proxy = _meta("skuid", 33002)
    iface = _meta("oifname", "lo")
    listening = [_address("ip", "daddr", "127.0.0.1"), _address("tcp", "dport", 32181)]
    ct_rule = [_ct("direction", "original"), _ct("state", {"set": ["new", "established"]}, "in")]
    accept, drop = {"accept": None}, {"drop": None}
    ordered = [
        [owner, iface, _address("ip", "saddr", local_range), *listening, *ct_rule, accept],
        [*listening, drop],
        [owner, drop],
        [proxy, iface, _address("ip", "saddr", "127.0.0.1"), _address("ip", "daddr", local_range),
         _address("tcp", "sport", 32181), _ct("direction", "reply"), _ct("state", "established", "in"), accept],
        [proxy, _address("ip", "daddr", "1.1.1.1"), _address("tcp", "dport", 443), *ct_rule, accept],
        [proxy, _address("ip", "daddr", "8.8.8.8"), _address("tcp", "dport", 443), *ct_rule, accept],
        [proxy, _address("ip6", "daddr", "2606:4700::1111"), _address("tcp", "dport", 443), *ct_rule, accept],
        [proxy, drop],
    ]
    chain = {"chain": {"family": "inet", "table": _TABLE, "name": "output", "type": "filter",
                       "hook": "output", "prio": 0, "policy": "accept", "handle": 1}}
    return [
        _table(flags=[]),
        chain,
        *({"rule": {"family": "inet", "table": _TABLE, "chain": "output", "handle": index, "expr": expr}}
          for index, expr in enumerate(ordered, start=2)),
    ]


def _raw_readback(*objects, version=_VERSION, schema=1):
    meta = {"metainfo": {"version": version, "release_name": "Synthetic", "json_schema_version": schema}}
    return json.dumps({"nftables": [meta, *objects]}, separators=(",", ":")).encode("utf-8")


def _result(stdout=b"", *, namespace=_NS, status=0, stderr=b""):
    return NftResult(namespace, status, stdout, stderr)


class GuestFirewallTests(unittest.TestCase):
    def setUp(self):
        self.plan = _load(_raw(_record()))
        self.deadline = time.monotonic() + 60
        self.mutation = _result()
        self.absence = _result(_raw_readback(_table("unrelated", 12, comment="independent table")))
        self.installed = _result(_raw_readback(*_policy()))

    def mk_adapter(self, *responses):
        self.run = Mock(side_effect=responses)
        return GuestFirewall(self.plan, _NS, _VERSION, self.run)

    def args_sent(self):
        return [call.args[0] for call in self.run.call_args_list]

    def test_fresh_install_verify_and_exact_handle_removal(self):
        adapter = self.mk_adapter(self.absence, self.mutation, self.installed, self.installed,
                                  self.installed, self.mutation, self.absence)
        owned = adapter.install(self.deadline)
        self.assertEqual(owned.namespace, _NS)
        self.assertEqual(owned.plan_sha256, self.plan.sha256)
        self.assertEqual((owned.table_handle, owned.chain_handle, owned.rule_handles),
                         (27, 1, tuple(range(2, 10))))
        with self.assertRaises(FrozenInstanceError):
            owned.table_handle = 99
        self.assertEqual(adapter.verify(self.deadline), owned)
        adapter.remove(self.deadline)
        with self.assertRaises(GuestFirewallError):
            adapter.remove(self.deadline)
        self.assertEqual(self.args_sent(), [
            _LIST_TABLES, ("--file", "-"), _LIST_POLICY, _LIST_POLICY, _LIST_POLICY, _DELETE, _LIST_TABLES,
        ])
        payload = self.run.call_args_list[1].args[1]
        contents = payload.decode("ascii").splitlines()
        self.assertEqual(contents[:2], [
            "create table inet oc_peer_acquisition",
            "add chain inet oc_peer_acquisition output { type filter hook output priority filter; policy accept; }",
        ])
        self.assertEqual(contents[2:], [
            "add rule inet oc_peer_acquisition output " + rule.strip()
            for rule in self.plan.firewall.splitlines()[3:-2]
        ])
        self.assertTrue(all(call.args[2] == self.deadline for call in self.run.call_args_list))

    def test_refuses_plan_firewall_drift_and_pinned_namespace_drift(self):
        run = Mock()
        changed = replace(self.plan, firewall=self.plan.firewall + "add table inet unrelated\n")
        with self.assertRaisesRegex(GuestFirewallError, "exact reviewed renderer"):
            GuestFirewall(changed, _NS, _VERSION, run)
        run.assert_not_called()

        foreign = _result(_raw_readback(), namespace=_FOREIGN_NS)
        adapter = self.mk_adapter(foreign)
        with self.assertRaisesRegex(GuestFirewallError, "namespace evidence failed"):
            adapter.install(self.deadline)
        with self.assertRaises(GuestFirewallError):
            adapter.remove(self.deadline)
        self.assertEqual(self.args_sent(), [_LIST_TABLES])

    def test_existing_table_prevents_any_install_or_delete(self):
        adapter = self.mk_adapter(_result(_raw_readback(_table())))
        with self.assertRaisesRegex(GuestFirewallError, "absence"):
            adapter.install(self.deadline)
        with self.assertRaises(GuestFirewallError):
            adapter.remove(self.deadline)
        self.assertEqual(self.args_sent(), [_LIST_TABLES])

    def test_empty_version_pinned_inventory_confirms_absence(self):
        absent = _result(_raw_readback())
        adapter = self.mk_adapter(absent, self.mutation, self.installed,
                                  self.installed, self.mutation, absent)
        adapter.install(self.deadline)
        adapter.remove(self.deadline)
        self.assertEqual(self.args_sent()[-1], _LIST_TABLES)

    def test_ambiguous_mutation_is_terminal(self):
        for interruption in (_result(status=1), _result(stdout=b"unexpected"), _result(stderr=b"private"),
                             TimeoutError("synthetic interrupted transaction")):
            with self.subTest(interruption=type(interruption)):
                adapter = self.mk_adapter(self.absence, interruption)
                with self.assertRaises((GuestFirewallError, TimeoutError)):
                    adapter.install(self.deadline)
                for operation in (adapter.install, adapter.verify, adapter.remove):
                    with self.assertRaises(GuestFirewallError):
                        operation(self.deadline)
                self.assertEqual(self.args_sent(), [_LIST_TABLES, ("--file", "-")])

    def test_rejects_extra_objects_chains_or_rules_and_changed_order(self):
        for extra in ({"chain": {"name": "unreviewed"}}, {"set": {"name": "extra"}},
                      {"rule": {"chain": "extra", "handle": 99}}):
            with self.subTest(extra=extra):
                adapter = self.mk_adapter(self.absence, self.mutation,
                                          _result(_raw_readback(*_policy(), extra)))
                with self.assertRaisesRegex(GuestFirewallError, "inventory"):
                    adapter.install(self.deadline)
        policy = _policy()
        policy[3], policy[4] = policy[4], policy[3]
        adapter = self.mk_adapter(self.absence, self.mutation, _result(_raw_readback(*policy)))
        with self.assertRaisesRegex(GuestFirewallError, "policy or rule order"):
            adapter.install(self.deadline)

    def test_rejects_dormant_table_and_wrong_base_chain_metadata(self):
        policy = _policy()
        policy[0]["table"]["flags"] = ["dormant"]
        adapter = self.mk_adapter(self.absence, self.mutation, _result(_raw_readback(*policy)))
        with self.assertRaisesRegex(GuestFirewallError, "table identity or flags"):
            adapter.install(self.deadline)
        for field, value in (("prio", False), ("prio", 5), ("policy", "drop"), ("hook", "input")):
            with self.subTest(field=field, value=value):
                policy = _policy()
                policy[1]["chain"][field] = value
                adapter = self.mk_adapter(self.absence, self.mutation, _result(_raw_readback(*policy)))
                with self.assertRaisesRegex(GuestFirewallError, "output chain"):
                    adapter.install(self.deadline)

    def test_rejects_uid_listener_origin_conntrack_or_drop_drift(self):
        alterations = (
            (2, 0, _meta("skuid", 33003)),
            (2, 1, _meta("oifname", "eth0")),
            (2, 3, _address("ip", "daddr", "127.0.0.2")),
            (2, 4, _address("tcp", "dport", 32182)),
            (5, 5, _ct("direction", "original")),
            (5, 6, _ct("state", {"set": "established"}, "in")),
            (6, 4, _ct("state", ["established", "related"], "in")),
            (8, 1, _address("ip6", "daddr", "2606:4700::1112")),
            (9, 1, {"accept": None}),
        )
        for index, expression, changed in alterations:
            with self.subTest(index=index, expression=expression):
                # Decode a round-trip first so fixture helper sharing cannot change peer rules.
                bad = json.loads(json.dumps(_policy()))
                bad[index]["rule"]["expr"][expression] = changed
                adapter = self.mk_adapter(self.absence, self.mutation, _result(_raw_readback(*bad)))
                with self.assertRaisesRegex(GuestFirewallError, "policy or rule order"):
                    adapter.install(self.deadline)
                with self.assertRaises(GuestFirewallError):
                    adapter.verify(self.deadline)

    def test_rejects_malformed_duplicate_oversized_or_wrong_version_readback(self):
        cases = (
            b"", b"!" * (256 * 1024 + 1), b"\xff", b"{}",
            b'{"nftables":[],"nftables":[]}',
            _raw_readback(version="1.1.7"), _raw_readback(schema=True), _raw_readback(schema=2),
        )
        for raw in cases:
            with self.subTest(length=len(raw)):
                adapter = self.mk_adapter(_result(raw))
                with self.assertRaises(GuestFirewallError):
                    adapter.install(self.deadline)
                self.assertEqual(self.args_sent(), [_LIST_TABLES])

    def test_handles_cannot_drift_or_alias_before_cleanup(self):
        for overwrite in (("table", 0, 55), ("chain", 1, 93), ("rule", 2, 95), ("rule", 2, 3)):
            with self.subTest(overwrite=overwrite):
                kind, index, value = overwrite
                changed = _policy()
                changed[index][kind]["handle"] = value
                adapter = self.mk_adapter(self.absence, self.mutation, self.installed,
                                          _result(_raw_readback(*changed)))
                adapter.install(self.deadline)
                with self.assertRaises(GuestFirewallError):
                    adapter.remove(self.deadline)
                with self.assertRaises(GuestFirewallError):
                    adapter.remove(self.deadline)
                self.assertNotIn(_DELETE, self.args_sent())

    def test_cleanup_absence_requires_independent_positive_readback(self):
        for missing_proof in (_result(_raw_readback(_table())), _result(b""), _result(status=1)):
            with self.subTest(missing_proof=missing_proof):
                adapter = self.mk_adapter(self.absence, self.mutation, self.installed, self.installed,
                                          self.mutation, missing_proof)
                adapter.install(self.deadline)
                with self.assertRaises(GuestFirewallError):
                    adapter.remove(self.deadline)
                self.assertEqual(self.args_sent()[-2:], [_DELETE, _LIST_TABLES])
                with self.assertRaises(GuestFirewallError):
                    adapter.verify(self.deadline)

    def assert_late_confirmation_refused(self, action, owner, method):
        clock = Mock(return_value=self.deadline - 1)
        compare = getattr(owner, method)

        def finish_after_deadline(*args, **kwargs):
            result = compare(*args, **kwargs)
            clock.return_value = self.deadline
            return result

        with (
            patch.object(guest_firewall.time, "monotonic", clock),
            patch.object(owner, method, finish_after_deadline),
            self.assertRaisesRegex(GuestFirewallError, "deadline"),
        ):
            action(self.deadline)

    def test_install_never_publishes_policy_parsed_after_deadline(self):
        adapter = self.mk_adapter(self.absence, self.mutation, self.installed)
        self.assert_late_confirmation_refused(adapter.install, guest_firewall, "_checked_policy")
        with self.assertRaisesRegex(GuestFirewallError, "ownership was not established"):
            adapter.verify(self.deadline)
        self.assertEqual(self.args_sent(), [_LIST_TABLES, ("--file", "-"), _LIST_POLICY])

    def test_verify_never_publishes_identity_compared_after_deadline(self):
        adapter = self.mk_adapter(self.absence, self.mutation, self.installed, self.installed)
        adapter.install(self.deadline)
        self.assert_late_confirmation_refused(adapter.verify, guest_firewall.FirewallOwnership, "__eq__")
        with self.assertRaisesRegex(GuestFirewallError, "ownership was not established"):
            adapter.remove(self.deadline)
        self.assertEqual(self.args_sent()[-1], _LIST_POLICY)

    def test_remove_never_confirms_absence_parsed_after_deadline(self):
        adapter = self.mk_adapter(self.absence, self.mutation, self.installed, self.installed,
                                  self.mutation, self.absence)
        adapter.install(self.deadline)
        self.assert_late_confirmation_refused(adapter.remove, guest_firewall, "_table_names")
        with self.assertRaisesRegex(GuestFirewallError, "ownership was not established"):
            adapter.remove(self.deadline)
        self.assertEqual(self.args_sent()[-2:], [_DELETE, _LIST_TABLES])

    def test_refuses_expired_deadline_without_running_nft(self):
        adapter = self.mk_adapter()
        expired_deadline = time.monotonic() - 1
        with self.assertRaisesRegex(GuestFirewallError, "deadline"):
            adapter.install(expired_deadline)
        self.run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
