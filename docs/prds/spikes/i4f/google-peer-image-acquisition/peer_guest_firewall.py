"""Install and independently read back the fixed guest acquisition policy.

The trusted command runner accepts nft arguments, optional input bytes and an
absolute monotonic deadline. It pins the binary and retained network namespace,
checks that namespace before and after each command, and bounds execution and
both streams. The outer supervisor holds an exclusive table-name fence from
before preflight through removal, excludes other policy writers, and retires
every acquisition/proxy socket before removal. It quarantines ambiguous state.

Readback uses nft(8) numeric, handle and JSON flags and libnftables-json(5)
schema 1. Preboot qualification must confirm the exact pinned nft build emits
the supported expression forms and retains the batch's exclusive create.
"""

from dataclasses import dataclass
import ipaddress
import json
import re
import sys
import time

from peer_acquisition_firewall import _MAX_ORIGINS, render_firewall
from peer_acquisition_plan import AcquisitionPlan, _SHA256


_FAMILY = "inet"
_TABLE = "oc_peer_acquisition"
_CHAIN = "output"
_LIST = ("--json", "--numeric", "--handle", "list")
_LIST_TABLES = (*_LIST, "tables", _FAMILY)
_LIST_POLICY = (*_LIST, "table", _FAMILY, _TABLE)
_MAX_READBACK = 256 * 1024
_MAX_HANDLE = 2**64 - 1
_VERSION = re.compile(r"[0-9A-Za-z.+-]{1,64}")
_METAINFO = {"version", "release_name", "json_schema_version"}
_TABLE_FLAGS = {"dormant", "owner", "persist"}
_CHAIN_POLICY = "type filter hook output priority filter; policy accept;"


class GuestFirewallError(RuntimeError):
    """Firewall ownership or policy could not be confirmed."""


@dataclass(frozen=True, slots=True)
class NetNamespace:
    dev: int
    ino: int

    def __post_init__(self):
        if type(self.dev) is not int or self.dev < 0 or type(self.ino) is not int or self.ino <= 0:
            raise GuestFirewallError("Expected exact retained network namespace identity")


@dataclass(frozen=True, slots=True)
class NftResult:
    namespace: NetNamespace
    returncode: int
    stdout: bytes
    stderr: bytes


@dataclass(frozen=True, slots=True)
class FirewallOwnership:
    namespace: NetNamespace
    plan_sha256: str
    table_handle: int
    chain_handle: int
    rule_handles: tuple[int, ...]


def _same(left, right):
    # JSON serialization distinguishes true from 1 and false from 0.
    try:
        return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)
    except (ValueError, RecursionError):
        return False


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GuestFirewallError("Duplicate nft readback field")
        result[key] = value
    return result


def _reject_number(_value):
    raise GuestFirewallError("Unexpected nft readback number")


def _objects(raw, version):
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                              parse_float=_reject_number, parse_constant=_reject_number)
    except (ValueError, RecursionError):
        raise GuestFirewallError("Malformed nft readback") from None
    if type(document) is not dict or document.keys() != {"nftables"}:
        raise GuestFirewallError("Unexpected nft readback document")
    records = document["nftables"]
    if type(records) is not list or not records:
        raise GuestFirewallError("Missing nft readback metadata")
    first, *objects = records
    if type(first) is not dict or first.keys() != {"metainfo"}:
        raise GuestFirewallError("Missing nft readback metadata")
    info = first["metainfo"]
    if (type(info) is not dict or info.keys() != _METAINFO or info["version"] != version
            or type(info["release_name"]) is not str or not 1 <= len(info["release_name"]) <= 128
            or type(info["json_schema_version"]) is not int or info["json_schema_version"] != 1):
        raise GuestFirewallError("Unexpected pinned nft version or JSON schema")
    return objects


def _object(wrapper, kind):
    if type(wrapper) is not dict or wrapper.keys() != {kind} or type(wrapper[kind]) is not dict:
        raise GuestFirewallError("Unexpected nft readback object")
    return dict(wrapper[kind])


def _take_handle(obj):
    handle = obj.pop("handle", None)
    if type(handle) is not int or not 1 <= handle <= _MAX_HANDLE:
        raise GuestFirewallError("Missing exact nft kernel object handle")
    return handle


def _table_pin(wrapper):
    obj = _object(wrapper, "table")
    handle = _take_handle(obj)
    if obj.get("flags") == []:
        del obj["flags"]
    if not _same(obj, {"family": _FAMILY, "name": _TABLE}):
        raise GuestFirewallError("Guest nft table identity or flags changed")
    return handle


def _table_names(objects):
    names = set()
    handles = set()
    for wrapper in objects:
        obj = _object(wrapper, "table")
        handle = _take_handle(obj)
        name = obj.get("name")
        if (not {"family", "name"} <= obj.keys() or set(obj) - {"family", "name", "flags", "comment"}
                or obj["family"] != _FAMILY or type(name) is not str or not 1 <= len(name) <= 256
                or name in names or handle in handles):
            raise GuestFirewallError("Malformed nft table inventory")
        flags = obj.get("flags", [])
        values = [flags] if type(flags) is str else flags
        comment = obj.get("comment", "")
        if (type(values) is not list or len(values) > len(_TABLE_FLAGS)
                or any(type(flag) is not str or flag not in _TABLE_FLAGS for flag in values)
                or len(set(values)) != len(values)
                or type(comment) is not str or len(comment) > 256):
            raise GuestFirewallError("Malformed nft table inventory metadata")
        names.add(name)
        handles.add(handle)
    return names


def _match(left, right, op="=="):
    return {"match": {"op": op, "left": left, "right": right}}


def _meta(key, value):
    return _match({"meta": {"key": key}}, value)


def _payload(protocol, field, value):
    return _match({"payload": {"protocol": protocol, "field": field}}, value)


def _ct(key, value, op="=="):
    return _match({"ct": {"key": key}}, value, op)


def _expected_rules(plan, origins):
    loopback = {"prefix": {"addr": "127.0.0.0", "len": 8}}
    proxy = plan.proxy_address
    acquisition_uid = _meta("skuid", plan.acquisition_uid)
    proxy_uid = _meta("skuid", plan.proxy_uid)
    lo = _meta("oifname", "lo")
    listener = [_payload("ip", "daddr", proxy), _payload("tcp", "dport", plan.proxy_port)]
    original = [_ct("direction", "original"), _ct("state", ["established", "new"], "in")]
    accept, drop = {"accept": None}, {"drop": None}
    rules = [
        [acquisition_uid, lo, _payload("ip", "saddr", loopback), *listener, *original, accept],
        [*listener, drop],
        [acquisition_uid, drop],
        [proxy_uid, lo, _payload("ip", "saddr", proxy), _payload("ip", "daddr", loopback),
         _payload("tcp", "sport", plan.proxy_port), _ct("direction", "reply"),
         _ct("state", "established"), accept],
    ]
    for address in origins:
        family = "ip" if address.version == 4 else "ip6"
        rules.append([proxy_uid, _payload(family, "daddr", str(address)), _payload("tcp", "dport", 443),
                      *original, accept])
    rules.append([proxy_uid, drop])
    return rules


def _normalize_state(statement):
    # Closed libnftables state list/set forms. Order of two state names is immaterial.
    if type(statement) is not dict or statement.keys() != {"match"}:
        return statement
    match = statement["match"]
    if (type(match) is not dict or match.keys() != {"left", "right", "op"}
            or match["left"] != {"ct": {"key": "state"}} or match["op"] != "in"):
        return statement
    right = match["right"]
    if type(right) is dict and right.keys() == {"set"} and type(right["set"]) is list:
        right = right["set"]
    if right in (["new", "established"], ["established", "new"]):
        return _ct("state", ["established", "new"], "in")
    if right == "established":
        return _ct("state", "established")
    return statement


def _checked_policy(objects, rules):
    if len(objects) != len(rules) + 2:
        raise GuestFirewallError("Unexpected nft chain, rule or object inventory")
    table = _table_pin(objects[0])
    chain = _object(objects[1], "chain")
    chain_handle = _take_handle(chain)
    if not _same(chain, {
        "family": _FAMILY, "table": _TABLE, "name": _CHAIN, "type": "filter",
        "hook": "output", "prio": 0, "policy": "accept",
    }):
        raise GuestFirewallError("Guest nft output chain changed")

    handles = []
    for raw, expected in zip(objects[2:], rules, strict=True):
        rule = _object(raw, "rule")
        handles.append(_take_handle(rule))
        expr = rule.get("expr")
        if type(expr) is list:
            rule["expr"] = [_normalize_state(statement) for statement in expr]
        if not _same(rule, {"family": _FAMILY, "table": _TABLE, "chain": _CHAIN, "expr": expected}):
            raise GuestFirewallError("Guest nft output policy or rule order changed")
    if len(set(handles)) != len(handles) or chain_handle in handles:
        raise GuestFirewallError("Repeated nft kernel object handle")
    return table, chain_handle, tuple(handles)


def _install_batch(rendered):
    """Turn the closed renderer layout into one ordered exclusive transaction."""
    lines = rendered.splitlines()
    prefix = (f"table {_FAMILY} {_TABLE} {{", f"    chain {_CHAIN} {{", f"        {_CHAIN_POLICY}")
    if tuple(lines[:3]) != prefix or lines[-2:] != ["    }", "}"]:
        raise GuestFirewallError("Unexpected reviewed nft renderer layout")
    rules = lines[3:-2]
    if (not 6 <= len(rules) <= _MAX_ORIGINS + 5
            or any(not line.startswith("        ") for line in rules)):
        raise GuestFirewallError("Unexpected reviewed nft renderer rules")
    commands = (
        f"create table {_FAMILY} {_TABLE}",
        f"add chain {_FAMILY} {_TABLE} {_CHAIN} {{ {_CHAIN_POLICY} }}",
        *(f"add rule {_FAMILY} {_TABLE} {_CHAIN} {rule.strip()}" for rule in rules),
    )
    return ("\n".join(commands) + "\n").encode("ascii")


class GuestFirewall:
    """One immutable claim over a fresh table in a retained network namespace."""

    def __init__(self, plan: AcquisitionPlan, namespace: NetNamespace, nft_version: str, run):
        if (type(plan) is not AcquisitionPlan or type(namespace) is not NetNamespace
                or type(nft_version) is not str or not _VERSION.fullmatch(nft_version)
                or type(plan.sha256) is not str or not _SHA256.fullmatch(plan.sha256) or not callable(run)):
            raise GuestFirewallError("Missing fixed guest firewall authority")
        addresses = tuple({address for group in plan.origins.values() for address in group})
        rendered = render_firewall(
            acquisition_uid=plan.acquisition_uid, proxy_uid=plan.proxy_uid, proxy_address=plan.proxy_address,
            proxy_port=plan.proxy_port, origin_addresses=addresses,
        )
        if rendered != plan.firewall:
            raise GuestFirewallError("Guest firewall does not match the exact reviewed renderer")
        ordered = sorted(map(ipaddress.ip_address, addresses), key=lambda item: (item.version, int(item)))
        self._rules = _expected_rules(plan, ordered)
        self._batch = _install_batch(rendered)
        self._namespace = namespace
        self._version = nft_version
        self._plan_sha = plan.sha256
        self._run = run
        self._state = "new"
        self._ownership = None

    @staticmethod
    def _check_deadline(deadline):
        if (type(deadline) not in (int, float) or not 0 < deadline <= sys.float_info.max
                or time.monotonic() >= deadline):
            raise GuestFirewallError("Guest nft command deadline expired or invalid")

    def _command(self, args, stdin, deadline, *, readback=False):
        self._check_deadline(deadline)
        result = self._run(args, stdin, deadline)
        if (type(result) is not NftResult or type(result.namespace) is not NetNamespace
                or result.namespace != self._namespace or type(result.returncode) is not int
                or result.returncode != 0 or type(result.stdout) is not bytes
                or type(result.stderr) is not bytes or result.stderr != b""):
            raise GuestFirewallError("Guest nft command or namespace evidence failed")
        self._check_deadline(deadline)
        if readback:
            if not 0 < len(result.stdout) <= _MAX_READBACK:
                raise GuestFirewallError("Guest nft readback exceeded its byte bound")
            return _objects(result.stdout, self._version)
        if result.stdout != b"":
            raise GuestFirewallError("Guest nft mutation returned unexpected output")

    def _confirm_absent(self, deadline):
        if _TABLE in _table_names(self._command(_LIST_TABLES, None, deadline, readback=True)):
            raise GuestFirewallError("Guest nft table absence was not confirmed")
        self._check_deadline(deadline)

    def _observe(self, deadline):
        objects = self._command(_LIST_POLICY, None, deadline, readback=True)
        table, chain, rules = _checked_policy(objects, self._rules)
        return FirewallOwnership(self._namespace, self._plan_sha, table, chain, rules)

    def install(self, deadline: float) -> FirewallOwnership:
        """Confirm absence, atomically create, then independently read back."""
        if self._state != "new":
            raise GuestFirewallError("Guest firewall installation is single-use")
        self._state = "unknown"
        self._confirm_absent(deadline)
        self._command(("--file", "-"), self._batch, deadline)
        observed = self._observe(deadline)
        self._check_deadline(deadline)
        self._ownership = observed
        self._state = "owned"
        return observed

    def verify(self, deadline: float) -> FirewallOwnership:
        """Reconfirm exact policy and handles before the caller permits effects."""
        if self._state != "owned":
            raise GuestFirewallError("Guest firewall ownership was not established")
        self._state = "unknown"
        current = self._observe(deadline)
        if current != self._ownership:
            raise GuestFirewallError("Guest nft ownership changed")
        self._check_deadline(deadline)
        self._state = "owned"
        return current

    def remove(self, deadline: float) -> None:
        """After the caller retires sockets, delete only the exact owned handle."""
        owned = self.verify(deadline)
        self._state = "unknown"
        self._command(("delete", "table", _FAMILY, "handle", str(owned.table_handle)), None, deadline)
        self._confirm_absent(deadline)
        self._state = "removed"
