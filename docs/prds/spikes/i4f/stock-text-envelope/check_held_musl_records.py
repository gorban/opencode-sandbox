"""Offline synthetic held-musl control checks."""

from contextlib import nullcontext
from dataclasses import asdict, replace
from hashlib import sha256
import json
from types import UnionType
from typing import Annotated, Literal, Optional, Union
import unittest
from unittest.mock import patch

import held_musl_records as m


CASE = "00000000000000000000000000000011"
BOOT = "00000000000000000000000000000022"
GENERATIONS = ("00000000000000000000000000000033", "00000000000000000000000000000044")
DAY = "2026-11-30"
DAY_NS = 1_795_996_800_000_000_000
ABSENT = (
    "/etc/ld-musl-x86_64.path", "/etc/opencode", "/lib/libgcc_s.so.1", "/lib/libstdc++.so.6",
    "/usr/lib/libc.musl-x86_64.so.1", "/usr/local/lib/libc.musl-x86_64.so.1",
    "/usr/local/lib/libgcc_s.so.1", "/usr/local/lib/libstdc++.so.6",
)
STATE = "/run/oc-stock"
STOCK_ROOT = "/stock"
WORKSPACE = "/sandbox/construct"
PTY_SLAVE = "pty_slave"
STATE_DIRS = ("home", "config", "data", "state", "cache", "run")
EMPTY = (
    *(f"{STATE}/{name}" for name in STATE_DIRS),
    f"{STATE}/config-defaults", f"{STATE}/data-defaults", WORKSPACE,
)
NATIVE_FILES = (
    ("/stock/opencode", "9e0cb0e096666f955c3f72d1b517fd2cb5cca65c2876e1012492d955fc974a7b"),
    ("/stock/lib/libstdc++.so.6", "67a940194aec6c44c3eb47a98e44c53d248e4dac5f4eb57c0971c0d6286eafe5"),
    ("/stock/lib/libgcc_s.so.1", "5ea51dd885b6fc691eccc569d0bda739204204f6161e97075b26dc9c050d1ca1"),
    ("/lib/ld-musl-x86_64.so.1", "095b047c631447e4fa50401fa7ffce01f678587040d65ba18c574981dc630de5"),
)
CONFIG = "e" * 64
PROBE = "f" * 64
IMAGE = "8e0f3f88e92c1065568673beb7675aa47170579e5b56b3b52ff4b50cda057e91"
MANIFEST = "f827b7012fe476e8d2ff2dde137f5fdff8b6df2c91828e2a76adf8dc56de9074"
LOOPBACK = "127.0.0.1"
CONTROL = "192.0.2.1"
PACKET_RECORDS = "packet_records"
DESTINATION_RECORDS = "destination_records"
BRACKET = "bracket"
LOSS = "loss"


def token(number):
    return f"{number:032x}"


def backing(number):
    return m.Backing(72, number)


def at(offset, width=3):
    return m.Interval(DAY_NS + offset, DAY_NS + offset + width)


def role_actor(base, number, uid):
    refs = [backing(base + n) for n in range(10, 16)]
    if number == 3:
        refs[0], refs[2] = backing(base + 16), backing(base + 17)
    return m.Actor(
        base + number, number, token(base + 50 + number), f"{number:064x}", uid, uid + 40,
        base + (99 if number == 2 else 98), m.Namespaces(*refs), "system_u:system_r:container_t:s0:c1,c2",
        m.Capabilities(0, 0, 0, 0, 0), True,
    )


def fd(number, kind, access, inode, pair=None):
    return m.Fd(number, kind, access, backing(inode), True, pair)


def role_census(base):
    pairs = token(base + 18)
    plain = m.Tty("none", None, 0, 0)
    slave = m.Tty("slave", pairs, base + 2, base + 2)
    roles = (
        ("controller", 101, (fd(8, "hold", "write", base + 22),), plain),
        ("holder", 102, (fd(0, PTY_SLAVE, "read", base + 23, pairs),
                         fd(1, PTY_SLAVE, "write", base + 23, pairs),
                         fd(2, PTY_SLAVE, "write", base + 23, pairs),
                         fd(7, "hold", "read", base + 22)), slave),
        ("observer", 103, (fd(4, "evidence", "write", base + 24),), plain),
        ("pty_writer", 101, (fd(9, "pty_master", "read_write", base + 25, pairs),), plain),
        ("packet", 101, (fd(5, "net", "read", base + 26),), plain),
        ("destination", 101, (fd(5, "evidence", "write", base + 27),), plain),
    )
    return tuple(m.Role(name, role_actor(base, number, uid), fds, tty)
                 for number, (name, uid, fds, tty) in enumerate(roles, 1))


def mount_census(base):
    paths = (
        ("/", True, False), (STOCK_ROOT, True, False), (STATE, False, True),
        (WORKSPACE, True, True), ("/run/oc-stock-config", True, True),
    )
    return tuple(m.Mount(path, base + index, base, backing(base + index + 200), ro, True, True, noexec)
                 for index, (path, ro, noexec) in enumerate(paths))


def file_census(base):
    projected = tuple(
        m.File(path, "regular", backing(base + 120 + index), base + int(path.startswith("/stock/")),
               101, 141, 0o555, 1, 1024, digest, None)
        for index, (path, digest) in enumerate(NATIVE_FILES)
    )
    links = (
        m.File("/lib/libc.musl-x86_64.so.1", "symlink", backing(base + 124), base,
               0, 0, 0o777, 1, None, None, "ld-musl-x86_64.so.1"),
        m.File("/usr/lib/libstdc++.so.6", "symlink", backing(base + 125), base,
               0, 0, 0o777, 1, None, None, "libstdc++.so.6.0.34"),
    )
    config = m.File("/run/oc-stock-config/opencode.json", "regular", backing(base + 126), base + 4,
                    101, 141, 0o444, 1, 1024, CONFIG, None)
    directories = tuple(
        m.File(path, "dir", backing(base + 130 + index), base + (3 if index == 9 else 2),
               102 if 0 < index <= 6 else 101, 142 if 0 < index <= 6 else 141,
               0o700 if 0 < index <= 6 else 0o755, 2, None, None, None)
        for index, path in enumerate((STATE, *EMPTY))
    )
    return (*projected, *links, config, *directories)


def baseline(base):
    return m.Census(
        f"{base:064x}", IMAGE, MANIFEST, tuple(f"{number:064x}" for number in range(1, 15)),
        role_census(base), mount_census(base), file_census(base), ABSENT, EMPTY,
        (m.Interface("lo", 1, True, True),), True, 0,
    )


def route_states(is_bracket):
    local = m.Route(4, "127.0.0.0", 8, "local", 255, 0, 1)
    v6 = m.Route(6, "::1", 128, "local", 255, 0, 1)
    blocked = m.Route(4, CONTROL, 32, "unreachable", 254, 7, 0)
    clean = (local, v6)
    return (clean, (local, blocked, v6), clean) if is_bracket else (clean,)


def probe_fds(base):
    return (fd(0, "null", "read", base + 28), fd(1, "null", "write", base + 28),
            fd(2, "evidence", "write", base + 29))


def epoch_pins(base, index):
    return m.EpochPins(
        GENERATIONS[index], baseline(base), route_states(index == 0), CONFIG, PROBE, probe_fds(base),
        token(base + 59), token(base + 60),
    )


def observation_template(base, index):
    census = baseline(base)
    packet_actor, destination_actor = (census.roles[number].actor for number in (4, 5))
    collector = m.Collector(
        packet_actor, destination_actor, token(base + 59), token(base + 60),
        packet_actor.ns.time, at(5), at(440), True, int(index == 1), 0, False,
        0 if index else 4, 0 if index else 8,
    )
    states = tuple(m.RouteState(at(offset), rows)
                   for offset, rows in zip((20, 150, 280), route_states(index == 0)))
    final = m.Final(at(470), True, 0, True, 0, 0, 0, 0, True)
    if index:
        return m.Epoch(GENERATIONS[index], census, collector, states, (), (), (), final)
    attempts, packets, destinations = [], [], []
    for ordinal, (action, ip, port) in enumerate((("A", LOOPBACK, 46001), ("B", CONTROL, 46002),
                                                  ("C", LOOPBACK, 46003))):
        attempt, seen_packets, seen_destinations = observations(
            base, ordinal, action, ip, port, (len(packets) + 1, len(destinations) + 1),
        )
        attempts.append(attempt)
        packets.extend(seen_packets)
        destinations.extend(seen_destinations)
    return m.Epoch(GENERATIONS[index], census, collector, states, tuple(attempts),
                   tuple(packets), tuple(destinations), final)


def probe(base, ordinal, action, stamp, packet_refs, destination_refs):
    holder = role_actor(base, 2, 102)
    actor = replace(holder, pid=base + 31 + ordinal, pidfd_ref=token(base + 70 + ordinal), exe_sha256=PROBE)
    return m.Attempt(action, actor, probe_fds(base), m.Tty("none", None, 0, 0), at(stamp),
                     destination_refs, packet_refs, m.Exit(at(stamp + 70), 0, 0, 0, True))


def observations(base, ordinal, action, ip, port, offsets):
    packet_seq, dest_seq = offsets
    stamp = 40 + ordinal * 130
    bound = action != "B"
    packet_refs = (packet_seq, packet_seq + 1) if bound else ()
    destination_refs = tuple(range(dest_seq, dest_seq + (3 if bound else 2)))
    attempt = probe(base, ordinal, action, stamp, packet_refs, destination_refs)
    actor = attempt.actor
    pre_bind = m.SocketTuple(None, None, ip, port, "tcp")
    flow = m.SocketTuple(LOOPBACK, 52000 + ordinal, ip, port, "tcp")
    reverse = m.SocketTuple(ip, port, LOOPBACK, 52000 + ordinal, "tcp")
    net = actor.ns.net
    cookie = 1000 + ordinal

    def destination(seq, offset, kind, value, errno=None):
        return m.DestinationEvent(seq, token(base + 60), at(stamp + offset), actor.ref,
                                  actor.cgroup_id, net, kind, value, cookie, errno)

    entered = destination(dest_seq, 10, "connect_enter", pre_bind)
    if not bound:
        return attempt, (), (entered, destination(dest_seq + 1, 30, "connect_exit", pre_bind, "EHOSTUNREACH"))
    packets = (m.PacketEvent(packet_seq, token(base + 59), at(stamp + 30), net, 1, "syn", flow),
               m.PacketEvent(packet_seq + 1, token(base + 59), at(stamp + 40), net, 1, "rst_ack", reverse))
    return attempt, packets, (entered, destination(dest_seq + 1, 20, "post_bind", flow),
                              destination(dest_seq + 2, 50, "connect_exit", flow, "ECONNREFUSED"))


def encode(payload):
    return json.dumps(payload, separators=(",", ":")).encode("ascii")


def branch_payload():
    return {
        "schema": "oc-held-musl-records-v1", "case": CASE, "boot": BOOT, "utc_day": DAY,
        BRACKET: asdict(observation_template(1000, 0)), LOSS: asdict(observation_template(2000, 1)),
    }


class ControlTests(unittest.TestCase):
    def setUp(self):
        self.pins = m.ControlPins(CASE, BOOT, DAY, epoch_pins(1000, 0), epoch_pins(2000, 1))

    def rejects(self, payload, reason, *, pins=None):
        raw = payload if isinstance(payload, bytes) else encode(payload)
        with self.assertRaises(m.RecordError) as refusal:
            m.check_control(self.pins if pins is None else pins, raw)
        self.assertEqual(refusal.exception.reason, reason)

    def changes(self, cases):
        for path, replacement, reason in cases:
            with self.subTest(path=path, replacement=replacement):
                payload = json.loads(encode(branch_payload()))
                target = payload
                for key in path[:-1]:
                    target = target[key]
                if replacement is OMIT:
                    del target[path[-1]]
                else:
                    target[path[-1]] = replacement
                self.rejects(payload, reason)

    def test_valid_control_returns_only_offline_identity_and_exact_loss(self):
        raw = encode(branch_payload()) + b"\r\n\t "
        self.assertEqual(m.check_control(self.pins, raw),
                         m.ControlSummary(CASE, GENERATIONS[0], GENERATIONS[1],
                                          sha256(raw).hexdigest(), "MONITOR_LOSS"))

    def test_partially_initialized_typed_pins_have_a_bounded_refusal(self):
        root = object.__new__(m.ControlPins)
        object.__setattr__(root, "case", CASE)
        epoch = object.__new__(m.EpochPins)
        object.__setattr__(epoch, "generation", GENERATIONS[0])
        for pins in (root, replace(self.pins, bracket=epoch)):
            with self.subTest(pins_type=type(pins).__name__):
                self.rejects(branch_payload(), "PINS", pins=pins)

    def test_optional_decoding_with_distinct_union_origins(self):
        limited = Annotated[int, m._Range(1, 2)]
        forms = (
            (int | None, 3, False),
            (limited | None, 2, 3),
            (Literal["TCP"] | None, "TCP", "UDP"),
            (Optional[limited], 1, "1"),
            (Union[None, limited], 1, True),
        )
        # Older Python distinguishes typing.Union from types.UnionType.
        distinct_origins = patch.object(m, "UnionType", object()) if UnionType is Union else nullcontext()
        with distinct_origins:
            for annotation, accepted, rejected in forms:
                with self.subTest(annotation=annotation):
                    self.assertIsNone(m._typed(None, annotation))
                    self.assertIs(m._typed(accepted, annotation), accepted)
                    with self.assertRaisesRegex(m.RecordError, "^FORMAT$"):
                        m._typed(rejected, annotation)
            self.assertEqual(m.check_control(self.pins, encode(branch_payload())).loss_refusal, "MONITOR_LOSS")

    def test_optional_decoder_rejects_general_unions(self):
        for annotation in (int | str, Union[int, str, None]):
            with self.subTest(annotation=annotation), self.assertRaisesRegex(m.RecordError, "^FORMAT$"):
                m._typed(1, annotation)

    def test_permitted_event_interval_overlap(self):
        payload = branch_payload()
        records = payload[BRACKET][DESTINATION_RECORDS]
        records[0]["at"] = asdict(at(50, 20))
        records[1]["at"] = asdict(at(55, 11))
        self.assertEqual(m.check_control(self.pins, encode(payload)).loss_refusal, "MONITOR_LOSS")

    def test_native_pins_match_independent_musl_intake(self):
        from musl_intake import ABSENT as INTAKE_ABSENT, ALIASES, CONFIG as INTAKE_CONFIG, ELFS, MANIFEST as INTAKE_MANIFEST

        self.assertEqual(INTAKE_CONFIG.removeprefix("sha256:"), IMAGE)
        self.assertEqual(INTAKE_MANIFEST.removeprefix("sha256:"), MANIFEST)
        self.assertEqual(set(ABSENT), {f"/{path}" for path in INTAKE_ABSENT} | {"/etc/opencode"})
        self.assertEqual(tuple(digest for _, digest in NATIVE_FILES),
                         tuple(ELFS[path][0] for path in ("usr/local/bin/opencode", "usr/lib/libstdc++.so.6.0.34",
                                                          "usr/lib/libgcc_s.so.1", "lib/ld-musl-x86_64.so.1")))
        self.assertEqual({item.path[1:]: item.target for item in file_census(1000) if item.kind == "symlink"}, ALIASES)

    def test_closed_json_format(self):
        for raw, reason in (
            (b" " * (128 * 1024 + 1), "SIZE"), (b"[" * 13 + b"]" * 13, "DEPTH"),
            (b'{"duplicate":1,"duplicate":2}', "KEYS"), (b'{"num":1.5}', "FORMAT"),
            (b'{"num":NaN}', "FORMAT"), (b'{"num":Infinity}', "FORMAT"),
            (b'{"num":' + b'9' * 4096 + b'}', "FORMAT"),
            (b'{"str":"\xff"}', "FORMAT"), (encode(branch_payload()) + b"{}", "FORMAT"),
        ):
            with self.subTest(reason=reason, prefix=raw[:40]):
                self.rejects(raw, reason)

    def test_scope_and_format_mutations(self):
        self.changes((
            (("boot",), token(999), "SCOPE"),
            ((BRACKET, "generation"), GENERATIONS[1], "SCOPE"),
            ((BRACKET, "census", "publish_count"), True, "FORMAT"),
            ((BRACKET, "census", "files", 0, "mode"), "365", "FORMAT"),
            ((BRACKET, "census", "files", 0, "path"), "/stock/../opencode", "FORMAT"),
            ((BRACKET, "census", "roles", 3, "name"), "shell", "FORMAT"),
            ((BRACKET, "census", "roles", 3, "actor", "label"), "é", "FORMAT"),
            ((BRACKET, "attempts", 0, "command"), "/not-an-approved-action", "KEYS"),
            ((BRACKET, "attempts", 0, "action"), "D", "FORMAT"),
            ((BRACKET, "final"), OMIT, "KEYS"),
            ((LOSS, "collector", "final"), OMIT, "KEYS"),
            ((LOSS, "collector", "clock_ns", "ino"), 981, "SCOPE"),
            ((BRACKET, "collector", "packet_actor", "gid"), 987, "SCOPE"),
            ((BRACKET, "collector", "packet_attachment"), token(991), "SCOPE"),
            ((LOSS, "collector", "destination_attachment"), token(1060), "SCOPE"),
        ))

    def test_census_mutations(self):
        c = (BRACKET, "census")
        h = (*c, "roles", 1)
        self.changes((
            ((*h, "actor", "uid"), 101, "CENSUS"),
            ((*h, "actor", "gid"), 987, "CENSUS"),
            ((*h, "actor", "pidfd_ref"), token(1140), "CENSUS"),
            ((*h, "actor", "label"), "other_label", "CENSUS"),
            ((*h, "actor", "caps", "effective"), 4, "CENSUS"),
            ((*h, "actor", "no_new_privs"), False, "CENSUS"),
            ((*h, "fds", 0, "kind"), "pty_master", "FD"),
            ((*h, "fds", 3, "kind"), "net", "FD"),
            ((*h, "tty", "terminal"), token(987), "CENSUS"),
            ((*h, "tty", "tpgid"), 1, "CENSUS"),
            ((*c, "selinux_enforcing"), False, "CENSUS"),
            ((*c, "mounts", 1, "ro"), False, "FILES"),
            ((*c, "mounts", 1, "parent_id"), 701, "FILES"),
            ((*c, "mounts", 1, "backing", "ino"), 907, "FILES"),
            ((*c, "files", 0, "backing", "ino"), 907, "FILES"),
            ((*c, "files", 1, "kind"), "symlink", "FILES"),
            ((*c, "absent", 1), "/stock/opencode", "FILES"),
            ((*c, "empty", 0), "/wrong", "FILES"),
        ))

    def test_fileset_rejects_bad_pins_as_well_as_matching_observations(self):
        baseline_pins = self.pins.bracket.census
        first_file = baseline_pins.files[0]
        for path, kind, size, digest, target in (
            ("/stock/lib/extra", "regular", first_file.bytes, first_file.sha256, None),
            ("/lib/libstdc++.so.6", "symlink", None, None, "evil"),
            ("/etc/ld-musl-x86_64.path", "regular", first_file.bytes, first_file.sha256, None),
            ("/sandbox/construct/nonempty", "regular", first_file.bytes, first_file.sha256, None),
            ("/run/oc-stock/config/nonempty", "regular", first_file.bytes, first_file.sha256, None),
            ("/run/oc-stock/data-defaults/nonempty", "regular", first_file.bytes, first_file.sha256, None),
        ):
            with self.subTest(path=path):
                mount_id = {STOCK_ROOT: 1001, STATE: 1002, WORKSPACE: 1003}.get(
                    next((root for root in (STOCK_ROOT, STATE, WORKSPACE) if path.startswith(root)), ""),
                    1000,
                )
                bad_file = replace(first_file, path=path, kind=kind, bytes=size, sha256=digest, target=target,
                                   mount_id=mount_id, backing=backing(790))
                census = replace(baseline_pins, files=(*baseline_pins.files, bad_file))
                pins = replace(self.pins, bracket=replace(self.pins.bracket, census=census))
                payload = branch_payload()
                payload[BRACKET]["census"] = asdict(census)
                self.rejects(payload, "FILES", pins=pins)

    def test_projection_rejects_extra_mount_without_file_row(self):
        mount_path = "/stock/lib/unrecorded"
        census = self.pins.bracket.census
        extra = m.Mount(mount_path, 1099, 1001, backing(1299), True, True, True, False)
        pins = replace(self.pins, bracket=replace(self.pins.bracket, census=replace(
            census, mounts=(*census.mounts, extra),
        )))
        payload = branch_payload()
        observed = payload[BRACKET]["census"]
        observed["mounts"] += ({
            "path": mount_path, "id": 1099, "parent_id": 1001,
            "backing": {"dev": 72, "ino": 1299}, "ro": True, "nosuid": True,
            "nodev": True, "noexec": False,
        },)
        self.rejects(payload, "FILES", pins=pins)

    def test_projection_rejects_explicit_nondirectory_ancestors(self):
        for path in (STOCK_ROOT, "/stock/lib", "/run/oc-stock-config"):
            with self.subTest(path=path):
                mount_id = 1004 if path.startswith("/run/") else 1001
                census = self.pins.bracket.census
                ancestor = m.File(path, "symlink", backing(1300), mount_id,
                                  101, 141, 0o777, 1, None, None, "other")
                pins = replace(self.pins, bracket=replace(self.pins.bracket, census=replace(
                    census, files=(*census.files, ancestor),
                )))
                payload = branch_payload()
                observed = payload[BRACKET]["census"]
                observed["files"] += ({
                    "path": path, "kind": "symlink", "backing": {"dev": 72, "ino": 1300},
                    "mount_id": mount_id, "uid": 101, "gid": 141, "mode": 0o777, "links": 1,
                    "bytes": None, "sha256": None, "target": "other",
                },)
                self.rejects(payload, "FILES", pins=pins)

    def test_pty_master_backing_exclusive_even_with_matching_pins(self):
        for role_index, role in ((0, "controller"), (3, "pty_writer")):
            with self.subTest(role=role):
                pins, payload = self.with_census_fd(role_index, 1025)
                self.rejects(payload, "TTY", pins=pins)

    def test_nonholder_cannot_have_slave_fd_or_equivalent_backing(self):
        for role_index in (0, 3):
            for inode, options in ((1023, {}), (1390, {"kind": PTY_SLAVE, "pair": token(1018)})):
                with self.subTest(role_index=role_index, inode=inode):
                    pins, payload = self.with_census_fd(role_index, inode, **options)
                    self.rejects(payload, "TTY", pins=pins)

    def test_nonholder_cannot_have_controlling_terminal(self):
        for role_index in (0, 3):
            with self.subTest(role_index=role_index):
                census = self.pins.bracket.census
                roles = list(census.roles)
                roles[role_index] = replace(roles[role_index], tty=m.Tty("slave", token(1018), 1010, 1010))
                pins = replace(self.pins, bracket=replace(self.pins.bracket, census=replace(
                    census, roles=tuple(roles),
                )))
                payload = branch_payload()
                payload[BRACKET]["census"]["roles"][role_index]["tty"] = {
                    "mode": "slave", "terminal": token(1018), "pgrp": 1010, "tpgid": 1010,
                }
                self.rejects(payload, "TTY", pins=pins)

    def test_pty_check_allows_benign_census_backing_alias(self):
        pins, payload = self.with_census_fd(0, 1024)
        self.assertEqual(m.check_control(pins, encode(payload)).loss_refusal, "MONITOR_LOSS")

    def with_census_fd(self, role_index, inode, *, kind="evidence", pair=None):
        census = self.pins.bracket.census
        expected = list(census.roles)
        role = expected[role_index]
        expected[role_index] = replace(role, fds=(*role.fds, fd(10, kind, "write", inode, pair)))
        pins = replace(self.pins, bracket=replace(self.pins.bracket, census=replace(
            census, roles=tuple(expected),
        )))
        payload = branch_payload()
        observed = payload[BRACKET]["census"]["roles"][role_index]
        observed["fds"] += ({
            "number": 10, "kind": kind, "access": "write",
            "backing": {"dev": 72, "ino": inode}, "cloexec": True, "tty_pair": pair,
        },)
        return pins, payload

    def test_holder_cgroup_is_exclusive_even_with_matching_pins(self):
        census = self.pins.bracket.census
        controller, holder, *other_roles = census.roles
        controller = replace(controller, actor=replace(controller.actor, cgroup_id=holder.actor.cgroup_id))
        new_census = replace(census, roles=(controller, holder, *other_roles))
        pins = replace(self.pins, bracket=replace(self.pins.bracket, census=new_census))
        payload = branch_payload()
        payload[BRACKET]["census"]["roles"][0]["actor"]["cgroup_id"] = 1099
        self.rejects(payload, "SCOPE", pins=pins)

    def test_probe_fd_backings_exclude_held_and_monitor_descriptors(self):
        for inode, role in ((1022, "hold"), (1023, PTY_SLAVE), (1025, "pty_master"), (1026, "net")):
            with self.subTest(role=role):
                pins, payload = self.probe_output_backing(inode)
                self.rejects(payload, "FD", pins=pins)

    def test_probe_fd_backings_accept_benign_pinned_aliases(self):
        for inode, role in ((1028, "null"), (1024, "observer_evidence")):
            with self.subTest(role=role):
                pins, payload = self.probe_output_backing(inode)
                self.assertEqual(m.check_control(pins, encode(payload)).loss_refusal, "MONITOR_LOSS")

    def probe_output_backing(self, inode):
        # Derive neither side from the other: a matching pin must still be safe.
        stdin, stdout, stderr = self.pins.bracket.probe_fds
        pins = replace(self.pins, bracket=replace(
            self.pins.bracket, probe_fds=(stdin, stdout, replace(stderr, backing=backing(inode))),
        ))
        payload = branch_payload()
        for attempt in payload[BRACKET]["attempts"]:
            attempt["fds"][2]["backing"] = {"dev": 72, "ino": inode}
        return pins, payload

    def test_independent_group_identity_and_attachment_pins(self):
        pins = replace(self.pins, loss=replace(self.pins.loss, packet_attachment=self.pins.bracket.packet_attachment))
        self.rejects(branch_payload(), "PINS", pins=pins)
        pins = replace(self.pins, loss=replace(self.pins.loss, generation=self.pins.bracket.generation))
        self.rejects(branch_payload(), "PINS", pins=pins)

        for attributes in ({"pid": 1001, "start_ticks": 1}, {"pidfd_ref": token(1051)}):
            with self.subTest(attributes=attributes):
                roles = self.pins.loss.census.roles
                actor = replace(roles[1].actor, **attributes)
                roles = (roles[0], replace(roles[1], actor=actor), *roles[2:])
                census = replace(self.pins.loss.census, roles=roles)
                pins = replace(self.pins, loss=replace(self.pins.loss, census=census))
                payload = branch_payload()
                payload[LOSS]["census"] = asdict(census)
                self.rejects(payload, "SCOPE", pins=pins)

    def test_bracket_placement_and_probe_qualification(self):
        a = (BRACKET, "attempts", 0)
        p = (BRACKET, PACKET_RECORDS, 0)
        d = (BRACKET, DESTINATION_RECORDS, 0)
        self.changes((
            ((*a, "actor", "exe_sha256"), CONFIG, "SCOPE"),
            ((*a, "actor", "label"), "wrong_scope", "SCOPE"),
            ((*a, "actor", "ns", "time", "ino"), 987, "SCOPE"),
            ((*a, "actor", "no_new_privs"), False, "CENSUS"),
            ((*a, "fds", 0, "kind"), "net", "FD"),
            ((*a, "tty"), asdict(m.Tty("slave", token(987), 1, 1)), "TTY"),
            ((*a, "launched"), asdict(at(23)), "ORDER"),
            ((*a, "launched"), asdict(at(40, 1_000_001)), "ORDER"),
            ((*a, "exit", "descendant_count"), 1, "CLEANUP"),
            ((*a, "exit", "holder_only"), False, "CLEANUP"),
            ((*a, "exit", "live_tasks"), 1, "CLEANUP"),
            ((BRACKET, "route_states", 1, "at"), asdict(at(112)), "ORDER"),
            ((BRACKET, "route_states", 1, "routes", 1, "ifindex"), 1, "ROUTE"),
            ((BRACKET, "route_states", 1, "routes", 0, "prefix"), LOOPBACK, "ROUTE"),
            ((BRACKET, "route_states", 1, "routes", 0, "metric"), 4, "ROUTE"),
            ((*d, "tuple", "dst_port"), 46010, "ACCOUNTING"),
            ((*p, "tuple", "src_port"), 999, "ACCOUNTING"),
            ((*d, "at"), asdict(m.Interval(DAY_NS - 1, DAY_NS)), "ORDER"),
        ))

    def test_ordered_routes_with_independent_bad_pins(self):
        a, b, c = self.pins.bracket.routes
        for replacement in (
            ((replace(a[0], prefix=LOOPBACK), a[1]), b, c),
            ((replace(a[0], ifindex=4), a[1]), b, c),
            (a, b, (c[0], replace(c[1], metric=1))),
            (a, (b[0], b[1], replace(b[1], metric=8), b[2]), c),
            (a, (b[1], b[0], b[2]), c),
        ):
            with self.subTest(replacement=replacement):
                pins = replace(self.pins, bracket=replace(self.pins.bracket, routes=replacement))
                payload = branch_payload()
                for snapshot, rows in zip(payload[BRACKET]["route_states"], replacement, strict=True):
                    snapshot["routes"] = [asdict(row) for row in rows]
                self.rejects(payload, "ROUTE", pins=pins)

    def test_packet_and_destination_accounting_mutations(self):
        a = (BRACKET, "attempts", 0)
        p = (BRACKET, PACKET_RECORDS, 0)
        d = (BRACKET, DESTINATION_RECORDS, 0)
        self.changes((
            ((*a, "packet_refs"), [1, 1], "ACCOUNTING"),
            ((*a, "destination_refs"), [1, 3, 2], "ACCOUNTING"),
            ((*a, "packet_refs"), [1], "ACCOUNTING"),
            ((*p, "kind"), "rst_ack", "ACCOUNTING"),
            ((*p, "kind"), "other", "FORMAT"),
            ((*p, "ifindex"), 2, "ACCOUNTING"),
            ((*p, "seq"), 5, "ACCOUNTING"),
            ((*p, "net", "ino"), 791, "SCOPE"),
            ((*p, "attachment"), token(791), "SCOPE"),
            ((*d, "cgroup_id"), 791, "SCOPE"),
            ((*d, "actor", "start_ticks"), 791, "SCOPE"),
            ((*d, "cookie"), 791, "ACCOUNTING"),
            ((*d, "kind"), "unexpected", "FORMAT"),
            ((BRACKET, "collector", "packet_count"), 5, "ACCOUNTING"),
            ((BRACKET, "collector", "destination_count"), 4, "ACCOUNTING"),
            ((BRACKET, PACKET_RECORDS), [asdict(observation_template(1000, 0).packet_records[0])] * 17, "FORMAT"),
        ))

    def test_reused_cookie_even_with_complete_joins(self):
        payload = branch_payload()
        for event in payload[BRACKET][DESTINATION_RECORDS][5:]:
            event["cookie"] = 1000
        self.rejects(payload, "ACCOUNTING")

    def test_extra_observations_even_with_every_expected_event_still_present(self):
        for list_key, ref_key, count_key, placements in (
            (PACKET_RECORDS, "packet_refs", "packet_count", ((0, 31), (1, 73), (2, 195), (4, 425))),
            (DESTINATION_RECORDS, "destination_refs", "destination_count", ((0, 31), (1, 56), (3, 155), (8, 425))),
        ):
            for position, offset in placements:
                with self.subTest(list_key=list_key, position=position):
                    payload = json.loads(encode(branch_payload()))
                    bracket = payload[BRACKET]
                    records = bracket[list_key]
                    records.insert(position, {**records[0], "at": asdict(at(offset))})
                    for sequence, record in enumerate(records, 1):
                        record["seq"] = sequence
                    for attempt in bracket["attempts"]:
                        attempt[ref_key] = [ref + (ref > position) for ref in attempt[ref_key]]
                    bracket["collector"][count_key] = len(records)
                    self.rejects(payload, "ACCOUNTING")

    def test_exact_event_lifetime_boundaries_even_with_valid_monitors_and_refs(self):
        for kind in (PACKET_RECORDS, DESTINATION_RECORDS):
            for event_offset, width in ((31, 3), (39, 2), (42, 1), (108, 2), (109, 2), (116, 3)):
                with self.subTest(kind=kind, event_offset=event_offset):
                    payload = branch_payload()
                    records = payload[BRACKET][kind]
                    if event_offset >= 108:
                        # Move the last A event to retain attachment capture order.
                        index = 1 if kind == PACKET_RECORDS else 2
                    else:
                        index = 0
                    records[index]["at"] = asdict(at(event_offset, width))
                    self.rejects(payload, "ORDER")

    def test_loss_challenge_rejects_additional_faults(self):
        self.changes((
            ((BRACKET, "collector", "packet_lost"), 1, "MONITOR_LOSS"),
            ((LOSS, "collector", "packet_lost"), 0, "LOSS_CHALLENGE"),
            ((LOSS, "collector", "packet_lost"), 2, "LOSS_CHALLENGE"),
            ((LOSS, "collector", "destination_lost"), 1, "LOSS_CHALLENGE"),
            ((LOSS, "collector", "continuous"), False, "MONITOR_HEALTH"),
            ((LOSS, "collector", "truncated"), True, "MONITOR_HEALTH"),
            ((LOSS, "collector", "packet_count"), 1, "ACCOUNTING"),
            ((LOSS, "final", "probe_tasks"), 1, "CLEANUP"),
            ((LOSS, "final", "fd_owners"), 1, "CLEANUP"),
            ((LOSS, "final", "mounts"), 1, "CLEANUP"),
            ((LOSS, "final", "scratch"), 1, "CLEANUP"),
            ((LOSS, "final", "stopped"), False, "CLEANUP"),
            ((LOSS, "final", "at"), asdict(at(443)), "ORDER"),
            ((LOSS, "refusal"), "MONITOR_LOSS", "KEYS"),
        ))

    def test_loss_challenge_with_extra_well_shaped_observation(self):
        payload = branch_payload()
        loss = payload[LOSS]
        record = dict(payload[BRACKET][PACKET_RECORDS][0])
        record.update({"attachment": token(2059), "net": asdict(backing(2013))})
        loss[PACKET_RECORDS] = (record,)
        loss["collector"]["packet_count"] = 1
        self.rejects(payload, "ACCOUNTING")


OMIT = object()


if __name__ == "__main__":
    unittest.main()
