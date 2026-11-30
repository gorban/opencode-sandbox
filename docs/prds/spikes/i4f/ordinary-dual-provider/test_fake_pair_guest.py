"""Offline held-stage checks using owned inert scratch files and synthetic records."""

from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import UUID

import fake_pair_guest as guest
from fake_pair_probe import CATALOG, CaptureInconclusive, GenerationPins, GuardPin, RunPins, StockIdentity
from fake_pair_probe import capture_config, discovery_config
from split_preflight import FileIdentity
from submit_witness import ClockScope


def identity(path):
    item = path.stat()
    return FileIdentity(item.st_dev, item.st_ino, item.st_mode, item.st_nlink, item.st_size,
                        item.st_mtime_ns, item.st_ctime_ns)


def digest(value):
    return sha256(value).hexdigest()


def generations():
    def pins(epoch, resources):
        stock = StockIdentity(100 + epoch, 200 + epoch, epoch,
                              ClockScope(UUID(int=epoch), UUID(int=42), "clock-namespace"),
                              f"pty-{epoch}", f"network-{epoch}")
        guards = (GuardPin("lifecycle", f"lifecycle-inode-{epoch}", f"lifecycle-actor-{epoch}"),
                  GuardPin("worktree", f"worktree-inode-{epoch}", f"worktree-actor-{epoch}"))
        return GenerationPins(stock, tuple(digest(f"resource-{epoch}-{n}".encode()) for n in range(resources)),
                              digest(f"custody-{epoch}".encode()), guards, f"observer-{epoch}",
                              digest(f"worker-{epoch}".encode()),
                              digest(f"relay-{epoch}".encode()) if resources == 3 else None)
    return RunPins(pins(1, 2), pins(2, 3))


def actors(generation, prepared):
    stock = generation.stock
    lifecycle, worktree = generation.guards
    pairs = {
        "operator": (("display_in", "display", "read"), ("input_out", "input", "write")),
        "owner": (("display_out", "display", "write"), ("input_in", "input", "read"),
                  ("pty_master", stock.terminal, "master"), ("lifecycle_out", "lifecycle-ctl", "write"),
                  ("worktree_out", "worktree-ctl", "write"), ("lifecycle_pidfd", lifecycle.holder, "pidfd"),
                  ("worktree_pidfd", worktree.holder, "pidfd"), ("receipts", "receipt-file", "write")),
        "stock": (("pty_slave", stock.terminal, "slave"),),
        "lifecycle_guard": (("control", "lifecycle-ctl", "read"), ("lock", lifecycle.inode, "lock")),
        "worktree_guard": (("control", "worktree-ctl", "read"), ("lock", worktree.inode, "lock")),
        "trace": (("trace_out", "trace-file", "write"),),
        "packet": (("packet_out", "packet-file", "write"),),
    }
    identities = {"stock": generation.worker_incarnation, "lifecycle_guard": lifecycle.holder,
                  "worktree_guard": worktree.holder}
    if prepared:
        pairs["relay"] = (("listener", "worker-listener", "listener"), ("handoff_relay", "handoff", "duplex"))
        pairs["capture"] = (("handoff_capture", "handoff", "duplex"),
                            ("capture_scratch", "capture-files", "directory"))
        identities["relay"] = generation.relay_incarnation
    result = []
    for index, (role, endpoints) in enumerate(pairs.items()):
        pid, start = (stock.pid, stock.start) if role == "stock" else (1000 + index, 2000 + index)
        ns = stock.namespace if role in ("stock", "relay") else "controller-network"
        result.append(guest.Process(
            role, identities.get(role, f"{role}-actor"), pid, start, f"pidns-{role}", f"mntns-{role}", ns,
            tuple(guest.Endpoint(name, f"{role}-{name}", channel, access) for name, channel, access in endpoints),
        ))
    return tuple(result)


def inputs(directory, phase):
    prepared = phase == "prepared"
    route = CATALOG[1] if prepared else None
    config = capture_config(route) if prepared else discovery_config()[0]
    staged = {
        "source.tar": b"synthetic source archive",
        "image.tar": b"synthetic image archive",
        "config.json": config,
        "stock/opencode": b"synthetic stock bytes",
        "stock/lib/ld-linux-x86-64.so.2": b"synthetic loader bytes",
        "stock/lib/libc.so.6": b"synthetic libc bytes",
    }
    (directory / "stock/lib").mkdir(parents=True)
    (directory / "state").mkdir()
    artifacts = []
    for name, data in staged.items():
        path = directory / name
        path.write_bytes(data)
        artifacts.append(guest.ArtifactPin(name, digest(data), identity(path)))
    run = generations()
    generation = run.prepared if prepared else run.discovery
    closure = guest.GlibcClosure("glibc-x86_64", "/lib64/ld-linux-x86-64.so.2", ("libc.so.6",))
    processes = actors(generation, prepared)
    barriers = tuple(
        guest.BarrierPin(person.role, person.identity, person.pid, person.start,
                         generation.stock.scope, generation.stock.epoch, f"{person.role}-gate")
        for person in processes if person.role in ("stock", "relay")
    )
    image = "sha256:" + digest(b"synthetic image ID")
    expected = guest.HeldPins("ordinary", phase, run, route, identity(directory), tuple(artifacts),
                              image, closure, processes, barriers)
    listeners = (guest.Listener("relay", "relay-listener", generation.stock.namespace, "127.0.0.1", 8401),
                 ) if prepared else ()
    observed = guest.HeldObservation(
        "ordinary", phase, deepcopy(generation), image, deepcopy(closure), deepcopy(processes),
        tuple(guest.HeldGuard(deepcopy(pin), True) for pin in generation.guards),
        tuple(guest.HeldBarrier(deepcopy(pin), True) for pin in barriers), (), listeners, (),
        guest.ObserverReadback(generation.observer, "trace-trace_out", "packet-packet_out", True, 0, False, ()),
    )
    return expected, observed


class HeldInspectionTests(unittest.TestCase):
    def stage(self, phase="prepared"):
        path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        pins, observed = inputs(path, phase)
        fd = os.open(path, os.O_DIRECTORY | os.O_PATH | os.O_CLOEXEC)
        self.addCleanup(os.close, fd)
        return path, fd, pins, observed

    def refused(self, fd, pins, observed, reason):
        with self.assertRaisesRegex(CaptureInconclusive, reason):
            guest.inspect_held(fd, pins, observed)

    def test_both_fresh_held_stages(self):
        for phase, epoch in (("discovery", 1), ("prepared", 2)):
            with self.subTest(phase=phase):
                path, fd, pins, observed = self.stage(phase)
                result = guest.inspect_held(fd, pins, observed)
                self.assertEqual((result.phase, result.epoch), (phase, epoch))
                self.assertEqual(result.config_sha256, digest((path / "config.json").read_bytes()))
                self.assertEqual(result.image_sha256, digest((path / "image.tar").read_bytes()))
                self.assertEqual((result.image_id, result.custody_sha256),
                                 (observed.image_id, observed.generation.custody_sha256))

    def test_stale_case_epoch_and_shared_generation_refused(self):
        _, fd, pins, observed = self.stage()
        self.refused(fd, pins, replace(observed, case="collision"), "Stale held case")
        self.refused(fd, pins, replace(observed, phase="discovery"), "Stale held case")
        stale = replace(observed.generation, stock=replace(observed.generation.stock, epoch=1))
        self.refused(fd, pins, replace(observed, generation=stale), "Held generation")
        shared = replace(pins.generations.prepared, custody_sha256=pins.generations.discovery.custody_sha256)
        self.refused(fd, replace(pins, generations=replace(pins.generations, prepared=shared)),
                     replace(observed, generation=shared), "not fresh")

    def test_guard_must_be_held_and_belong_to_exact_helper(self):
        _, fd, pins, observed = self.stage()
        first, second = observed.guards
        self.refused(fd, pins, replace(observed, guards=(replace(first, held=False), second)), "Held guards")
        self.refused(fd, pins, replace(observed, guards=(first, first)), "Held guards")
        actors_by_role = tuple(replace(role, identity="other-helper") if role.role == "lifecycle_guard" else role
                               for role in observed.processes)
        self.refused(fd, replace(pins, processes=actors_by_role),
                     replace(observed, processes=actors_by_role), "Guard holder")

    def test_missing_shared_and_wrongly_paired_roles_or_fds_refused(self):
        _, fd, pins, observed = self.stage()
        roles = observed.processes
        self.refused(fd, pins, replace(observed, processes=roles[:-1]), "Incomplete held roles")
        self.refused(fd, pins, replace(observed, processes=(replace(roles[0], identity=roles[1].identity),
                                                         *roles[1:])), "Shared held identity")
        wrong_channel = replace(roles[0].endpoints[0], channel="not-display")
        bad = (replace(roles[0], endpoints=(wrong_channel, roles[0].endpoints[1])), *roles[1:])
        self.refused(fd, replace(pins, processes=bad), replace(observed, processes=bad), "endpoint pairing")
        inherited_fd = replace(roles[0].endpoints[0], identity=roles[1].endpoints[0].identity)
        shared = (replace(roles[0], endpoints=(inherited_fd, roles[0].endpoints[1])), *roles[1:])
        self.refused(fd, pins, replace(observed, processes=shared), "Shared held identity")
        wrong_access = replace(roles[0].endpoints[0], access="write")
        bad = (replace(roles[0], endpoints=(wrong_access, roles[0].endpoints[1])), *roles[1:])
        self.refused(fd, pins, replace(observed, processes=bad), "Invalid held endpoint")

    def test_sensitive_roles_cannot_share_even_with_matching_pins_and_observations(self):
        _, fd, pins, observed = self.stage()
        roles = {person.role: person for person in observed.processes}
        for role, other in (("relay", "owner"), ("capture", "owner"), ("capture", "relay")):
            for field in ("mount_namespace", "pid_namespace"):
                with self.subTest(role=role, other=other, field=field):
                    aliased = replace(roles[role], **{field: getattr(roles[other], field)})
                    records = tuple(aliased if person.role == role else person for person in observed.processes)
                    self.refused(fd, replace(pins, processes=records), replace(observed, processes=records),
                                 "shared sensitive namespace")

    def test_explicitly_pinned_controller_namespace_sharing_is_allowed(self):
        _, fd, pins, observed = self.stage()
        owner = next(person for person in observed.processes if person.role == "owner")
        records = tuple(replace(person, mount_namespace=owner.mount_namespace, pid_namespace=owner.pid_namespace)
                        if person.role == "operator" else person for person in observed.processes)
        snapshot = guest.inspect_held(fd, replace(pins, processes=records), replace(observed, processes=records))
        self.assertEqual(snapshot.phase, "prepared")

    def test_held_guards_do_not_substitute_for_execution_barriers(self):
        _, fd, pins, observed = self.stage()
        stock, relay = observed.barriers
        for barriers in ((), (stock,), (stock, replace(relay, blocked=False)),
                         (replace(stock, blocked=1), relay)):
            with self.subTest(barriers=barriers):
                self.refused(fd, pins, replace(observed, barriers=barriers), "held execution barrier observation")

    def test_barriers_bind_the_exact_role_process_epoch_and_gate(self):
        _, fd, pins, observed = self.stage()
        stock, relay = observed.barriers
        for change in ({"role": "relay"}, {"process": "other-process"}, {"pid": stock.pin.pid + 1},
                       {"start": stock.pin.start + 1}, {"scope": replace(stock.pin.scope, generation=UUID(int=99))},
                       {"scope": replace(stock.pin.scope, boot_id=UUID(int=99))}, {"epoch": 1},
                       {"gate": "substituted-gate"}):
            with self.subTest(change=change):
                changed = replace(stock, pin=replace(stock.pin, **change))
                self.refused(fd, pins, replace(observed, barriers=(changed, relay)), "barrier")
        shared = replace(relay.pin, gate=stock.pin.gate)
        self.refused(fd, replace(pins, barriers=(stock.pin, shared)),
                     replace(observed, barriers=(stock, replace(relay, pin=shared))), "Shared execution barrier")

    def test_observer_output_missing_swapped_or_lost_refused(self):
        _, fd, pins, observed = self.stage()
        observer = observed.observer
        for changes in ({"trace": observer.packet}, {"identity": "other-observer"}, {"ready": False},
                        {"lost": True}, {"lost": 1}, {"truncated": True}, {"foreign_writer_paths": ("other",)}):
            with self.subTest(changes=changes):
                self.refused(fd, pins, replace(observed, observer=replace(observer, **changes)), "Observer")

    def test_peer_path_listener_and_nonempty_stock_state_refused(self):
        _, fd, pins, observed = self.stage()
        self.refused(fd, pins, replace(observed, peer_paths=("unexpected",)), "Peer path")
        self.refused(fd, pins, replace(observed, stock_entries=("session",)), "Stock state")
        listener = replace(observed.listeners[0], address="0.0.0.0")
        self.refused(fd, pins, replace(observed, listeners=(listener,)), "Wrong capture listener")
        _, discovery_fd, discovery_pins, discovery = self.stage("discovery")
        self.refused(discovery_fd, discovery_pins, replace(discovery, listeners=observed.listeners),
                     "Discovery has a listener")

    def test_actual_unreported_stage_extra_or_nonempty_state_refused(self):
        path, fd, pins, observed = self.stage()
        (path / "state/session").touch()
        self.refused(fd, pins, observed, "Unexpected staged inventory")
        (path / "state/session").unlink()
        (path / "stock/lib/libunexpected.so").touch()
        self.refused(fd, pins, observed, "Unexpected staged inventory")

    def test_same_bytes_on_different_inode_or_digest_mismatch_refused(self):
        path, fd, pins, observed = self.stage()
        file = path / "stock/opencode"
        replacement = path / "stock/replacement"
        replacement.write_bytes(file.read_bytes())
        replacement.replace(file)
        self.refused(fd, pins, observed, "artifact identity")
        _, fd, pins, observed = self.stage()
        bad = replace(pins.artifacts[0], sha256=digest(b"wrong source"))
        self.refused(fd, replace(pins, artifacts=(bad, *pins.artifacts[1:])), observed, "artifact digest")

    def test_same_bytes_replacement_after_verified_read_refused(self):
        path, fd, pins, observed = self.stage()
        file = path / "stock/opencode"
        real_readable = guest._readable

        @contextmanager
        def replace_after_read(directory, name):
            entered = False
            try:
                with real_readable(directory, name) as held:
                    entered = True
                    yield held
            finally:
                if entered and name == "stock/opencode":
                    replacement = path / "stock/replacement"
                    replacement.write_bytes(file.read_bytes())
                    replacement.replace(file)

        with patch.object(guest, "_readable", replace_after_read):
            self.refused(fd, pins, observed, "path changed")
        previous_inode = file.stat().st_ino
        with self.assertRaises(RuntimeError), replace_after_read(fd, "stock/opencode"):
            raise RuntimeError("synthetic read failed")
        self.assertNotEqual(file.stat().st_ino, previous_inode)

    def test_missing_or_duplicate_artifact_pins_refused(self):
        _, fd, pins, observed = self.stage()
        self.refused(fd, replace(pins, artifacts=pins.artifacts[:-1]), observed, "Incomplete held artifacts")
        duplicate = (pins.artifacts[0], *pins.artifacts[:-1])
        self.refused(fd, replace(pins, artifacts=duplicate), observed, "Invalid artifact pin")

    def test_wrong_config_wrong_loader_and_image_id_refused(self):
        path, fd, pins, observed = self.stage()
        self.refused(fd, pins, replace(observed, image_id="sha256:" + digest(b"wrong")), "Image or closure")
        self.refused(fd, pins, replace(observed, closure=replace(observed.closure, loader="/wrong")),
                     "Wrong stock loader")
        config = path / "config.json"
        config.write_bytes(discovery_config()[0])
        actual = guest.ArtifactPin("config.json", digest(config.read_bytes()), identity(config))
        with_wrong_config = tuple(actual if item.path == actual.path else item for item in pins.artifacts)
        self.refused(fd, replace(pins, artifacts=with_wrong_config), observed, "Wrong phase configuration")


if __name__ == "__main__":
    unittest.main()
