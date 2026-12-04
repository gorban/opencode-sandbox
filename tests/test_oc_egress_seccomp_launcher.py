"""Unit tests for oc_egress.seccomp and oc_egress.launcher."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from oc_egress.launcher import (
    RELAY_CTRL_MOUNT_TARGET,
    RELAY_EGRESS_MOUNT_TARGET,
    RELAY_NETWORK_ARG,
    RELAY_NONCE_MOUNT_TARGET,
    SANDBOX_NETWORK_ARG,
    EgressLaunchState,
    RelayContainerSpec,
    SandboxContainerSpec,
    SandboxMount,
    allocate_mcs_pair,
    build_image_podman_args,
    build_relay_podman_args,
    build_sandbox_podman_args,
    remove_containers_by_id,
    validate_container_id,
    validate_mcs_level,
    write_launch_nonce,
)
from oc_egress.seccomp import (
    AF_INET,
    AF_INET6,
    AF_NETLINK,
    AF_UNIX,
    DENIED_EPERM_SYSCALLS,
    NETLINK_ROUTE,
    STRIPPED_SYSCALLS,
    build_socket_family_seccomp,
    load_base_seccomp,
    write_seccomp_profile,
)


class SeccompProfileTests(unittest.TestCase):
    def _sample_base(self) -> dict[str, object]:
        return {
            "defaultAction": "SCMP_ACT_ERRNO",
            "syscalls": [
                {
                    "names": [
                        "read",
                        "write",
                        "socket",
                        "socketpair",
                        "socketcall",
                        "keyctl",
                        "add_key",
                        "request_key",
                        "io_uring_setup",
                    ],
                    "action": "SCMP_ACT_ALLOW",
                },
                {"names": ["socket", "keyctl"], "action": "SCMP_ACT_ERRNO"},
            ],
        }

    def test_build_socket_family_seccomp_rules(self) -> None:
        derived = build_socket_family_seccomp(self._sample_base())
        self.assertEqual(derived["defaultAction"], "SCMP_ACT_ERRNO")
        rules = derived["syscalls"]
        # First 3 rules: socket + socketpair for AF_UNIX, AF_INET, AF_INET6 with exact 64-bit SCMP_CMP_EQ
        for idx, family in enumerate((AF_UNIX, AF_INET, AF_INET6)):
            self.assertEqual(rules[idx]["names"], ["socket", "socketpair"])
            self.assertEqual(rules[idx]["action"], "SCMP_ACT_ALLOW")
            self.assertEqual(rules[idx]["args"], [{"index": 0, "value": family, "op": "SCMP_CMP_EQ"}])
        # 4th rule: socket ONLY for AF_NETLINK + NETLINK_ROUTE (blocks NETLINK_AUDIT=9 and (1<<32)|9)
        self.assertEqual(rules[3]["names"], ["socket"])
        self.assertEqual(rules[3]["action"], "SCMP_ACT_ALLOW")
        self.assertEqual(
            rules[3]["args"],
            [
                {"index": 0, "value": AF_NETLINK, "op": "SCMP_CMP_EQ"},
                {"index": 2, "value": NETLINK_ROUTE, "op": "SCMP_CMP_EQ"},
            ],
        )
        # 5th rule: explicit EPERM deny for io_uring_* and keyring syscalls
        self.assertEqual(rules[4]["names"], list(DENIED_EPERM_SYSCALLS))
        self.assertEqual(rules[4]["action"], "SCMP_ACT_ERRNO")
        self.assertEqual(rules[4]["errnoRet"], 1)
        # Stripped socket AND denied EPERM syscalls never reappear in inherited base rules!
        for inherited in rules[5:]:
            for forbidden in STRIPPED_SYSCALLS | frozenset(DENIED_EPERM_SYSCALLS):
                self.assertNotIn(forbidden, inherited["names"])
        self.assertEqual(len(rules), 6)
        self.assertEqual(rules[5]["names"], ["read", "write"])

    def test_build_socket_family_seccomp_validation_errors(self) -> None:
        with self.assertRaises(ValueError):
            build_socket_family_seccomp("bad")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            build_socket_family_seccomp({"defaultAction": "SCMP_ACT_ALLOW", "syscalls": []})
        with self.assertRaises(ValueError):
            build_socket_family_seccomp({"defaultAction": "SCMP_ACT_ERRNO", "syscalls": "bad"})
        with self.assertRaises(ValueError):
            build_socket_family_seccomp({"defaultAction": "SCMP_ACT_ERRNO", "syscalls": ["bad"]})
        with self.assertRaises(ValueError):
            build_socket_family_seccomp({"defaultAction": "SCMP_ACT_ERRNO", "syscalls": [{"action": "SCMP_ACT_ALLOW"}]})

    def test_load_and_write_seccomp_profile_and_traps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base_file = root / "base.json"
            base_file.write_text(json.dumps(self._sample_base()), encoding="utf-8")
            dest = root / "out.json"
            written = write_seccomp_profile(dest, base_path=base_file)
            self.assertEqual(written, dest)
            self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)
            loaded = json.loads(dest.read_text(encoding="utf-8"))
            self.assertEqual(loaded["defaultAction"], "SCMP_ACT_ERRNO")

            # Symlink rejected via O_NOFOLLOW
            link = root / "link.json"
            link.symlink_to(base_file)
            with self.assertRaises(OSError):
                load_base_seccomp(link)

            # Non-regular file (directory / FIFO) rejected
            subdir = root / "adir"
            subdir.mkdir()
            with self.assertRaises(ValueError):
                load_base_seccomp(subdir)

            # Non-dict JSON rejected
            arr_file = root / "arr.json"
            arr_file.write_text("[]", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_base_seccomp(arr_file)

            # Oversized base rejected via stat check and streaming read check
            big = root / "big.json"
            big.write_bytes(b"{}" + b" " * 100)
            with patch("oc_egress.seccomp.MAX_BASE_SECCOMP_BYTES", 10), self.assertRaises(ValueError):
                load_base_seccomp(big)

            fake_stat = MagicMock(st_mode=stat.S_IFREG | 0o644, st_size=0)
            with (
                patch("oc_egress.seccomp.os.fstat", return_value=fake_stat),
                patch("oc_egress.seccomp.MAX_BASE_SECCOMP_BYTES", 10),
                self.assertRaises(ValueError),
            ):
                load_base_seccomp(big)

            # Write failure cleans up temp file
            with patch("oc_egress.seccomp.os.write", side_effect=OSError("disk full")), self.assertRaises(OSError):
                write_seccomp_profile(root / "fail.json", base_path=base_file)
            self.assertFalse(any(p.name.startswith(".fail.json.tmp") for p in root.iterdir()))


class LauncherTests(unittest.TestCase):
    def test_mcs_validation_and_allocation(self) -> None:
        self.assertEqual(validate_mcs_level("s0:c200,c10"), "s0:c10,c200")
        self.assertEqual(allocate_mcs_pair(5, 42), "s0:c5,c42")
        auto = allocate_mcs_pair()
        self.assertEqual(validate_mcs_level(auto), auto)
        # Cover second >= first branch deterministically
        with patch("oc_egress.launcher.secrets.randbelow", side_effect=[10, 10]):
            self.assertEqual(allocate_mcs_pair(), "s0:c10,c11")
        with patch("oc_egress.launcher.secrets.randbelow", side_effect=[10, 3]):
            self.assertEqual(allocate_mcs_pair(), "s0:c3,c10")

        for bad in ("s0:c1,c1", "s0:c0,c1024", "invalid", "s0:c1"):
            with self.assertRaises(ValueError):
                validate_mcs_level(bad)
        with self.assertRaises(ValueError):
            allocate_mcs_pair(c1=5)
        with self.assertRaises(ValueError):
            allocate_mcs_pair(c2=5)

    def test_write_launch_nonce_permissions_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            nonce_dir = Path(tmp) / "nonce"
            nonce = write_launch_nonce(nonce_dir)
            self.assertEqual(len(nonce), 64)
            int(nonce, 16)
            self.assertEqual(stat.S_IMODE(nonce_dir.stat().st_mode), 0o700)
            nonce_file = nonce_dir / "control.nonce"
            self.assertEqual(stat.S_IMODE(nonce_file.stat().st_mode), 0o400)
            self.assertEqual(nonce_file.read_text(encoding="ascii").strip(), nonce)

            for bad_name in ("", "..", "a/b"):
                with self.assertRaises(ValueError):
                    write_launch_nonce(nonce_dir, filename=bad_name)

            with patch("oc_egress.launcher.os.write", side_effect=OSError("io")), self.assertRaises(OSError):
                write_launch_nonce(Path(tmp) / "nonce_fail")

            # Owner uid mismatch on nonce_dir rejected without following symlinks
            fake_st = MagicMock(st_uid=os.getuid() + 9999)
            with patch("oc_egress.launcher.os.fstat", return_value=fake_st), self.assertRaises(PermissionError):
                write_launch_nonce(nonce_dir)

    def test_relay_sandbox_and_build_podman_args(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oc-eg-") as tmp:
            root = Path(tmp)
            seccomp = root / "seccomp.json"
            seccomp.write_text("{}", encoding="ascii")
            egress = root / "egress"
            ctrl = root / "ctrl"
            nonce = root / "nonce"
            work = root / "work"
            extra_secret = root / "extra_secret"
            for d in (egress, ctrl, nonce, work, extra_secret):
                d.mkdir()
            work_resolved = os.path.realpath(os.fspath(work))
            launch = EgressLaunchState(
                mcs_level="s0:c20,c10",
                seccomp_profile=seccomp,
                egress_dir=egress,
                ctrl_dir=ctrl,
                nonce_dir=nonce,
            )
            self.assertEqual(launch.mcs_level, "s0:c10,c20")

            # EgressLaunchState rejects root, duplicate, overlapping dirs, or overlapping seccomp_profile
            with self.assertRaises(ValueError):
                EgressLaunchState("s0:c1,c2", Path("rel/seccomp.json"), egress, ctrl, nonce)
            with self.assertRaises(ValueError):
                EgressLaunchState("s0:c1,c2", seccomp, Path("/"), ctrl, nonce)
            with self.assertRaises(ValueError):
                EgressLaunchState("s0:c1,c2", seccomp, egress, egress, nonce)
            with self.assertRaises(ValueError):
                EgressLaunchState("s0:c1,c2", seccomp, egress, egress / "nested", nonce)
            with self.assertRaises(ValueError):
                EgressLaunchState("s0:c1,c2", egress / "seccomp.json", egress, ctrl, nonce)

            relay_args = build_relay_podman_args(
                RelayContainerSpec(
                    name="oc-egress-relay-1",
                    image="registry.example/relay:latest",
                    launch=launch,
                    command=("python3", "-m", "oc_egress.relay"),
                )
            )
            self.assertIn("--read-only", relay_args)
            self.assertIn("--cap-drop=ALL", relay_args)
            self.assertIn("--security-opt=no-new-privileges", relay_args)
            self.assertIn("--security-opt=label=level:s0:c10,c20", relay_args)
            self.assertIn(RELAY_NETWORK_ARG, relay_args)
            self.assertIn(f"{egress}:{RELAY_EGRESS_MOUNT_TARGET}:rw,Z", relay_args)
            self.assertIn(f"{ctrl}:{RELAY_CTRL_MOUNT_TARGET}:rw,Z", relay_args)
            self.assertIn(f"{nonce}:{RELAY_NONCE_MOUNT_TARGET}:ro,Z", relay_args)

            sandbox_args = build_sandbox_podman_args(
                SandboxContainerSpec(
                    name="oc-box-1",
                    image="registry.example/box:latest",
                    launch=launch,
                    command=("npm", "ci"),
                    extra_mounts=(SandboxMount(work, Path("/work"), frozenset({"ro", "noexec"})),),
                    env=(("HTTPS_PROXY", "http://127.0.0.1:8080"),),
                )
            )
            self.assertIn(SANDBOX_NETWORK_ARG, sandbox_args)
            self.assertIn(f"{egress}:{RELAY_EGRESS_MOUNT_TARGET}:ro", sandbox_args)
            self.assertIn(f"{work_resolved}:/work:noexec,ro", sandbox_args)
            # Sandbox NEVER mounts :Z on egress, NEVER mounts ctrl or nonce dirs!
            self.assertFalse(any(RELAY_CTRL_MOUNT_TARGET in arg for arg in sandbox_args))
            self.assertFalse(any(RELAY_NONCE_MOUNT_TARGET in arg for arg in sandbox_args))
            self.assertFalse(any(arg.endswith(f"{RELAY_EGRESS_MOUNT_TARGET}:ro,Z") for arg in sandbox_args))
            self.assertIn("HTTPS_PROXY=http://127.0.0.1:8080", sandbox_args)

            build_args = build_image_podman_args(
                sandbox_key="/run/user/1000/netns/netns-abc",
                mcs_level="s0:c10,c20",
                seccomp_profile=seccomp,
                context_dir=Path("/tmp/ctx"),
                containerfile=Path("/tmp/ctx/Containerfile"),
                tag="local/test:1",
                build_args=(("HTTPS_PROXY", "http://127.0.0.1:8080"),),
            )
            self.assertIn("--pull=never", build_args)
            self.assertIn("--network=ns:/run/user/1000/netns/netns-abc", build_args)
            self.assertIn("--build-arg", build_args)

            # Validation failures
            with self.assertRaises(ValueError):
                build_relay_podman_args(RelayContainerSpec("bad/name", "img", launch, ("cmd",)))
            with self.assertRaises(ValueError):
                build_relay_podman_args(RelayContainerSpec("ok", "", launch, ("cmd",)))
            with self.assertRaises(ValueError):
                build_relay_podman_args(RelayContainerSpec("ok", "--privileged", launch, ("cmd",)))
            with self.assertRaises(ValueError):
                build_relay_podman_args(RelayContainerSpec("ok", "img", launch, ()))
            with self.assertRaises(ValueError):
                build_relay_podman_args(RelayContainerSpec("ok", "img", "not-launch", ("cmd",)))  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                build_sandbox_podman_args(SandboxContainerSpec("ok", "", launch, ("cmd",)))
            with self.assertRaises(ValueError):
                build_sandbox_podman_args(SandboxContainerSpec("ok", "img", launch, ()))
            with self.assertRaises(ValueError):
                build_sandbox_podman_args(SandboxContainerSpec("ok", "img", "not-launch", ("cmd",)))  # type: ignore[arg-type]

            # Typed SandboxMount validation rejects non-Path, relative, '..', ':', ',', control chars, bad/conflicting/implicit opts
            with self.assertRaises(ValueError):
                SandboxMount("/work", Path("/work"))  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                SandboxMount(Path("rel"), Path("/work"))
            with self.assertRaises(ValueError):
                SandboxMount(work, Path("/work/../etc"))
            with self.assertRaises(ValueError):
                SandboxMount(work, Path("/work:rw"))
            with self.assertRaises(ValueError):
                SandboxMount(work, Path("/work\n"))
            with self.assertRaises(ValueError):
                SandboxMount(work, Path("/work"), frozenset())
            with self.assertRaises(ValueError):
                SandboxMount(work, Path("/work"), frozenset({"ro", "Z"}))
            with self.assertRaises(ValueError):
                SandboxMount(work, Path("/work"), frozenset({"ro", "rw"}))
            with self.assertRaises(ValueError):
                SandboxMount(work, Path("/work"), frozenset({"noexec"}))

            # Non-SandboxMount entries in extra_mounts rejected
            with self.assertRaises(ValueError):
                build_sandbox_podman_args(
                    SandboxContainerSpec(
                        "ok", "img", launch, ("cmd",), extra_mounts=("/work:/work:ro",)  # type: ignore[arg-type]
                    )
                )

            # Protected destinations (including '/', '//run/egress', ancestor '/run', child '/run/egress/sub', '/etc', '/proc', etc.) rejected
            for bad_dst in (
                Path("/"),
                Path("/run"),
                Path(RELAY_EGRESS_MOUNT_TARGET),
                Path("//run/egress"),
                Path("/run/./egress/relay.sock"),
                Path(RELAY_CTRL_MOUNT_TARGET),
                Path(RELAY_NONCE_MOUNT_TARGET),
                Path("/proc"),
                Path("/sys/fs"),
                Path("/dev"),
                Path("/etc/ssl"),
                Path("/run/secrets"),
            ):
                with self.assertRaises(ValueError):
                    build_sandbox_podman_args(
                        SandboxContainerSpec(
                            "ok",
                            "img",
                            launch,
                            ("cmd",),
                            extra_mounts=(SandboxMount(work, bad_dst),),
                        )
                    )

            # Mandatory launch custody protects egress, ctrl, nonce, seccomp (and symlinks/ancestors) EVEN WHEN protected_sources=()!
            egress_sub = egress / "sub"
            egress_sub.mkdir()
            link_to_ctrl = root / "link_ctrl"
            link_to_ctrl.symlink_to(ctrl)
            link_to_nonce = root / "link_nonce"
            link_to_nonce.symlink_to(nonce)
            link_to_root = root / "link_root"
            link_to_root.symlink_to(Path("/"))
            colon_dir = root / "bad:dir"
            colon_dir.mkdir()
            link_to_colon = root / "link_colon"
            link_to_colon.symlink_to(colon_dir)
            for bad_src in (egress, egress_sub, ctrl, nonce, seccomp, root, link_to_ctrl, link_to_nonce, link_to_root, link_to_colon):
                with self.assertRaises(ValueError):
                    build_sandbox_podman_args(
                        SandboxContainerSpec(
                            "ok",
                            "img",
                            launch,
                            ("cmd",),
                            extra_mounts=(SandboxMount(bad_src, Path("/alt")),),
                        )
                    )

            # Optional protected_sources remains strictly additive on top of mandatory launch exclusions
            with self.assertRaises(ValueError):
                build_sandbox_podman_args(
                    SandboxContainerSpec(
                        "ok",
                        "img",
                        launch,
                        ("cmd",),
                        extra_mounts=(SandboxMount(extra_secret, Path("/alt")),),
                        protected_sources=(extra_secret,),
                    )
                )
            with self.assertRaises(ValueError):
                build_sandbox_podman_args(
                    SandboxContainerSpec(
                        "ok",
                        "img",
                        launch,
                        ("cmd",),
                        extra_mounts=(SandboxMount(work, Path("/alt")),),
                        protected_sources=(Path("/"),),
                    )
                )

            # Untrusted source owner UID rejected (both lstat and resolved target stat)
            with self.assertRaises(PermissionError):
                build_sandbox_podman_args(
                    SandboxContainerSpec(
                        "ok",
                        "img",
                        launch,
                        ("cmd",),
                        extra_mounts=(SandboxMount(work, Path("/alt")),),
                        expected_source_uid=os.getuid() + 9999,
                    )
                )
            with (
                patch("oc_egress.launcher.os.stat", return_value=MagicMock(st_uid=os.getuid() + 9999)),
                self.assertRaises(PermissionError),
            ):
                build_sandbox_podman_args(
                    SandboxContainerSpec(
                        "ok",
                        "img",
                        launch,
                        ("cmd",),
                        extra_mounts=(SandboxMount(work, Path("/alt")),),
                    )
                )

            # CLI option injection via env keys/values or build tag/build_args rejected
            with self.assertRaises(ValueError):
                build_sandbox_podman_args(
                    SandboxContainerSpec("ok", "img", launch, ("cmd",), env=(("-BAD", "1"),))
                )
            with self.assertRaises(ValueError):
                build_sandbox_podman_args(
                    SandboxContainerSpec("ok", "img", launch, ("cmd",), env=(("A=B", "1"),))
                )
            with self.assertRaises(ValueError):
                build_image_podman_args("relative", "s0:c1,c2", seccomp, Path("/tmp/c"), Path("/tmp/f"), "t:1")
            with self.assertRaises(ValueError):
                build_image_podman_args("/run/ns", "s0:c1,c2", seccomp, Path("/tmp/c"), Path("/tmp/f"), "bad tag")
            with self.assertRaises(ValueError):
                build_image_podman_args("/run/ns", "s0:c1,c2", seccomp, Path("/tmp/c"), Path("/tmp/f"), "--flag")

    def test_remove_containers_by_id(self) -> None:
        cid = "a" * 64
        self.assertEqual(validate_container_id(cid), cid)
        with self.assertRaises(ValueError):
            validate_container_id("short-id")
        runner = MagicMock()
        self.assertEqual(remove_containers_by_id([], runner=runner), [])
        runner.assert_not_called()
        removed = remove_containers_by_id([cid], podman_cmd=("podman",), runner=runner)
        self.assertEqual(removed, [cid])
        runner.assert_called_once_with(
            ["podman", "rm", "-f", "--ignore", cid],
            check=True,
            capture_output=True,
            text=True,
        )


class Slice2SeccompAndLauncherTests(unittest.TestCase):
    """Cover Slice 2 dind seccomp profile, distinct router/pod MCS custody, and router/splicer specs."""

    def test_dind_seccomp_profile_adds_only_netlink_netfilter(self) -> None:
        from oc_egress.seccomp import (
            AF_NETLINK,
            NETLINK_NETFILTER,
            NETLINK_ROUTE,
            build_dind_socket_family_seccomp,
            write_dind_seccomp_profile,
        )

        base = {
            "defaultAction": "SCMP_ACT_ERRNO",
            "syscalls": [
                {"names": ["read", "socket", "io_uring_setup", "keyctl"], "action": "SCMP_ACT_ALLOW"},
            ],
        }
        derived = build_dind_socket_family_seccomp(base)
        netlink_rules = [
            r
            for r in derived["syscalls"]
            if r["names"] == ["socket"]
            and r["action"] == "SCMP_ACT_ALLOW"
            and any(a["index"] == 0 and a["value"] == AF_NETLINK for a in r.get("args", []))
        ]
        protos = {a["value"] for r in netlink_rules for a in r["args"] if a["index"] == 2}
        self.assertEqual(protos, {NETLINK_ROUTE, NETLINK_NETFILTER})

        with tempfile.TemporaryDirectory() as td:
            base_path = Path(td) / "base.json"
            base_path.write_text(json.dumps(base), encoding="utf-8")
            dest_path = Path(td) / "seccomp-dind.json"
            written = write_dind_seccomp_profile(dest_path, base_path=base_path)
            self.assertEqual(written, dest_path)
            self.assertEqual(stat.S_IMODE(os.stat(dest_path).st_mode), 0o600)
            parsed = json.loads(dest_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed, derived)

    def test_slice2_launch_state_and_container_arg_builders(self) -> None:
        from oc_egress.launcher import (
            ROUTER_PING_GROUP_RANGE,
            ROUTER_TUN_MOUNT_TARGET,
            SPLICER_NONCE_MOUNT_TARGET,
            SPLICER_SOCK_MOUNT_TARGET,
            Slice2LaunchState,
            Slice2RouterContainerSpec,
            Slice2SplicerContainerSpec,
            build_slice2_router_podman_args,
            build_slice2_splicer_podman_args,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sec = root / "seccomp.json"
            dind_sec = root / "seccomp-dind.json"
            ctrl = root / "ctrl"
            tun = root / "tun"
            nonce = root / "nonce"
            splice = root / "splice"
            splice_nonce = root / "splice-nonce"
            for d in (ctrl, tun, nonce, splice, splice_nonce):
                d.mkdir(mode=0o700)
            sec.write_text("{}", encoding="utf-8")
            dind_sec.write_text("{}", encoding="utf-8")

            # Equal router_mcs and pod_mcs refused
            with self.assertRaises(ValueError):
                Slice2LaunchState(
                    router_mcs="s0:c10,c20",
                    pod_mcs="s0:c20,c10",
                    seccomp_profile=sec,
                    ctrl_dir=ctrl,
                    tun_dir=tun,
                    nonce_dir=nonce,
                    splice_dir=splice,
                    splice_nonce_dir=splice_nonce,
                )

            # Root path refused
            with self.assertRaises(ValueError):
                Slice2LaunchState(
                    router_mcs="s0:c10,c20",
                    pod_mcs="s0:c30,c40",
                    seccomp_profile=sec,
                    ctrl_dir=Path("/"),
                    tun_dir=tun,
                    nonce_dir=nonce,
                    splice_dir=splice,
                    splice_nonce_dir=splice_nonce,
                )

            # Overlapping paths refused
            with self.assertRaises(ValueError):
                Slice2LaunchState(
                    router_mcs="s0:c10,c20",
                    pod_mcs="s0:c30,c40",
                    seccomp_profile=sec,
                    ctrl_dir=ctrl,
                    tun_dir=ctrl / "nested",
                    nonce_dir=nonce,
                    splice_dir=splice,
                    splice_nonce_dir=splice_nonce,
                )

            state_no_dind = Slice2LaunchState(
                router_mcs="s0:c10,c20",
                pod_mcs="s0:c30,c40",
                seccomp_profile=sec,
                ctrl_dir=ctrl,
                tun_dir=tun,
                nonce_dir=nonce,
                splice_dir=splice,
                splice_nonce_dir=splice_nonce,
            )
            self.assertEqual(len(state_no_dind.mandatory_protected_sources()), 6)

            state = Slice2LaunchState(
                router_mcs="s0:c20,c10",
                pod_mcs="s0:c40,c30",
                seccomp_profile=sec,
                dind_seccomp_profile=dind_sec,
                ctrl_dir=ctrl,
                tun_dir=tun,
                nonce_dir=nonce,
                splice_dir=splice,
                splice_nonce_dir=splice_nonce,
            )
            self.assertEqual(state.router_mcs, "s0:c10,c20")
            self.assertEqual(state.pod_mcs, "s0:c30,c40")
            self.assertEqual(len(state.mandatory_protected_sources()), 7)
            self.assertIn(dind_sec, state.mandatory_protected_sources())

            router_argv = build_slice2_router_podman_args(
                Slice2RouterContainerSpec(
                    name="oc-router-1",
                    image="localhost/oc-egress-router:latest",
                    launch=state,
                    command=("/usr/local/bin/oc-egress-router",),
                )
            )
            self.assertIn("--security-opt=label=level:s0:c10,c20", router_argv)
            self.assertIn(f"net.ipv4.ping_group_range={ROUTER_PING_GROUP_RANGE}", router_argv)
            self.assertIn(f"{tun}:{ROUTER_TUN_MOUNT_TARGET}:rw,Z", router_argv)
            self.assertNotIn(f"{splice}:{SPLICER_SOCK_MOUNT_TARGET}:rw,Z", router_argv)

            splicer_argv = build_slice2_splicer_podman_args(
                Slice2SplicerContainerSpec(
                    name="oc-splicer-1",
                    pod_id="pod1234",
                    image="localhost/oc-splicer:latest",
                    launch=state,
                    command=("python3", "-IB", "-m", "oc_egress.loopback_splicer"),
                )
            )
            self.assertIn("--pod", splicer_argv)
            self.assertIn("--security-opt=label=level:s0:c30,c40", splicer_argv)
            self.assertIn(f"{splice}:{SPLICER_SOCK_MOUNT_TARGET}:rw,Z", splicer_argv)
            self.assertIn(f"{splice_nonce}:{SPLICER_NONCE_MOUNT_TARGET}:ro,Z", splicer_argv)
            self.assertNotIn(f"{nonce}:/run/egress-nonce:ro,Z", splicer_argv)

            # Spec validation errors
            with self.assertRaises(ValueError):
                build_slice2_router_podman_args(
                    Slice2RouterContainerSpec(name="r", image="img", launch="bad", command=("x",))  # type: ignore[arg-type]
                )
            with self.assertRaises(ValueError):
                build_slice2_router_podman_args(
                    Slice2RouterContainerSpec(name="r", image="img", launch=state, command=())
                )
            with self.assertRaises(ValueError):
                build_slice2_splicer_podman_args(
                    Slice2SplicerContainerSpec(name="s", pod_id="p", image="img", launch="bad", command=("x",))  # type: ignore[arg-type]
                )
            with self.assertRaises(ValueError):
                build_slice2_splicer_podman_args(
                    Slice2SplicerContainerSpec(name="s", pod_id="p", image="img", launch=state, command=())
                )
            # Regression: Podman --pod new:<name> syntax must be rejected so splicer cannot create a pasta pod
            for bad_pod in ("new:evil", "new:my-pod", "--help", "pod/slash"):
                with self.assertRaises(ValueError):
                    build_slice2_splicer_podman_args(
                        Slice2SplicerContainerSpec(name="s", pod_id=bad_pod, image="img", launch=state, command=("x",))
                    )


if __name__ == "__main__":
    unittest.main()
