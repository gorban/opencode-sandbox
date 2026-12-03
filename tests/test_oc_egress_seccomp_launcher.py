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
    RelayContainerSpec,
    SandboxContainerSpec,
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
            self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o644)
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
        seccomp = Path("/run/user/1000/seccomp.json")
        egress = Path("/run/user/1000/egress")
        ctrl = Path("/run/user/1000/ctrl")
        nonce = Path("/run/user/1000/nonce")

        relay_args = build_relay_podman_args(
            RelayContainerSpec(
                name="oc-egress-relay-1",
                image="registry.example/relay:latest",
                mcs_level="s0:c10,c20",
                seccomp_profile=seccomp,
                egress_dir=egress,
                ctrl_dir=ctrl,
                nonce_dir=nonce,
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
                mcs_level="s0:c10,c20",
                seccomp_profile=seccomp,
                egress_dir=egress,
                command=("npm", "ci"),
                extra_mounts=("/work:/work:ro",),
                env=(("HTTPS_PROXY", "http://127.0.0.1:8080"),),
            )
        )
        self.assertIn(SANDBOX_NETWORK_ARG, sandbox_args)
        self.assertIn(f"{egress}:{RELAY_EGRESS_MOUNT_TARGET}:ro", sandbox_args)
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
            build_relay_podman_args(
                RelayContainerSpec("bad/name", "img", "s0:c1,c2", seccomp, egress, ctrl, nonce, ("cmd",))
            )
        with self.assertRaises(ValueError):
            build_relay_podman_args(
                RelayContainerSpec("ok", "", "s0:c1,c2", seccomp, egress, ctrl, nonce, ("cmd",))
            )
        with self.assertRaises(ValueError):
            build_relay_podman_args(
                RelayContainerSpec("ok", "--privileged", "s0:c1,c2", seccomp, egress, ctrl, nonce, ("cmd",))
            )
        with self.assertRaises(ValueError):
            build_relay_podman_args(
                RelayContainerSpec("ok", "img", "s0:c1,c2", seccomp, egress, ctrl, nonce, ())
            )
        with self.assertRaises(ValueError):
            build_relay_podman_args(
                RelayContainerSpec("ok", "img", "s0:c1,c2", Path("rel/seccomp.json"), egress, ctrl, nonce, ("cmd",))
            )
        with self.assertRaises(ValueError):
            build_relay_podman_args(
                RelayContainerSpec("ok", "img", "s0:c1,c2", seccomp, egress, egress, nonce, ("cmd",))
            )
        with self.assertRaises(ValueError):
            build_sandbox_podman_args(
                SandboxContainerSpec("ok", "", "s0:c1,c2", seccomp, egress, ("cmd",))
            )
        with self.assertRaises(ValueError):
            build_sandbox_podman_args(
                SandboxContainerSpec("ok", "img", "s0:c1,c2", seccomp, egress, ())
            )
        # extra_mounts targeting ctrl, nonce, egress, relabeling egress_dir, or leading '-' rejected
        for bad_mount in (
            f"/x:{RELAY_CTRL_MOUNT_TARGET}:ro",
            f"/x:{RELAY_EGRESS_MOUNT_TARGET}:rw,Z",
            f"{egress}:/alt:rw,Z",
            "--privileged",
        ):
            with self.assertRaises(ValueError):
                build_sandbox_podman_args(
                    SandboxContainerSpec("ok", "img", "s0:c1,c2", seccomp, egress, ("cmd",), extra_mounts=(bad_mount,))
                )
        # CLI option injection via env keys/values or build tag/build_args rejected
        with self.assertRaises(ValueError):
            build_sandbox_podman_args(
                SandboxContainerSpec("ok", "img", "s0:c1,c2", seccomp, egress, ("cmd",), env=(("-BAD", "1"),))
            )
        with self.assertRaises(ValueError):
            build_sandbox_podman_args(
                SandboxContainerSpec("ok", "img", "s0:c1,c2", seccomp, egress, ("cmd",), env=(("A=B", "1"),))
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


if __name__ == "__main__":
    unittest.main()
