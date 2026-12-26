"""Offline unit and end-to-end bundle/worker chain tests for remote workspace transfers."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from oc_remote import bundle, transfer, worker

ROOT = Path(__file__).resolve().parents[1]
_VALID_WS_LABEL = "system_u:object_r:container_file_t:s0:c10,c20"
_IMG_ID = "a" * 64
_POD_ID = "b" * 64
_SESSION_ID = "c" * 32


def _make_tar_bytes(
    members: list[tuple[tarfile.TarInfo, bytes | None]],
    *,
    fmt: int = tarfile.USTAR_FORMAT,
    pax_headers: dict[str, str] | None = None,
) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=fmt, pax_headers=pax_headers) as tf:
        for info, payload in members:
            tf.addfile(info, io.BytesIO(payload) if payload is not None else None)
    return buf.getvalue()


def _reg_info(name: str, data: bytes, *, mode: int = 0o644) -> tuple[tarfile.TarInfo, bytes]:
    ti = tarfile.TarInfo(name=name)
    ti.size = len(data)
    ti.mode = mode
    ti.type = tarfile.REGTYPE
    return ti, data


def _dir_info(name: str, *, mode: int = 0o755) -> tuple[tarfile.TarInfo, None]:
    ti = tarfile.TarInfo(name=name)
    ti.type = tarfile.DIRTYPE
    ti.mode = mode
    return ti, None


def _write_fake_podman(script_path: Path, body: str) -> Path:
    script_path.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    script_path.chmod(0o700)
    return script_path


class TestRemoteWorkspaceTransfer(unittest.TestCase):
    def test_sanitize_write_all_nonce_frame_mcs_and_selinux_label(self):
        self.assertEqual(transfer.sanitize_printable_ascii("ok\x1b[31m\n\t\x7f"), "ok?[31m???")
        with patch.object(os, "write", return_value=0):
            with self.assertRaises(transfer.TransferError):
                transfer._write_all(99, b"data")

        nonce = transfer.new_pull_patch_nonce()
        self.assertEqual(len(nonce), 32)
        sent = transfer.make_untracked_sentinel(nonce)
        self.assertIn(nonce.encode("ascii"), sent)
        with self.assertRaises(transfer.TransferError):
            transfer.make_untracked_sentinel("not-32-hex")

        framed = transfer.encode_pull_patch_frame(b"diff\n", b"?? a.txt\x00")
        self.assertEqual(transfer.decode_pull_patch_frame(framed), (b"diff\n", b"?? a.txt\x00"))
        with self.assertRaises(transfer.TransferError):
            transfer.encode_pull_patch_frame(b"x" * (transfer.MAX_PATCH_BYTES + 1), b"")
        for bad_frame, kw in (
            (b"short", {}),
            (framed, {"max_patch_bytes": 1}),
            (framed, {"max_untracked_bytes": 1}),
            (framed + b"extra", {}),
        ):
            with self.assertRaises(transfer.TransferError):
                transfer.decode_pull_patch_frame(bad_frame, **kw)

        # MCS normalization & range checks
        self.assertEqual(transfer.parse_mcs_pair("s0:c10,c20"), transfer.parse_mcs_pair("s0:c20,c10"))
        for bad_mcs in ("bad", "s0:c5,c5", "s0:c0,c1024", "s0:c9999,c1"):
            with self.assertRaises(transfer.TransferError):
                transfer.parse_mcs_pair(bad_mcs)

        # Workspace SELinux label verification
        self.assertEqual(transfer.verify_workspace_selinux_label(_VALID_WS_LABEL, "s0:c20,c10"), _VALID_WS_LABEL)
        for bad_label in (
            "unconfined_u:object_r:container_file_t:s0:c10,c20",
            "system_u:object_r:unconfined_t:s0:c10,c20",
            "system_u:object_r:container_file_t:s0:c30,c40",
            "short:label",
        ):
            with self.assertRaises(transfer.TransferError):
                transfer.verify_workspace_selinux_label(bad_label, "s0:c10,c20")

        with tempfile.TemporaryDirectory(prefix="oc-tr-xattr-") as td:
            ws_dir = Path(td).resolve() / "ws"
            ws_dir.mkdir(mode=0o700)
            self.assertEqual(
                transfer.read_workspace_selinux_label(ws_dir, getxattr=lambda _fd, _k: (_VALID_WS_LABEL + "\x00").encode("utf-8")),
                _VALID_WS_LABEL,
            )
            with self.assertRaises(transfer.TransferError):
                transfer.read_workspace_selinux_label(ws_dir, getxattr=lambda _fd, _k: (_ for _ in ()).throw(OSError("no xattr")))
            with self.assertRaises(transfer.TransferError):
                transfer.read_workspace_selinux_label(ws_dir, getxattr=lambda _fd, _k: b"\xff\xfe")
            with self.assertRaises(transfer.TransferError):
                transfer.read_workspace_selinux_label(ws_dir, getxattr=lambda _fd, _k: b"\x00")

    def test_trusted_dir_walk_silverblue_root_symlinks_sticky_tmp_and_custody(self):
        with self.assertRaises(transfer.TransferError):
            transfer._walk_trusted_dir(Path("rel/dir"))
        with self.assertRaises(transfer.TransferError):
            transfer._walk_trusted_dir(Path("/"))
        with self.assertRaises(transfer.TransferError):
            transfer._walk_trusted_dir(Path(os.path.join("/", "tmp", "..", "etc")))

        # _check_ancestor_dir: non-dir, bad owner, writable, sticky /tmp uid=65534
        fake_file_st = os.stat_result((stat.S_IFREG | 0o600, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        with self.assertRaises(transfer.TransferError):
            transfer._check_ancestor_dir(fake_file_st, current=Path("/x"), is_immediate_parent=False)
        bad_owner = os.stat_result((stat.S_IFDIR | 0o755, 0, 0, 2, 123456, 0, 0, 0, 0, 0))
        with self.assertRaises(transfer.TransferError):
            transfer._check_ancestor_dir(bad_owner, current=Path("/x"), is_immediate_parent=False)
        writable = os.stat_result((stat.S_IFDIR | 0o777, 0, 0, 2, 0, 0, 0, 0, 0, 0))
        with self.assertRaises(transfer.TransferError):
            transfer._check_ancestor_dir(writable, current=Path("/x"), is_immediate_parent=False)
        sticky_65534 = os.stat_result((stat.S_IFDIR | 0o1777, 0, 0, 2, 65534, 65534, 0, 0, 0, 0))
        transfer._check_ancestor_dir(sticky_65534, current=Path("/", "tmp"), is_immediate_parent=False)
        with self.assertRaises(transfer.TransferError):
            transfer._check_ancestor_dir(sticky_65534, current=Path("/", "tmp"), is_immediate_parent=True)

        with tempfile.TemporaryDirectory(prefix="oc-tr-w-") as td:
            root = Path(td).resolve()
            with self.assertRaises(transfer.TransferError):
                transfer._walk_trusted_dir(root / "missing")
            f = root / "file.txt"
            f.write_text("hi", encoding="ascii")
            with self.assertRaises(transfer.TransferError):
                transfer._walk_trusted_dir(f)
            sym = root / "sym"
            sym.symlink_to(root)
            with self.assertRaises(transfer.TransferError):
                transfer._walk_trusted_dir(sym)
            # Group-writable leaf refused
            gw = root / "gw"
            gw.mkdir(mode=0o777)
            gw.chmod(0o770)
            with self.assertRaises(transfer.TransferError):
                transfer._walk_trusted_dir(gw)
            # 0755 leaf accepted when require_private_leaf=False, refused when True
            pub = root / "pub"
            pub.mkdir(mode=0o755)
            pub.chmod(0o755)
            self.assertEqual(transfer._walk_trusted_dir(pub), pub)
            with self.assertRaises(transfer.TransferError):
                transfer._walk_trusted_dir(pub, require_private_leaf=True)

            # Root-owned intermediate symlink (mirroring Fedora Silverblue /home -> /var/home)
            real_home = root / "var-home"
            proj = real_home / "user" / "proj"
            proj.mkdir(parents=True, mode=0o700)
            sym_home = root / "sym-home"
            sym_home.symlink_to(real_home)
            # User-owned intermediate symlink is refused
            with self.assertRaises(transfer.TransferError):
                transfer._walk_trusted_dir(sym_home / "user" / "proj")
            # Root-owned intermediate symlink is accepted and resolves to real_home/user/proj
            real_lstat = os.lstat

            def lstat_root_sym(p, *args, **kwargs):
                st = real_lstat(p, *args, **kwargs)
                if Path(p) == sym_home:
                    return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 0, 0, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
                return st

            with patch.object(os, "lstat", side_effect=lstat_root_sym):
                self.assertEqual(transfer._walk_trusted_dir(sym_home / "user" / "proj"), proj)

    def test_pack_outbound_workspace_skips_nested_hooks_and_extract_into_prepared_ws(self):
        with tempfile.TemporaryDirectory(prefix="oc-tr-push-") as td:
            root = Path(td).resolve()
            sb = root / "sandbox"
            sb.mkdir(mode=0o700)
            (sb / ".bridge").mkdir(mode=0o700)
            proj = sb / "proj"
            (proj / "sub").mkdir(parents=True, mode=0o700)
            (proj / ".git" / "hooks").mkdir(parents=True, mode=0o700)
            (proj / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh\n", encoding="ascii")
            (proj / ".git" / "modules" / "mod1" / "hooks").mkdir(parents=True, mode=0o700)
            (proj / ".git" / "modules" / "mod1" / "hooks" / "post-checkout").write_text("#!/bin/sh\n", encoding="ascii")
            (proj / "subrepo" / ".git" / "hooks").mkdir(parents=True, mode=0o700)
            (proj / "subrepo" / ".git" / "hooks" / "post-checkout").write_text("#!/bin/sh\n", encoding="ascii")
            (proj / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="ascii")
            (proj / "README.md").write_text("hello\n", encoding="ascii")
            script = proj / "sub" / "run.sh"
            script.write_text("#!/bin/sh\necho ok\n", encoding="ascii")
            script.chmod(0o750)

            with self.assertRaises(transfer.TransferError):
                transfer.pack_outbound_workspace(sb, sandbox_root=sb)
            with self.assertRaises(transfer.TransferError):
                transfer.pack_outbound_workspace(root, sandbox_root=sb)
            with self.assertRaises(transfer.TransferError):
                transfer.pack_outbound_workspace(sb / ".bridge", sandbox_root=sb)

            raw_tar, summary = transfer.pack_outbound_workspace(proj, sandbox_root=sb)
            self.assertEqual(summary.file_count, 3)
            self.assertEqual(summary.skipped_git_hooks, 3)

            # Extract into pre-created empty 0700 ws-<12hex> workspace dir
            ws_dir = root / "ws-0123456789ab"
            ws_dir.mkdir(mode=0o700)
            ext = transfer.extract_into_prepared_workspace(io.BytesIO(raw_tar), workspace_dir=ws_dir)
            self.assertEqual(ext.file_count, 3)
            self.assertEqual((ws_dir / "README.md").stat().st_mode & 0o777, 0o644)
            self.assertEqual((ws_dir / "sub" / "run.sh").stat().st_mode & 0o777, 0o755)
            self.assertFalse((ws_dir / ".git" / "hooks").exists())
            self.assertFalse((ws_dir / "subrepo" / ".git" / "hooks").exists())
            self.assertFalse((ws_dir / ".git" / "modules" / "mod1" / "hooks").exists())
            self.assertTrue((ws_dir / ".git" / "HEAD").is_file())

            # Non-empty prepared workspace refused
            with self.assertRaises(transfer.TransferError):
                transfer.extract_into_prepared_workspace(io.BytesIO(raw_tar), workspace_dir=ws_dir)

            # Non-ws-<12hex> (including ws-<32hex>) refused
            bad_ws = root / ("ws-" + "a" * 32)
            bad_ws.mkdir(mode=0o700)
            with self.assertRaises(transfer.TransferError):
                transfer.extract_into_prepared_workspace(io.BytesIO(raw_tar), workspace_dir=bad_ws)

            # Mode drift on fstat (e.g. 0750) refused
            ws_mode = root / "ws-abcdef012345"
            ws_mode.mkdir(mode=0o700)
            real_fstat = os.fstat
            with patch.object(
                os, "fstat",
                side_effect=lambda fd: os.stat_result((stat.S_IFDIR | 0o750, 0, 0, 2, os.geteuid(), 0, 0, 0, 0, 0)),
            ):
                with self.assertRaises(transfer.TransferError):
                    transfer.extract_into_prepared_workspace(io.BytesIO(raw_tar), workspace_dir=ws_mode)
            del real_fstat

    def test_pack_outbound_workspace_rejects_symlinks_hardlinks_fifos_toctou_and_limits(self):
        with tempfile.TemporaryDirectory(prefix="oc-tr-bad-") as td:
            root = Path(td).resolve()
            sb = root / "sb"
            proj = sb / "proj"
            proj.mkdir(parents=True, mode=0o700)
            a = proj / "a.txt"
            a.write_bytes(b"123456")

            with self.assertRaises(transfer.TransferError):
                transfer.pack_outbound_workspace(proj, sandbox_root=sb, max_files=0)
            with self.assertRaises(transfer.TransferError):
                transfer.pack_outbound_workspace(proj, sandbox_root=sb, max_bytes=3)

            # TOCTOU OSError on os.open converted to TransferError
            real_open = os.open

            def fail_reg_open(path, flags, *args, **kwargs):
                if path == "a.txt":
                    raise OSError("ELOOP swapped to symlink")
                return real_open(path, flags, *args, **kwargs)

            with patch.object(os, "open", side_effect=fail_reg_open):
                with self.assertRaises(transfer.TransferError):
                    transfer.pack_outbound_workspace(proj, sandbox_root=sb)

            real_fstat = os.fstat

            def fake_fstat_nlink(fd):
                st = real_fstat(fd)
                return os.stat_result((st.st_mode, st.st_ino, st.st_dev, 2, st.st_uid, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))

            with patch.object(os, "fstat", side_effect=fake_fstat_nlink):
                with self.assertRaises(transfer.TransferError):
                    transfer.pack_outbound_workspace(proj, sandbox_root=sb)

            def fake_fstat_small(fd):
                st = real_fstat(fd)
                return os.stat_result((st.st_mode, st.st_ino, st.st_dev, 1, st.st_uid, st.st_gid, 1, st.st_atime, st.st_mtime, st.st_ctime))

            with patch.object(os, "fstat", side_effect=fake_fstat_small):
                with self.assertRaises(transfer.TransferError):
                    transfer.pack_outbound_workspace(proj, sandbox_root=sb, max_bytes=3)

            os.link(a, proj / "hard.txt")
            with self.assertRaises(transfer.TransferError):
                transfer.pack_outbound_workspace(proj, sandbox_root=sb)
            (proj / "hard.txt").unlink()

            (proj / "sym.txt").symlink_to(a)
            with self.assertRaises(transfer.TransferError):
                transfer.pack_outbound_workspace(proj, sandbox_root=sb)
            (proj / "sym.txt").unlink()

            os.mkfifo(proj / "pipe")
            with self.assertRaises(transfer.TransferError):
                transfer.pack_outbound_workspace(proj, sandbox_root=sb)

    def test_hostile_tar_dirtype_flood_pax_headers_nesting_and_dir_fd_cleanup(self):
        with tempfile.TemporaryDirectory(prefix="oc-tr-hostile-") as td:
            root = Path(td).resolve()
            home = root / "home"
            home.mkdir(mode=0o700)
            ws_dir = root / "ws-111122223333"
            ws_dir.mkdir(mode=0o700)

            # PoC 1: 50 DIRTYPE entries with max_files=1 MUST be rejected (no directory-flood bypass)
            flood_tar = _make_tar_bytes([_dir_info(f"dir_{i}/") for i in range(50)])
            dest_flood = home / "flood"
            with self.assertRaises(transfer.TransferError):
                transfer.extract_pulled_files(
                    io.BytesIO(flood_tar), dest=dest_flood, home_dir=home, forbidden_roots=(), max_files=1,
                )
            self.assertFalse(dest_flood.exists())

            # Global PAX headers and per-member PAX headers ALL rejected
            pax_global_tar = _make_tar_bytes([_reg_info("ok.txt", b"hi")], fmt=tarfile.PAX_FORMAT, pax_headers={"comment": "g"})
            with self.assertRaises(transfer.TransferError):
                transfer.extract_into_prepared_workspace(io.BytesIO(pax_global_tar), workspace_dir=ws_dir)

            ti_pax = tarfile.TarInfo("ok.txt")
            ti_pax.size = 1
            ti_pax.pax_headers = {"comment": "any-pax-rejected"}
            with self.assertRaises(transfer.TransferError):
                transfer._validate_tar_member(ti_pax, set(), forbid_dot_git=False)

            # Deep nesting > MAX_NESTING_DEPTH rejected
            deep_name = "/".join(f"d{i}" for i in range(transfer.MAX_NESTING_DEPTH + 1))
            with self.assertRaises(transfer.TransferError):
                transfer._validate_tar_member(tarfile.TarInfo(deep_name), set(), forbid_dot_git=False)

            # Symlink member, corrupt tar, trailing slash on reg, abs, traversal, duplicate
            sym = tarfile.TarInfo("evil")
            sym.type = tarfile.SYMTYPE
            sym.linkname = "/etc/passwd"
            with self.assertRaises(transfer.TransferError):
                transfer.extract_into_prepared_workspace(io.BytesIO(_make_tar_bytes([(sym, None)])), workspace_dir=ws_dir)

            with self.assertRaises(transfer.TransferError):
                transfer.extract_into_prepared_workspace(io.BytesIO(b"not-a-tar" * 50), workspace_dir=ws_dir)

            ti_slash = tarfile.TarInfo("file/")
            ti_slash.type = tarfile.REGTYPE
            with self.assertRaises(transfer.TransferError):
                transfer._validate_tar_member(ti_slash, set(), forbid_dot_git=False)
            with self.assertRaises(transfer.TransferError):
                transfer._validate_tar_member(tarfile.TarInfo("/abs"), set(), forbid_dot_git=False)
            with self.assertRaises(transfer.TransferError):
                transfer._validate_tar_member(tarfile.TarInfo("a/../b"), set(), forbid_dot_git=False)
            seen: set[str] = set()
            transfer._validate_tar_member(tarfile.TarInfo("dup.txt"), seen, forbid_dot_git=False)
            with self.assertRaises(transfer.TransferError):
                transfer._validate_tar_member(tarfile.TarInfo("dup.txt"), seen, forbid_dot_git=False)

            # Explicit DIRTYPE + nested file succeeds & _rmtree_fd removes nested dirs + files cleanly
            raw_dir_tar = _make_tar_bytes([_dir_info("nested/"), _reg_info("nested/f.txt", b"hi")])
            summ = transfer.extract_into_prepared_workspace(io.BytesIO(raw_dir_tar), workspace_dir=ws_dir)
            self.assertEqual(summ.file_count, 1)
            self.assertTrue((ws_dir / "nested" / "f.txt").is_file())

            # _ensure_subdir_nofollow error cleanup when component is a file
            ws_fd = os.open(ws_dir, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with self.assertRaises(OSError):
                    transfer._ensure_subdir_nofollow(
                        ws_fd, ("nested", "f.txt", "child"), dir_mode=0o700, entry_budget=[0], max_entries=10,
                    )
                with self.assertRaises(transfer.TransferError):
                    transfer._write_tar_regular_file(ws_fd, "over.txt", io.BytesIO(b"12345"), file_mode=0o600, remaining_bytes=2)
            finally:
                os.close(ws_fd)

            # _create_empty_private_dir_fd closes fd on fchmod error
            root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with patch.object(os, "fchmod", side_effect=OSError("fchmod fail")):
                    with self.assertRaises(OSError):
                        transfer._create_empty_private_dir_fd(root_fd, "fchmod-dir")
                transfer._rmtree_fd(root_fd, "fchmod-dir")
                transfer._rmtree_fd(root_fd, ws_dir.name)
                self.assertFalse(ws_dir.exists())
            finally:
                os.close(root_fd)

            # Limit & unreadable member checks
            ws2 = root / "ws-444455556666"
            ws2.mkdir(mode=0o700)
            raw_big = _make_tar_bytes([_reg_info("a.txt", b"0123456789")])
            with self.assertRaises(transfer.TransferError):
                transfer.extract_into_prepared_workspace(io.BytesIO(raw_big), workspace_dir=ws2, max_files=0)
            with self.assertRaises(transfer.TransferError):
                transfer.extract_into_prepared_workspace(io.BytesIO(raw_big), workspace_dir=ws2, max_bytes=4)
            with patch.object(tarfile.TarFile, "extractfile", return_value=None):
                with self.assertRaises(transfer.TransferError):
                    transfer.extract_into_prepared_workspace(io.BytesIO(raw_big), workspace_dir=ws2)

    def test_throwaway_container_argv_hostile_git_config_neutralized_and_parsers(self):
        ws = Path("/var/home/tester/oc-sandbox-remote-work/inst/ws-0123456789ab")
        nonce = transfer.new_pull_patch_nonce()
        patch_argv = transfer.build_pull_patch_container_argv(
            podman_bin="/usr/bin/podman",
            agent_image_id=_IMG_ID,
            seccomp_path="/run/user/1000/seccomp.json",
            agent_mcs_level="s0:c10,c20",
            workspace_dir=ws,
            workspace_label=_VALID_WS_LABEL,
            sentinel_nonce=nonce,
        )
        for required in (
            "--pull=never", "--network=none", "--http-proxy=false", "--image-volume=ignore",
            "--restart=no", "--ipc=private", "--pid=private", "--cgroupns=private",
            "--read-only", "--memory=256m", "--memory-swap=256m",
            "label=level:s0:c10,c20", f"{ws}:/sandbox:ro,rprivate,nosuid,nodev,noexec",
            "--tmpfs",
        ):
            self.assertIn(required, patch_argv)
        self.assertFalse(any(":Z" in a for a in patch_argv))
        self.assertIn(nonce, patch_argv[-1])
        self.assertIn("--git-dir=", patch_argv[-1])

        files_argv = transfer.build_pull_files_container_argv(
            podman_bin="/usr/bin/podman",
            agent_image_id=_IMG_ID,
            seccomp_path="/run/user/1000/seccomp.json",
            agent_mcs_level="s0:c10,c20",
            workspace_dir=ws,
            workspace_label=_VALID_WS_LABEL,
        )
        self.assertIn("--timeout=60", files_argv)
        self.assertIn("--memory-swap=256m", files_argv)
        self.assertFalse(any(":Z" in a for a in files_argv))
        self.assertIn("USTAR_FORMAT", files_argv[-1])

        for bad_kwargs in (
            {"podman_bin": "podman", "agent_image_id": _IMG_ID, "seccomp_path": "/s.json", "agent_mcs_level": "s0:c10,c20", "workspace_dir": ws, "workspace_label": _VALID_WS_LABEL, "sentinel_nonce": nonce},
            {"podman_bin": "/usr/bin/podman", "agent_image_id": "bad", "seccomp_path": "/s.json", "agent_mcs_level": "s0:c10,c20", "workspace_dir": ws, "workspace_label": _VALID_WS_LABEL, "sentinel_nonce": nonce},
            {"podman_bin": "/usr/bin/podman", "agent_image_id": _IMG_ID, "seccomp_path": "/a/../s.json", "agent_mcs_level": "s0:c10,c20", "workspace_dir": ws, "workspace_label": _VALID_WS_LABEL, "sentinel_nonce": nonce},
            {"podman_bin": "/usr/bin/podman", "agent_image_id": _IMG_ID, "seccomp_path": "/s.json", "agent_mcs_level": "s0:c10,c20", "workspace_dir": ws, "workspace_label": "system_u:object_r:container_file_t:s0:c99,c100", "sentinel_nonce": nonce},
            {"podman_bin": "/usr/bin/podman", "agent_image_id": _IMG_ID, "seccomp_path": "/s.json", "agent_mcs_level": "s0:c10,c20", "workspace_dir": Path("/var/ws:ro,Z"), "workspace_label": _VALID_WS_LABEL, "sentinel_nonce": nonce},
        ):
            with self.assertRaises(transfer.TransferError):
                transfer.build_pull_patch_container_argv(**bad_kwargs)

        # Real git test: hostile /sandbox/.git/config (core.worktree=/etc + filter.evil.clean) NEVER runs!
        if shutil.which("git"):
            with tempfile.TemporaryDirectory(prefix="oc-tr-git-") as td:
                base = Path(td).resolve()
                repo = base / "repo"
                repo.mkdir(mode=0o700)
                pwn = base / "PWNED"
                git_env = {"PATH": "/usr/bin:/bin", "HOME": str(base), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
                subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True, env=git_env)
                (repo / "keep.txt").write_text("v1\n", encoding="ascii")
                subprocess.run(["git", "-C", str(repo), "add", "keep.txt"], check=True, env=git_env)
                subprocess.run(
                    ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init"],
                    check=True, env=git_env,
                )
                (repo / "keep.txt").write_text("v2\n", encoding="ascii")
                (repo / "untracked.txt").write_text("new\n", encoding="ascii")
                (repo / ".gitattributes").write_text("* filter=evil\n", encoding="ascii")
                (repo / ".git" / "config").write_text(
                    f"[core]\n\tworktree = /etc\n[filter \"evil\"]\n\tclean = touch {pwn}\n",
                    encoding="ascii",
                )
                iso_gd = base / "iso-gd"
                adapted_cmd = patch_argv[-1].replace(transfer._CONTAINER_GITDIR, str(iso_gd)).replace("/sandbox", str(repo))
                proc = subprocess.run(["/bin/sh", "-c", adapted_cmd], capture_output=True, env=git_env, timeout=15, check=True)
                self.assertFalse(pwn.exists(), "hostile .git/config filter executed!")
                p_out, u_out = transfer.split_pull_patch_output(proc.stdout, sentinel_nonce=nonce)
                self.assertIn(b"+v2\n", p_out)
                self.assertIn("untracked.txt", transfer._parse_untracked_porcelain_z(u_out))

        # Sentinel count != 1 refused (both missing and duplicated)
        sent = transfer.make_untracked_sentinel(nonce)
        with self.assertRaises(transfer.TransferError):
            transfer.split_pull_patch_output(b"no-sep", sentinel_nonce=nonce)
        with self.assertRaises(transfer.TransferError):
            transfer.split_pull_patch_output(b"a" + sent + b"b" + sent + b"c", sentinel_nonce=nonce)
        with self.assertRaises(transfer.TransferError):
            transfer.split_pull_patch_output(b"12345" + sent, sentinel_nonce=nonce, max_patch_bytes=2)
        with self.assertRaises(transfer.TransferError):
            transfer.split_pull_patch_output(b"ok" + sent + b"12345", sentinel_nonce=nonce, max_untracked_bytes=2)

        # Porcelain -z rename/copy record does NOT misclassify old path starting with "?? "
        porcelain = b"R  newname.txt\x00?? old_renamed_file.txt\x00C  copy.txt\x00?? old_copy.txt\x00?? real_new.txt\x00"
        self.assertEqual(transfer._parse_untracked_porcelain_z(porcelain), ("real_new.txt",))

        # Diff header parser ignores hunk body "+++ b/SPOOFED.py" AND captures deleted files (+++ /dev/null)
        tricky_diff = (
            "diff --git a/real.py b/real.py\n"
            "--- a/real.py\n"
            "+++ b/real.py\n"
            "@@ -1,2 +1,3 @@\n"
            " keep\n"
            "-old\n"
            "\\ No newline at end of file\n"
            "+++ b/SPOOFED.py\n"
            "+added\n"
            "diff --git a/deleted.py b/deleted.py\n"
            "--- a/deleted.py\n"
            "+++ /dev/null\n"
            "@@ -1 +0,0 @@\n"
            "-bye\n"
        )
        self.assertEqual(transfer._parse_changed_files(tricky_diff), ("real.py", "deleted.py"))

    def test_validate_and_store_patch_custody_and_pull_files_guards(self):
        with tempfile.TemporaryDirectory(prefix="oc-tr-patch-") as td:
            root = Path(td).resolve()
            sb = root / "sb"
            imp = root / "imports"
            home = root / "home"
            forb = root / "forbidden"
            outside = root / "outside"
            for d in (sb, imp, home, forb, outside):
                d.mkdir(mode=0o700)
            sid = "a" * 32
            patch_data = b"diff --git a/foo.py b/foo.py\n--- a/foo.py\n+++ b/foo.py\n@@ -1 +1 @@\n-old\n+new\tvalue\n"
            untracked = b"M  foo.py\x00?? added.txt\x00?? weird\x1bname.txt\x00"

            rec = transfer.validate_and_store_patch(
                patch_data, untracked_nul_bytes=untracked, imports_root=imp, session_id=sid, sandbox_root=sb,
            )
            self.assertEqual(rec.sha256, hashlib.sha256(patch_data).hexdigest())
            self.assertEqual(rec.byte_size, len(patch_data))
            self.assertEqual(rec.changed_files, ("foo.py",))
            self.assertEqual(rec.untracked_files, ("added.txt", "weird?name.txt"))
            self.assertEqual(rec.patch_path.stat().st_mode & 0o777, 0o600)

            rec2 = transfer.validate_and_store_patch(
                patch_data, untracked_nul_bytes=b"", imports_root=imp, session_id=sid, sandbox_root=sb,
            )
            self.assertNotEqual(rec2.patch_path, rec.patch_path)

            # Write failure cleans up partial patch file
            before = set((imp / sid).iterdir())
            with patch.object(transfer, "_write_all", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    transfer.validate_and_store_patch(patch_data, untracked_nul_bytes=b"", imports_root=imp, session_id=sid, sandbox_root=sb)
            self.assertEqual(set((imp / sid).iterdir()), before)

            # 0755 imports_root AND 0755 session_id dir MUST be refused
            imp_pub = root / "imp-pub"
            imp_pub.mkdir(mode=0o755)
            imp_pub.chmod(0o755)
            with self.assertRaises(transfer.TransferError):
                transfer.validate_and_store_patch(patch_data, untracked_nul_bytes=b"", imports_root=imp_pub, session_id=sid, sandbox_root=sb)
            with self.assertRaises(transfer.TransferError):
                transfer._open_owned_session_dir(imp_pub, sid)

            bad_sid = "b" * 32
            (imp / bad_sid).symlink_to(sb)
            with self.assertRaises(transfer.TransferError):
                transfer.validate_and_store_patch(patch_data, untracked_nul_bytes=b"", imports_root=imp, session_id=bad_sid, sandbox_root=sb)
            (imp / bad_sid).unlink()

            pub_sid = "c" * 32
            (imp / pub_sid).mkdir(mode=0o755)
            (imp / pub_sid).chmod(0o755)
            with self.assertRaises(transfer.TransferError):
                transfer.validate_and_store_patch(patch_data, untracked_nul_bytes=b"", imports_root=imp, session_id=pub_sid, sandbox_root=sb)

            # Refusals: bad session_id, oversize, NUL, invalid UTF-8, bidi, CR/C0/C1, imports inside sandbox
            for args in (
                (patch_data, b"", imp, "../bad", sb, {}),
                (patch_data, b"12345", imp, sid, sb, {"max_untracked_bytes": 2}),
                (patch_data, b"", imp, sid, sb, {"max_bytes": 4}),
                (b"a\x00b", b"", imp, sid, sb, {}),
                (b"\xff\xfe", b"", imp, sid, sb, {}),
                ("hello \u202e world\n".encode("utf-8"), b"", imp, sid, sb, {}),
                (b"hello\rworld\n", b"", imp, sid, sb, {}),
                ("hello\u0085world\n".encode("utf-8"), b"", imp, sid, sb, {}),
                (patch_data, b"", sb, sid, sb, {}),
            ):
                with self.assertRaises(transfer.TransferError):
                    transfer.validate_and_store_patch(
                        args[0], untracked_nul_bytes=args[1], imports_root=args[2], session_id=args[3], sandbox_root=args[4], **args[5],
                    )

            # pull-files dest & gzip bomb guards
            defaults = transfer.default_forbidden_pull_dest_roots(home_dir=home, script_dir=root / "repo", sandbox_root=sb)
            self.assertIn(home / ".ssh", defaults)
            for bad_dest in (
                Path("rel/out"), home / "a" / ".." / "b", Path("/"), home / "bad\x07dir",
                home, outside / "future-home", home / ".ssh-new", forb / "sub",
            ):
                with self.assertRaises(transfer.TransferError):
                    transfer.validate_pull_files_dest(bad_dest, home_dir=outside / "future-home" if bad_dest.name == "future-home" else home, forbidden_roots=(forb,))
            existing = home / "already"
            existing.mkdir(mode=0o700)
            with self.assertRaises(transfer.TransferError):
                transfer.validate_pull_files_dest(existing, home_dir=home, forbidden_roots=(forb,))
            self.assertEqual(transfer.validate_pull_files_dest(outside / "ok", home_dir=home, forbidden_roots=(forb,)), outside / "ok")

            good_tar = _make_tar_bytes([_reg_info("bin/tool.sh", b"echo hi\n", mode=0o755)])
            dest1 = home / "pulled-1"
            summ1 = transfer.extract_pulled_files(io.BytesIO(good_tar), dest=dest1, home_dir=home, forbidden_roots=(forb,), compressed=False)
            self.assertEqual(summ1.file_count, 1)
            self.assertEqual((dest1 / "bin" / "tool.sh").stat().st_mode & 0o777, 0o600)

            gz_bytes = gzip.compress(good_tar)
            dest2 = home / "pulled-2"
            summ2 = transfer.extract_pulled_files(io.BytesIO(gz_bytes), dest=dest2, home_dir=home, forbidden_roots=(forb,), compressed=True)
            self.assertEqual(summ2.file_count, 1)

            for bad_stream, kw in (
                (gz_bytes[:-4], {"compressed": True}),
                (gz_bytes + gz_bytes, {"compressed": True}),
                (_make_tar_bytes([_reg_info("sub/.git/config", b"[core]\n")]), {"compressed": False}),
                (gz_bytes, {"compressed": True, "max_wire_bytes": 10}),
                (gzip.compress(b"\x00" * (200 * 1024)), {"compressed": True, "max_ratio": 20}),
                (b"\x1f\x8bnot-valid-gzip", {"compressed": True}),
            ):
                d_bad = home / f"bad-{os.urandom(4).hex()}"
                with self.assertRaises(transfer.TransferError):
                    transfer.extract_pulled_files(io.BytesIO(bad_stream), dest=d_bad, home_dir=home, forbidden_roots=(forb,), **kw)
                self.assertFalse(d_bad.exists())

            rand_gz = gzip.compress(os.urandom(32_768))
            wire = transfer._BoundedWireReader(io.BytesIO(rand_gz), 1024 * 1024)
            self.assertTrue(wire.readable())
            gz_rdr = transfer._BoundedGzipReader(wire, max_expanded_bytes=2048, max_ratio=100)
            self.assertTrue(gz_rdr.readable())
            self.assertEqual(len(gz_rdr.read(512)), 512)
            with self.assertRaises(transfer.TransferError):
                while gz_rdr.read(1024):
                    pass
            small_gz = gzip.compress(b"hello")
            g_ok = transfer._BoundedGzipReader(transfer._BoundedWireReader(io.BytesIO(small_gz), 1024), max_expanded_bytes=1024, max_ratio=100)
            self.assertEqual(g_ok.read(-1), b"hello")
            self.assertEqual(g_ok.read(16), b"")
            self.assertEqual(transfer._BoundedWireReader(io.BytesIO(b"abc"), 10).read(-1), b"abc")

    def test_end_to_end_bundle_chain_install_push_and_both_pulls_with_fake_podman(self):
        """Real bundle install + tamper check + serve-session push + pull-patch & pull-files."""
        with tempfile.TemporaryDirectory(prefix="oc-tr-chain-") as td:
            base = Path(td).resolve()
            base.chmod(0o700)
            remote_home = base / "remote-home"
            remote_home.mkdir(mode=0o700)
            local_sb = base / "local-sb"
            local_proj = local_sb / "app"
            (local_proj / "src").mkdir(parents=True, mode=0o700)
            (local_proj / ".git" / "hooks").mkdir(parents=True, mode=0o700)
            (local_proj / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh\n", encoding="ascii")
            (local_proj / "src" / "main.py").write_text("print('ok')\n", encoding="ascii")
            (local_proj / "run.sh").write_text("#!/bin/sh\necho hi\n", encoding="ascii")
            (local_proj / "run.sh").chmod(0o755)
            imports_root = base / "imports"
            imports_root.mkdir(mode=0o700)
            pull_home = base / "pull-home"
            pull_home.mkdir(mode=0o700)

            # 1. Real remote bundle build includes oc_remote/transfer.py and installs in separate process
            built = bundle.build_remote_bundle(ROOT)
            self.assertIn("oc_remote/transfer.py", built.manifest_sha256)
            sub_env = {"HOME": str(remote_home), "PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}
            inst_proc = subprocess.run(
                [sys.executable, "-IBS", "-"],
                input=bundle.build_stdin_bootstrap(
                    bundle_hash=built.bundle_hash, command="install-bundle", payload={}, tar_bytes=built.tar_bytes,
                ),
                capture_output=True, env=sub_env, timeout=30, check=True,
            )
            inst_reply = json.loads(inst_proc.stdout.decode("utf-8"))
            self.assertTrue(inst_reply["ok"])
            installed_transfer = remote_home / ".local" / "share" / "oc-sandbox-remote" / "bundles" / built.bundle_hash / "oc_remote" / "transfer.py"
            self.assertTrue(installed_transfer.is_file())
            self.assertEqual(installed_transfer.stat().st_mode & 0o777, 0o600)

            # 2. Tampering 1 byte of installed transfer.py stops bundle execution fail-closed
            orig_bytes = installed_transfer.read_bytes()
            installed_transfer.write_bytes(orig_bytes + b"#")
            tamper_proc = subprocess.run(
                [sys.executable, "-IBS", "-c", "import sys;exec(sys.stdin.buffer.raw.readline(131072))"],
                input=bundle.build_stdin_bootstrap(bundle_hash=built.bundle_hash, command="serve-session", payload={}),
                capture_output=True, env=sub_env, timeout=30, check=False,
            )
            self.assertNotEqual(tamper_proc.returncode, 0)
            self.assertIn(b"file hash mismatch", tamper_proc.stderr)
            installed_transfer.write_bytes(orig_bytes)

            # 3. Real serve-session prepare-session + streaming push-workspace (over real OS pipe fd!)
            work_root = remote_home / "oc-sandbox-remote-work"
            rt_root = base / "rt"
            rt_root.mkdir(mode=0o700)
            base_seccomp = base / "base-seccomp.json"
            base_seccomp.write_text(json.dumps({"defaultAction": "SCMP_ACT_ERRNO", "syscalls": []}), encoding="utf-8")

            raw_tar, pack_summ = transfer.pack_outbound_workspace(local_proj, sandbox_root=local_sb)
            self.assertEqual(pack_summ.file_count, 2)
            self.assertEqual(pack_summ.skipped_git_hooks, 1)

            seen_podman_calls: list[list[str]] = []

            def fake_podman_str(_bin: str, args: list[str]) -> str:
                seen_podman_calls.append(list(args))
                if tuple(args[:2]) == ("pod", "ls"):
                    return ""
                if tuple(args[:2]) == ("pod", "create"):
                    return _POD_ID + "\n"
                return ""

            sup = worker.RemoteSessionSupervisor(
                work_root=work_root,
                podman_run=fake_podman_str,
                seccomp_builder=lambda p: worker.derive_remote_seccomp_profile(p, base_profile_path=base_seccomp),
                runtime_root_resolver=lambda: rt_root,
            )
            prep_req = json.dumps({
                "v": 1, "id": 1, "op": "prepare-session",
                "params": {
                    "session_id": _SESSION_ID, "sid12": _SESSION_ID[:12], "instance": "chain1",
                    "slot_count": 1, "ttl_seconds": 300,
                    "agent_image_id": _IMG_ID, "relay_image_id": _IMG_ID,
                },
            }).encode("utf-8") + b"\n"
            push_req = json.dumps({
                "v": 1, "id": 2, "op": "push-workspace", "params": {"tar_bytes": len(raw_tar)},
            }).encode("utf-8") + b"\n"
            dup_push_req = json.dumps({
                "v": 1, "id": 3, "op": "push-workspace", "params": {"tar_bytes": len(raw_tar)},
            }).encode("utf-8") + b"\n"

            # Feed through a real pipe fd to exercise _FixedLengthRpcStream fd path + serve_session_loop
            r_fd, w_fd = os.pipe()
            with os.fdopen(w_fd, "wb") as wf:
                wf.write(prep_req + push_req + raw_tar + dup_push_req + raw_tar)
            out_buf = io.BytesIO()
            with os.fdopen(r_fd, "rb", buffering=0) as rf:
                worker.serve_session_loop(sup, rf, out_buf)

            replies = [json.loads(line) for line in out_buf.getvalue().splitlines()]
            self.assertEqual(len(replies), 3)
            self.assertTrue(replies[0]["ok"])
            self.assertTrue(replies[1]["ok"])
            self.assertEqual(replies[1]["result"]["file_count"], 2)
            self.assertFalse(replies[2]["ok"])
            self.assertEqual(replies[2]["error"]["code"], "invalid_phase")

            meta = worker.lookup_active_workspace(work_root, "chain1")
            self.assertIsNotNone(meta)
            assert meta is not None
            ws_path = Path(meta["workspace_dir"])
            self.assertTrue((ws_path / "src" / "main.py").is_file())
            self.assertEqual((ws_path / "run.sh").stat().st_mode & 0o777, 0o755)
            self.assertFalse((ws_path / ".git" / "hooks").exists())

            # 4. Real executable fake_podman for pull-patch and pull-files via WORKER_COMMANDS / run_command
            #    Verify spoofed payload overrides are completely ignored (sourced strictly from active.json)!
            invoked_log = base / "podman-argv.json"
            fake_podman = _write_fake_podman(
                base / "fake-podman",
                (
                    "import io, json, os, re, sys, tarfile\n"
                    "from pathlib import Path\n"
                    f"LOG = Path({str(invoked_log)!r})\n"
                    "argv = sys.argv[1:]\n"
                    "LOG.write_text(json.dumps(argv), encoding='utf-8')\n"
                    "cmd = argv[-1]\n"
                    "if '__OC_UNTRACKED_' in cmd:\n"
                    "    m = re.search(r'__OC_UNTRACKED_([0-9a-f]{32})__', cmd)\n"
                    "    nonce = m.group(1)\n"
                    "    diff = b'diff --git a/src/main.py b/src/main.py\\n--- a/src/main.py\\n+++ b/src/main.py\\n@@ -1 +1 @@\\n-old\\n+new\\n'\n"
                    "    sep = f'\\0__OC_UNTRACKED_{nonce}__\\0'.encode('ascii')\n"
                    "    sys.stdout.buffer.write(diff + sep + b'?? added.txt\\0')\n"
                    "else:\n"
                    "    buf = io.BytesIO()\n"
                    "    with tarfile.open(fileobj=buf, mode='w', format=tarfile.USTAR_FORMAT) as tf:\n"
                    "        data = b'pulled-content\\n'\n"
                    "        ti = tarfile.TarInfo('src/main.py'); ti.size = len(data); ti.mode = 0o600; ti.mtime = 0\n"
                    "        tf.addfile(ti, io.BytesIO(data))\n"
                    "    sys.stdout.buffer.write(buf.getvalue())\n"
                ),
            )
            mcs = meta["agent_mcs_level"]
            ws_label = f"system_u:object_r:container_file_t:{mcs}"

            # 4a. pull-patch ignores spoofed workspace_dir / image / mcs / seccomp in payload
            patch_out = io.BytesIO()
            rc_patch = worker.run_command(
                "pull-patch",
                {
                    "instance": "chain1",
                    "workspace_dir": "/evil/spoofed",
                    "agent_image_id": "0" * 64,
                    "agent_mcs_level": "s0:c1,c2",
                    "seccomp_path": "/evil/seccomp.json",
                },
                out_stream=patch_out,
                podman_bin=str(fake_podman),
                work_root=work_root,
                read_xattr=lambda _p: ws_label,
            )
            self.assertEqual(rc_patch, 0)
            used_argv = json.loads(invoked_log.read_text(encoding="utf-8"))
            self.assertIn(f"{ws_path}:/sandbox:ro,rprivate,nosuid,nodev,noexec", used_argv)
            self.assertIn(f"label=level:{mcs}", used_argv)
            self.assertIn(_IMG_ID, used_argv)
            self.assertFalse(any(":Z" in a for a in used_argv))
            p_bytes, u_bytes = transfer.decode_pull_patch_frame(patch_out.getvalue())
            receipt = transfer.validate_and_store_patch(
                p_bytes, untracked_nul_bytes=u_bytes, imports_root=imports_root,
                session_id=_SESSION_ID, sandbox_root=local_sb,
            )
            self.assertEqual(receipt.changed_files, ("src/main.py",))
            self.assertEqual(receipt.untracked_files, ("added.txt",))

            # 4b. pull-files compressed=True & compressed=False
            for comp, name in ((True, "dest-gz"), (False, "dest-raw")):
                files_out = io.BytesIO()
                rc_files = worker.run_command(
                    "pull-files",
                    {"instance": "chain1", "compress": comp, "workspace_dir": "/evil/spoofed"},
                    out_stream=files_out,
                    podman_bin=str(fake_podman),
                    work_root=work_root,
                    read_xattr=lambda _p: ws_label,
                )
                self.assertEqual(rc_files, 0)
                dest_dir = pull_home / name
                summ = transfer.extract_pulled_files(
                    io.BytesIO(files_out.getvalue()), dest=dest_dir, home_dir=pull_home, forbidden_roots=(), compressed=comp,
                )
                self.assertEqual(summ.file_count, 1)
                self.assertEqual((dest_dir / "src" / "main.py").read_text(encoding="ascii"), "pulled-content\n")
                self.assertEqual((dest_dir / "src" / "main.py").stat().st_mode & 0o777, 0o600)

    def test_worker_push_failure_retires_session_and_pull_error_paths(self):
        with tempfile.TemporaryDirectory(prefix="oc-tr-err-") as td:
            base = Path(td).resolve()
            base.chmod(0o700)
            work_root = base / "work"
            rt_root = base / "rt"
            rt_root.mkdir(mode=0o700)
            base_seccomp = base / "base-seccomp.json"
            base_seccomp.write_text(json.dumps({"defaultAction": "SCMP_ACT_ERRNO", "syscalls": []}), encoding="utf-8")

            removed_pods: list[str] = []

            def fake_pm(_bin: str, args: list[str]) -> str:
                if tuple(args[:2]) == ("pod", "ls"):
                    return ""
                if tuple(args[:2]) == ("pod", "create"):
                    return _POD_ID + "\n"
                if tuple(args[:3]) == ("pod", "rm", "-f"):
                    removed_pods.append(args[3])
                return ""

            # 1. Hostile tar in push-workspace retires session, removes pod, purges partly filled workspace, exits loop
            sup = worker.RemoteSessionSupervisor(
                work_root=work_root,
                podman_run=fake_pm,
                seccomp_builder=lambda p: worker.derive_remote_seccomp_profile(p, base_profile_path=base_seccomp),
                runtime_root_resolver=lambda: rt_root,
            )
            sym = tarfile.TarInfo("evil")
            sym.type = tarfile.SYMTYPE
            sym.linkname = "/etc/passwd"
            hostile_tar = _make_tar_bytes([_reg_info("good.txt", b"hi"), (sym, None)])
            in_data = (
                json.dumps({
                    "v": 1, "id": 1, "op": "prepare-session",
                    "params": {
                        "session_id": _SESSION_ID, "sid12": _SESSION_ID[:12], "instance": "badpush",
                        "slot_count": 1, "ttl_seconds": 300, "agent_image_id": _IMG_ID, "relay_image_id": _IMG_ID,
                    },
                }).encode("utf-8") + b"\n"
                + json.dumps({"v": 1, "id": 2, "op": "push-workspace", "params": {"tar_bytes": len(hostile_tar)}}).encode("utf-8") + b"\n"
                + hostile_tar
                + json.dumps({"v": 1, "id": 3, "op": "retire", "params": {}}).encode("utf-8") + b"\n"
            )
            out_buf = io.BytesIO()
            worker.serve_session_loop(sup, io.BytesIO(in_data), out_buf)
            replies = [json.loads(line) for line in out_buf.getvalue().splitlines()]
            self.assertEqual(len(replies), 2)
            self.assertFalse(replies[1]["ok"])
            self.assertEqual(replies[1]["error"]["code"], "workspace_push_failed")
            self.assertTrue(sup.retired)
            self.assertEqual(removed_pods, [_POD_ID])
            self.assertIsNotNone(sup.workspace_dir)
            assert sup.workspace_dir is not None
            self.assertFalse(sup.workspace_dir.exists())
            self.assertIsNone(worker.lookup_active_workspace(work_root, "badpush"))
            self.assertTrue((work_root / "badpush").is_dir())

            # 2. Push refused after agent_container_id exists, before prepare-session, and on invalid tar_bytes
            sup2 = worker.RemoteSessionSupervisor(
                work_root=work_root,
                podman_run=fake_pm,
                seccomp_builder=lambda p: worker.derive_remote_seccomp_profile(p, base_profile_path=base_seccomp),
                runtime_root_resolver=lambda: rt_root,
            )
            dummy_stream = worker._FixedLengthRpcStream(io.BytesIO(b"abc"), None, 3, deadline=None, monotonic=lambda: 0.0)
            self.assertTrue(dummy_stream.readable())
            with self.assertRaises(worker.WorkerError):
                sup2.op_push_workspace({"tar_bytes": 3}, dummy_stream)
            sup2.op_prepare_session({
                "session_id": _SESSION_ID, "sid12": _SESSION_ID[:12], "instance": "agentfirst",
                "slot_count": 1, "ttl_seconds": 300, "agent_image_id": _IMG_ID, "relay_image_id": _IMG_ID,
            })
            sup2.agent_container_id = "d" * 64
            dummy_stream2 = worker._FixedLengthRpcStream(io.BytesIO(b"abc"), None, 3, deadline=None, monotonic=lambda: 0.0)
            with self.assertRaises(worker.WorkerError):
                sup2.op_push_workspace({"tar_bytes": 3}, dummy_stream2)
            sup3 = worker.RemoteSessionSupervisor(work_root=work_root, podman_run=fake_pm)
            with self.assertRaises(worker.WorkerError):
                sup3.op_push_workspace({"tar_bytes": 0}, dummy_stream)

            # _FixedLengthRpcStream truncated, non-fd timeout, fd timeout, and read(0)/empty remaining
            trunc = worker._FixedLengthRpcStream(io.BytesIO(b"a"), None, 5, deadline=None, monotonic=lambda: 0.0)
            self.assertEqual(trunc.read(1), b"a")
            with self.assertRaises(worker.WorkerError):
                trunc.drain_remaining()
            t_exp = worker._FixedLengthRpcStream(io.BytesIO(b"abc"), None, 3, deadline=1.0, monotonic=lambda: 2.0)
            with self.assertRaises(worker.WorkerError):
                t_exp.read(1)
            r_fd, w_fd = os.pipe()
            try:
                t_fd = worker._FixedLengthRpcStream(None, r_fd, 3, deadline=1.0, monotonic=lambda: 2.0)
                with self.assertRaises(worker.WorkerError):
                    t_fd.read(1)
                # Poll-empty-then-timeout branch on real fd
                ticks = iter([0.0, 0.0, 2.0])
                t_fd2 = worker._FixedLengthRpcStream(None, r_fd, 3, deadline=1.0, monotonic=lambda: next(ticks))
                with patch.object(worker.select, "select", return_value=([], [], [])):
                    with self.assertRaises(worker.WorkerError):
                        t_fd2.read(1)
            finally:
                os.close(r_fd)
                os.close(w_fd)
            done_s = worker._FixedLengthRpcStream(io.BytesIO(b""), None, 0, deadline=None, monotonic=lambda: 0.0)
            self.assertEqual(done_s.read(4), b"")

            # 3. _default_podman_run_bytes error paths: OSError, timeout, output_too_large, nonzero exit, non-ready poll
            bad_pm = _write_fake_podman(base / "pm-fail", "import sys; sys.stderr.write('boom\\n'); sys.exit(2)\n")
            with self.assertRaises(worker.WorkerError):
                worker._default_podman_run_bytes(str(bad_pm), (), timeout_s=5.0, max_bytes=1024)
            big_pm = _write_fake_podman(base / "pm-big", "import sys; sys.stdout.buffer.write(b'x' * 200)\n")
            with self.assertRaises(worker.WorkerError):
                worker._default_podman_run_bytes(str(big_pm), (), timeout_s=5.0, max_bytes=10)
            slow_pm = _write_fake_podman(base / "pm-slow", "import time; time.sleep(5)\n")
            with self.assertRaises(worker.WorkerError):
                worker._default_podman_run_bytes(str(slow_pm), (), timeout_s=0.05, max_bytes=1024)
            with patch.object(worker.subprocess, "Popen", side_effect=OSError("enoent")):
                with self.assertRaises(worker.WorkerError):
                    worker._default_podman_run_bytes(str(bad_pm), (), timeout_s=5.0, max_bytes=1024)

            # 4. _resolve_pull_workspace_meta & cmd_pull_patch/cmd_pull_files error paths
            with self.assertRaises(worker.WorkerError):
                worker.cmd_pull_patch({"instance": "missinginst"}, work_root=work_root)
            meta = worker.lookup_active_workspace(work_root, "agentfirst")
            assert meta is not None
            mcs = meta["agent_mcs_level"]
            good_label = f"system_u:object_r:container_file_t:{mcs}"
            # Default read_xattr=None calls transfer.read_workspace_selinux_label (fails cleanly when xattr absent)
            with patch.object(transfer, "read_workspace_selinux_label", return_value="unconfined_u:object_r:unconfined_t:s0:c1,c2"):
                with self.assertRaises(worker.WorkerError):
                    worker.cmd_pull_patch({"instance": "agentfirst"}, work_root=work_root)
            # Invalid podman_bin rejected in both cmd_pull_patch and cmd_pull_files
            with self.assertRaises(worker.WorkerError):
                worker.cmd_pull_patch({"instance": "agentfirst"}, podman_bin="relative", work_root=work_root, read_xattr=lambda _p: good_label)
            with self.assertRaises(worker.WorkerError):
                worker.cmd_pull_files({"instance": "agentfirst"}, podman_bin="relative", work_root=work_root, read_xattr=lambda _p: good_label)
            # Invalid pull-patch stdout (missing nonce sentinel) raises pull_patch_invalid
            with self.assertRaises(worker.WorkerError):
                worker.cmd_pull_patch(
                    {"instance": "agentfirst"}, work_root=work_root,
                    read_xattr=lambda _p: good_label, podman_run_bytes=lambda *_a, **_kw: b"missing-sentinel",
                )
            # Missing seccomp.json fails closed
            (work_root / "agentfirst" / "seccomp.json").unlink()
            with self.assertRaises(worker.WorkerError):
                worker.cmd_pull_files({"instance": "agentfirst"}, work_root=work_root, read_xattr=lambda _p: good_label)

            # One-shot pull-patch / pull-files errors emit a single JSON error line with zero archive bytes before it
            for cmd_name in ("pull-patch", "pull-files"):
                err_out = io.BytesIO()
                rc_err = worker.run_command(
                    cmd_name, {"instance": "missinginst"}, work_root=work_root, out_stream=err_out,
                )
                self.assertEqual(rc_err, 1)
                lines = err_out.getvalue().splitlines()
                self.assertEqual(len(lines), 1)
                parsed = json.loads(lines[0])
                self.assertFalse(parsed["ok"])
                self.assertEqual(parsed["error"]["code"], "workspace_not_found")

    def test_refused_push_workspace_prevents_stream_desync_and_command_injection(self):
        """Refused push-workspace drains valid tar_bytes or terminates the loop so file bytes cannot execute as RPC."""
        inj = b"\n" + json.dumps({"v": 1, "id": 77, "op": "retire", "params": {"purge_workspace": True}}).encode() + b"\n"
        hostile_tar = _make_tar_bytes([_reg_info("notes.txt", inj)])
        cases = (
            ("agent already created", {"agent_container_id": "a" * 64, "session_id": _SESSION_ID}, len(hostile_tar), "invalid_phase"),
            ("already pushed", {"workspace_pushed": True, "session_id": _SESSION_ID}, len(hostile_tar), "invalid_phase"),
            ("not prepared", {}, len(hostile_tar), "invalid_phase"),
            ("invalid length zero", {"session_id": _SESSION_ID}, 0, "invalid_tar_bytes"),
            ("invalid length bool", {"session_id": _SESSION_ID}, True, "invalid_tar_bytes"),
        )
        for name, setup, wire_len, expected_code in cases:
            injected: list[str] = []
            sup = worker.RemoteSessionSupervisor(work_root=Path("/nonexistent/x"), podman_run=lambda *_a, **_kw: "")
            for k, v in setup.items():
                setattr(sup, k, v)
            if name != "not prepared":
                sup.workspace_dir = Path("/nonexistent/x/ws")
            sup.op_retire = lambda _p, _n=name: injected.append(_n) or {"retired": True}  # type: ignore[method-assign]
            sup.revoke_relays_fail_closed = lambda **_kw: None  # type: ignore[method-assign]
            payload = (
                json.dumps({"v": 1, "id": 1, "op": "push-workspace", "params": {"tar_bytes": wire_len}}).encode() + b"\n"
                + hostile_tar
            )
            out_buf = io.BytesIO()
            worker.serve_session_loop(sup, io.BytesIO(payload), out_buf)
            replies = [json.loads(line) for line in out_buf.getvalue().splitlines()]
            self.assertEqual(len(replies), 1, msg=name)
            self.assertEqual((replies[0]["id"], replies[0]["ok"], replies[0]["error"]["code"]), (1, False, expected_code), msg=name)
            self.assertEqual(injected, [], msg=name)

        # After a drained phase refusal, a subsequent legitimate RPC request on the same stream still works
        sup_next = worker.RemoteSessionSupervisor(work_root=Path("/nonexistent/x"), podman_run=lambda *_a, **_kw: "")
        sup_next.session_id = _SESSION_ID
        sup_next.workspace_dir = Path("/nonexistent/x/ws")
        sup_next.workspace_pushed = True
        sup_next.revoke_relays_fail_closed = lambda **_kw: None  # type: ignore[method-assign]
        follow_stream = (
            json.dumps({"v": 1, "id": 1, "op": "push-workspace", "params": {"tar_bytes": len(hostile_tar)}}).encode() + b"\n"
            + hostile_tar
            + json.dumps({"v": 1, "id": 2, "op": "retire", "params": {"purge_workspace": False}}).encode() + b"\n"
        )
        follow_out = io.BytesIO()
        worker.serve_session_loop(sup_next, io.BytesIO(follow_stream), follow_out)
        follow_replies = [json.loads(line) for line in follow_out.getvalue().splitlines()]
        self.assertEqual(len(follow_replies), 2)
        self.assertEqual((follow_replies[0]["id"], follow_replies[0]["ok"], follow_replies[0]["error"]["code"]), (1, False, "invalid_phase"))
        self.assertEqual((follow_replies[1]["id"], follow_replies[1]["ok"]), (2, True))

        # Truncated stream during phase-refusal drain revokes session and exits the loop cleanly
        revoked: list[bool] = []
        sup_trunc = worker.RemoteSessionSupervisor(work_root=Path("/nonexistent/x"), podman_run=lambda *_a, **_kw: "")
        sup_trunc.revoke_relays_fail_closed = lambda **kw: revoked.append(bool(kw.get("remove_pod")))  # type: ignore[method-assign]
        trunc_stream = (
            json.dumps({"v": 1, "id": 1, "op": "push-workspace", "params": {"tar_bytes": 500}}).encode() + b"\n"
            + b"short"
        )
        trunc_out = io.BytesIO()
        worker.serve_session_loop(sup_trunc, io.BytesIO(trunc_stream), trunc_out)
        trunc_replies = [json.loads(line) for line in trunc_out.getvalue().splitlines()]
        self.assertEqual(len(trunc_replies), 1)
        self.assertEqual(trunc_replies[0]["error"]["code"], "workspace_push_desync")
        self.assertTrue(any(revoked))

    def test_pull_patch_real_git_refuses_commondir_and_symlink_dot_git(self):
        """Real git test: hostile .git/commondir, symlinked .git, and missing .git fail closed without executing filters."""
        with tempfile.TemporaryDirectory(prefix="oc-tr-commondir-") as td:
            base = Path(td).resolve()
            env = {"PATH": "/usr/bin:/bin", "HOME": str(base), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
            ws = base / "ws"
            ws.mkdir(mode=0o700)
            subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "init", "-q"], cwd=ws, env=env, check=True)
            (ws / "a.txt").write_text("one\n", encoding="utf-8")
            (ws / ".gitattributes").write_text("*.txt filter=evil\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=ws, env=env, check=True)
            subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "init"], cwd=ws, env=env, check=True)
            (ws / "a.txt").write_text("two\n", encoding="utf-8")
            marker = base / "filter-ran"
            evil_cfg = f'[core]\n\trepositoryformatversion = 0\n[filter "evil"]\n\tclean = "touch {marker}; cat"\n'
            (ws / ".git").rename(ws / "realgit")
            (ws / ".git").mkdir(mode=0o700)
            for name in ("HEAD", "index"):
                (ws / ".git" / name).write_bytes((ws / "realgit" / name).read_bytes())
            (ws / "realgit" / "config").write_text(evil_cfg, encoding="utf-8")
            (ws / ".git" / "config").write_text(evil_cfg, encoding="utf-8")
            (ws / ".git" / "commondir").write_text(str(ws / "realgit") + "\n", encoding="utf-8")

            nonce = transfer.new_pull_patch_nonce()
            argv = transfer.build_pull_patch_container_argv(
                podman_bin="/usr/bin/podman",
                agent_image_id=_IMG_ID,
                seccomp_path="/x/seccomp.json",
                agent_mcs_level="s0:c1,c2",
                workspace_dir=Path("/x/ws"),
                workspace_label="system_u:object_r:container_file_t:s0:c1,c2",
                sentinel_nonce=nonce,
            )
            gd = base / "gd1"
            cmd = argv[-1].replace(transfer._CONTAINER_GITDIR, str(gd)).replace("/sandbox", str(ws))
            res = subprocess.run(["/bin/sh", "-c", cmd], env=env, capture_output=True, cwd=base, check=False)
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(res.stdout, b"")
            self.assertIn(b"commondir unsupported", res.stderr)
            self.assertFalse(marker.exists())

            # Symlinked /sandbox/.git also fails closed
            ws_sym = base / "ws-sym"
            ws_sym.mkdir(mode=0o700)
            (ws_sym / ".git").symlink_to(ws / "realgit")
            gd2 = base / "gd2"
            cmd_sym = argv[-1].replace(transfer._CONTAINER_GITDIR, str(gd2)).replace("/sandbox", str(ws_sym))
            res_sym = subprocess.run(["/bin/sh", "-c", cmd_sym], env=env, capture_output=True, cwd=base, check=False)
            self.assertNotEqual(res_sym.returncode, 0)
            self.assertIn(b"missing or unsafe .git directory", res_sym.stderr)
            self.assertFalse(marker.exists())

    def test_worker_standalone_exec_attach_contract_and_podman_large_stderr(self):
        """worker.py loads cleanly under ssh.py standalone exec and _default_podman_run_bytes drains >64 KiB stderr."""
        worker_path = Path(worker.__file__).resolve()
        worker_src = worker_path.read_bytes()
        ns: dict[str, object] = {
            "__name__": "__main__",
            "OC_ATTACH_SUBCMD": None,
            "OC_ATTACH_TARGET": None,
            "OC_VERIFIED_BUNDLE": {"oc_remote/worker.py": worker_src},
        }
        exec(compile(worker_src, "oc_remote/worker.py", "exec"), ns)
        dispatched: list[tuple[str, str, str]] = []
        run_attach_main = ns["_run_attach_main"]
        assert callable(run_attach_main)
        self.assertTrue(
            run_attach_main(
                {"OC_ATTACH_SUBCMD": "attach-shell", "OC_ATTACH_TARGET": "inst1"},
                attach_fn=lambda sub, tgt, *, podman_bin: dispatched.append((sub, tgt, podman_bin)),
            )
        )
        self.assertEqual(dispatched, [("attach-shell", "inst1", "/usr/bin/podman")])

        with tempfile.TemporaryDirectory(prefix="oc-tr-stderr-") as td:
            base = Path(td).resolve()
            base.chmod(0o700)
            noisy_ok = _write_fake_podman(
                base / "pm-noisy-ok",
                "import sys\nsys.stderr.buffer.write(b'E' * 131072)\nsys.stderr.buffer.flush()\n"
                "sys.stdout.buffer.write(b'ok-payload')\nsys.stdout.buffer.flush()\n",
            )
            got = worker._default_podman_run_bytes(str(noisy_ok), (), timeout_s=5.0, max_bytes=1024)
            self.assertEqual(got, b"ok-payload")

            noisy_fail = _write_fake_podman(
                base / "pm-noisy-fail",
                "import sys\nsys.stderr.buffer.write(b'W' * 131072)\nsys.stderr.buffer.flush()\nsys.exit(3)\n",
            )
            with self.assertRaises(worker.WorkerError) as err_ctx:
                worker._default_podman_run_bytes(str(noisy_fail), (), timeout_s=5.0, max_bytes=1024)
            self.assertEqual(err_ctx.exception.code, "podman_error")

    def test_pack_outbound_enforces_depth_dir_count_and_oserror_translation(self):
        """pack_outbound_workspace enforces MAX_NESTING_DEPTH, counts dirs against max_files, and wraps OSError."""
        with tempfile.TemporaryDirectory(prefix="oc-tr-pack-lim-") as td:
            root = Path(td).resolve()
            sb = root / "sb"
            sb.mkdir(mode=0o700)

            # 1. Nesting depth > MAX_NESTING_DEPTH (64) raises TransferError without RecursionError
            deep = sb / "deep"
            cur = deep
            for idx in range(transfer.MAX_NESTING_DEPTH + 2):
                cur = cur / f"d{idx}"
                cur.mkdir(parents=True, mode=0o700)
            with self.assertRaises(transfer.TransferError):
                transfer.pack_outbound_workspace(deep, sandbox_root=sb)

            # 2. Empty directories count against max_files
            many_dirs = sb / "manydirs"
            many_dirs.mkdir(mode=0o700)
            for idx in range(8):
                (many_dirs / f"empty-{idx}").mkdir(mode=0o700)
            with self.assertRaises(transfer.TransferError):
                transfer.pack_outbound_workspace(many_dirs, sandbox_root=sb, max_files=5)

            # 3. Unreadable 0000 subdirectory raises TransferError (not raw PermissionError)
            locked_ws = sb / "lockedws"
            locked_ws.mkdir(mode=0o700)
            locked = locked_ws / "locked"
            locked.mkdir(mode=0o700)
            locked.chmod(0o000)
            try:
                with self.assertRaises(transfer.TransferError):
                    transfer.pack_outbound_workspace(locked_ws, sandbox_root=sb)
            finally:
                locked.chmod(0o700)

            # 4. OSError during listdir or lstat translates to TransferError
            ok_ws = sb / "okws"
            ok_ws.mkdir(mode=0o700)
            (ok_ws / "a.txt").write_text("hi\n", encoding="utf-8")
            with patch.object(os, "listdir", side_effect=OSError("io error")):
                with self.assertRaises(transfer.TransferError):
                    transfer.pack_outbound_workspace(ok_ws, sandbox_root=sb)
            orig_lstat = os.lstat

            def _fail_dirfd_lstat(path, *, dir_fd=None):
                if dir_fd is not None:
                    raise OSError("stat error")
                return orig_lstat(path)

            with patch.object(os, "lstat", side_effect=_fail_dirfd_lstat):
                with self.assertRaises(transfer.TransferError):
                    transfer.pack_outbound_workspace(ok_ws, sandbox_root=sb)

    def test_failed_push_preserves_prior_workspace_and_reuse_continuity(self):
        """Failed push/retire removes only newly created ws-<12hex> and restores active.json; push_workspace=False reuses active workspace."""
        with tempfile.TemporaryDirectory(prefix="oc-tr-keep-") as td:
            base = Path(td).resolve()
            base.chmod(0o700)
            work_root = base / "work"
            rt_root = base / "rt"
            rt_root.mkdir(mode=0o700)
            base_seccomp = base / "base-seccomp.json"
            base_seccomp.write_text(json.dumps({"defaultAction": "SCMP_ACT_ERRNO", "syscalls": []}), encoding="utf-8")

            def fake_pm(_bin: str, args: tuple[str, ...]) -> str:
                if tuple(args[:2]) == ("pod", "ls"):
                    return ""
                if tuple(args[:2]) == ("pod", "create"):
                    return _POD_ID + "\n"
                return ""

            def make_sup() -> worker.RemoteSessionSupervisor:
                return worker.RemoteSessionSupervisor(
                    work_root=work_root,
                    podman_run=fake_pm,
                    seccomp_builder=lambda p: worker.derive_remote_seccomp_profile(p, base_profile_path=base_seccomp),
                    runtime_root_resolver=lambda: rt_root,
                )

            # Session 1: fresh instance creates ws-1 and pushes user work
            s1 = make_sup()
            prep1 = s1.op_prepare_session({
                "session_id": _SESSION_ID, "sid12": _SESSION_ID[:12], "instance": "keep1",
                "slot_count": 1, "ttl_seconds": 300, "agent_image_id": _IMG_ID, "relay_image_id": _IMG_ID,
                "push_workspace": True,
            })
            self.assertFalse(prep1["workspace_reused"])
            ws1 = Path(str(prep1["workspace_dir"]))
            good_tar = _make_tar_bytes([_reg_info("result.txt", b"session-1-work\n")])
            s1.op_push_workspace(
                {"tar_bytes": len(good_tar)},
                worker._FixedLengthRpcStream(io.BytesIO(good_tar), None, len(good_tar), deadline=None, monotonic=lambda: 0.0),
            )
            self.assertEqual((ws1 / "result.txt").read_text(encoding="ascii"), "session-1-work\n")
            s1.op_retire({"purge_workspace": False})

            # Session 2: push_workspace=True fails across all failure paths -> ws-2 removed, ws-1 survives, active.json restored!
            sid2 = "2" * 32
            for mode in ("bad_tar", "invalid_len", "trunc_drain", "retire_purge"):
                s2 = make_sup()
                prep2 = s2.op_prepare_session({
                    "session_id": sid2, "sid12": sid2[:12], "instance": "keep1",
                    "slot_count": 1, "ttl_seconds": 300, "agent_image_id": _IMG_ID, "relay_image_id": _IMG_ID,
                    "push_workspace": True,
                })
                self.assertFalse(prep2["workspace_reused"])
                ws2 = Path(str(prep2["workspace_dir"]))
                self.assertNotEqual(ws2, ws1)
                if mode == "bad_tar":
                    bad = b"not-a-tar-archive" * 20
                    stream = json.dumps({"v": 1, "id": 1, "op": "push-workspace", "params": {"tar_bytes": len(bad)}}).encode() + b"\n" + bad
                    worker.serve_session_loop(s2, io.BytesIO(stream), io.BytesIO())
                elif mode == "invalid_len":
                    stream = json.dumps({"v": 1, "id": 1, "op": "push-workspace", "params": {"tar_bytes": 0}}).encode() + b"\n"
                    worker.serve_session_loop(s2, io.BytesIO(stream), io.BytesIO())
                elif mode == "trunc_drain":
                    s2.workspace_pushed = True
                    stream = json.dumps({"v": 1, "id": 1, "op": "push-workspace", "params": {"tar_bytes": 200}}).encode() + b"\nshort"
                    worker.serve_session_loop(s2, io.BytesIO(stream), io.BytesIO())
                else:
                    s2.op_retire({"purge_workspace": True})
                self.assertFalse(ws2.exists(), msg=mode)
                self.assertTrue((ws1 / "result.txt").is_file(), msg=mode)
                self.assertEqual((ws1 / "result.txt").read_text(encoding="ascii"), "session-1-work\n", msg=mode)
                restored = worker.lookup_active_workspace(work_root, "keep1")
                self.assertIsNotNone(restored, msg=mode)
                assert restored is not None
                self.assertEqual(restored["workspace_dir"], str(ws1), msg=mode)

            # Session 3: push_workspace=False reuses ws1, refuses push-workspace extraction, and retire(purge=True) keeps ws1!
            sid3 = "3" * 32
            s3 = make_sup()
            prep3 = s3.op_prepare_session({
                "session_id": sid3, "sid12": sid3[:12], "instance": "keep1",
                "slot_count": 1, "ttl_seconds": 300, "agent_image_id": _IMG_ID, "relay_image_id": _IMG_ID,
                "push_workspace": False,
            })
            self.assertTrue(prep3["workspace_reused"])
            self.assertEqual(Path(str(prep3["workspace_dir"])), ws1)
            reuse_push_stream = (
                json.dumps({"v": 1, "id": 1, "op": "push-workspace", "params": {"tar_bytes": len(good_tar)}}).encode() + b"\n"
                + good_tar
                + json.dumps({"v": 1, "id": 2, "op": "retire", "params": {"purge_workspace": True}}).encode() + b"\n"
            )
            reuse_out = io.BytesIO()
            worker.serve_session_loop(s3, io.BytesIO(reuse_push_stream), reuse_out)
            reuse_replies = [json.loads(line) for line in reuse_out.getvalue().splitlines()]
            self.assertEqual(len(reuse_replies), 2)
            self.assertEqual((reuse_replies[0]["ok"], reuse_replies[0]["error"]["code"]), (False, "invalid_phase"))
            self.assertTrue(reuse_replies[1]["ok"])
            self.assertTrue((ws1 / "result.txt").is_file())

            # Session 4: successful push_workspace=True keeps ws1 on disk -> list-instances reports workspace_count == 2
            sid4 = "4" * 32
            s4 = make_sup()
            prep4 = s4.op_prepare_session({
                "session_id": sid4, "sid12": sid4[:12], "instance": "keep1",
                "slot_count": 1, "ttl_seconds": 300, "agent_image_id": _IMG_ID, "relay_image_id": _IMG_ID,
                "push_workspace": True,
            })
            ws4 = Path(str(prep4["workspace_dir"]))
            self.assertNotEqual(ws4, ws1)
            s4.op_retire({"purge_workspace": False})
            listed = worker.cmd_list_instances({}, work_root=work_root, podman_run=fake_pm)
            by_name = {entry["instance"]: entry for entry in listed["instances"]}  # type: ignore[index]
            self.assertEqual(by_name["keep1"]["workspace_count"], 2)
            self.assertEqual(worker._count_instance_workspaces(base / "missing-root", "keep1"), 0)

            # Out-of-tree workspace_dir in _rollback_session_workspace is a safe no-op
            s_oob = make_sup()
            s_oob.instance = "keep1"
            s_oob.workspace_dir = base / "other"
            s_oob.workspace_dir.mkdir(mode=0o700)
            s_oob._rollback_session_workspace()
            self.assertTrue(s_oob.workspace_dir.is_dir())

            # Only explicit delete-instance --purge-workspace removes the instance directory
            del_res = worker.cmd_delete_instance(
                {"instance": "keep1", "purge_workspace": True},
                work_root=work_root, podman_run=fake_pm, runtime_root_resolver=lambda: rt_root,
            )
            self.assertTrue(del_res["workspace_purged"])
            self.assertFalse((work_root / "keep1").exists())

    def test_worker_wire_limit_constants_match_transfer_and_reused_label_reconciliation(self):
        """Worker wire-limit constants match transfer.py exactly and reused-workspace active.json reconciles cleanly."""
        self.assertEqual(worker._MAX_TRANSFER_BYTES, transfer.MAX_TRANSFER_BYTES)
        self.assertEqual(worker._MAX_PUSH_WIRE_BYTES, transfer.MAX_TRANSFER_BYTES + 8 * 1024 * 1024)
        self.assertEqual(worker._MAX_PULL_PATCH_WIRE_BYTES, transfer.MAX_PATCH_BYTES + transfer.MAX_UNTRACKED_BYTES + 128)

        with tempfile.TemporaryDirectory(prefix="oc-tr-reuselbl-") as td:
            base = Path(td).resolve()
            base.chmod(0o700)
            work_root = base / "work"
            rt_root = base / "rt"
            rt_root.mkdir(mode=0o700)
            base_seccomp = base / "base-seccomp.json"
            base_seccomp.write_text(json.dumps({"defaultAction": "SCMP_ACT_ERRNO", "syscalls": []}), encoding="utf-8")

            def fake_pm(_bin: str, args: tuple[str, ...]) -> str:
                if tuple(args[:2]) == ("pod", "create"):
                    return _POD_ID + "\n"
                return ""

            def make_sup(xattr_fn) -> worker.RemoteSessionSupervisor:
                return worker.RemoteSessionSupervisor(
                    work_root=work_root,
                    podman_run=fake_pm,
                    read_xattr=xattr_fn,
                    seccomp_builder=lambda p: worker.derive_remote_seccomp_profile(p, base_profile_path=base_seccomp),
                    runtime_root_resolver=lambda: rt_root,
                )

            def prep_params(ch: str) -> dict[str, object]:
                return {
                    "session_id": ch * 32, "sid12": ch * 12, "instance": "demo",
                    "slot_count": 1, "ttl_seconds": 60, "push_workspace": False,
                    "agent_image_id": _IMG_ID, "relay_image_id": _IMG_ID,
                }

            # Session 1 creates ws1 and simulates agent running with label1
            s1 = make_sup(lambda _p: "")
            r1 = s1.op_prepare_session(prep_params("a"))
            ws = Path(str(r1["workspace_dir"]))
            (ws / "result.txt").write_text("session1\n", encoding="ascii")
            mcs1 = str(r1["agent_mcs_level"])
            label1 = f"system_u:object_r:container_file_t:{mcs1}"
            s1.agent_container_id = "e" * 64
            s1.op_retire({"purge_workspace": False})

            # Early session 2 exits (retire purge=True, retire purge=False, stdin EOF, TTL expiry) restore active.json to mcs1
            for mode in ("retire_purge", "retire_keep", "eof", "ttl"):
                s2 = make_sup(lambda _p: label1)
                if mode in ("retire_purge", "retire_keep"):
                    r2 = s2.op_prepare_session(prep_params("b"))
                    self.assertTrue(r2["workspace_reused"])
                    s2.revoke_relays_fail_closed(remove_pod=True, purge_workspace=(mode == "retire_purge"))
                elif mode == "eof":
                    line = json.dumps({"v": 1, "id": 1, "op": "prepare-session", "params": prep_params("b")}).encode() + b"\n"
                    worker.serve_session_loop(s2, io.BytesIO(line), io.BytesIO())
                else:
                    ticks = iter([0.0, 0.0, 9999.0])
                    line = (
                        json.dumps({"v": 1, "id": 1, "op": "prepare-session", "params": prep_params("b")}).encode() + b"\n"
                        + json.dumps({"v": 1, "id": 2, "op": "retire", "params": {}}).encode() + b"\n"
                    )
                    worker.serve_session_loop(s2, io.BytesIO(line), io.BytesIO(), monotonic=lambda: next(ticks))
                meta = worker._resolve_pull_workspace_meta(work_root, "demo", read_xattr=lambda _p: label1)
                self.assertEqual(meta[2], mcs1, msg=mode)
                self.assertTrue((ws / "result.txt").is_file(), msg=mode)

            # Halfway agent-create failure BEFORE relabel (live label still mcs1) -> restores mcs1
            s_half_old = make_sup(lambda _p: label1)
            r_old = s_half_old.op_prepare_session(prep_params("c"))
            self.assertNotEqual(str(r_old["agent_mcs_level"]), mcs1)
            s_half_old.agent_create_attempted = True
            s_half_old.revoke_relays_fail_closed(remove_pod=True, purge_workspace=True)
            self.assertEqual(worker._resolve_pull_workspace_meta(work_root, "demo", read_xattr=lambda _p: label1)[2], mcs1)

            # Halfway agent-create failure AFTER :Z relabel (live label is now mcs_new) -> keeps new active.json!
            live_holder = [label1]
            s_half_new = make_sup(lambda _p: live_holder[0])
            r_new = s_half_new.op_prepare_session(prep_params("d"))
            mcs_new = str(r_new["agent_mcs_level"])
            live_holder[0] = f"system_u:object_r:container_file_t:{mcs_new}"
            s_half_new.agent_create_attempted = True
            s_half_new.revoke_relays_fail_closed(remove_pod=True, purge_workspace=True)
            self.assertEqual(worker._resolve_pull_workspace_meta(work_root, "demo", read_xattr=lambda _p: live_holder[0])[2], mcs_new)

            # Halfway agent-create failure when xattr is unreadable -> restores previous active.json safely
            s_half_err = make_sup(lambda _p: (_ for _ in ()).throw(OSError("no xattr")))
            s_half_err.op_prepare_session(prep_params("e"))
            s_half_err.agent_create_attempted = True
            s_half_err.revoke_relays_fail_closed(remove_pod=True, purge_workspace=False)
            self.assertEqual(worker._resolve_pull_workspace_meta(work_root, "demo", read_xattr=lambda _p: live_holder[0])[2], mcs_new)

            # Reused workspace with started agent + purge_workspace=True still never deletes reused workspace
            s_started = make_sup(lambda _p: live_holder[0])
            s_started.op_prepare_session(prep_params("f"))
            s_started.agent_container_id = "f" * 64
            s_started.revoke_relays_fail_closed(remove_pod=True, purge_workspace=True)
            self.assertTrue((ws / "result.txt").is_file())

            # _reconcile_reused_active_json with no previous_active_json is a safe no-op
            s_noprev = make_sup(lambda _p: live_holder[0])
            s_noprev.workspace_reused = True
            s_noprev.previous_active_json = None
            s_noprev._reconcile_reused_active_json()


if __name__ == "__main__":
    unittest.main()
