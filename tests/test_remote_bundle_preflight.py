"""Offline tests for single-source templates, remote bundle, and remote preflight."""

import ast
import base64
import errno
import fcntl
from dataclasses import dataclass
import gzip
from hashlib import sha256
import inspect
import io
import json
import os
from pathlib import Path
import runpy
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest import mock
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from oc_remote import bundle, image_builder, image_ledger, preflight, session, ssh, templates, worker
from oc_remote.config import RemoteProfile
from tests.fixtures.seccomp_profile import guard_real_accounts

setUpModule = guard_real_accounts

_BUNDLE_FOLDER_CASES = (
    ("home", "", "~", 0o770, "go-w"),
    ("local", ".local", "~/.local", 0o770, "go-w"),
    ("share", ".local/share", "~/.local/share", 0o702, "go-w"),
    ("state", ".local/share/oc-sandbox-remote", "~/.local/share/oc-sandbox-remote", 0o750, "0700"),
    ("bundles", ".local/share/oc-sandbox-remote/bundles", "~/.local/share/oc-sandbox-remote/bundles", 0o755, "0700"),
)


def _wrong_bundle_owner_prelude(path: Path) -> str:
    return (
        "import os, types\n"
        "original_fstat = os.fstat\n"
        "def fstat_with_other_owner(fd):\n"
        "    info = original_fstat(fd)\n"
        f"    if os.readlink('/proc/self/fd/' + str(fd)) == {str(path.resolve())!r}:\n"
        "        return types.SimpleNamespace(st_mode=info.st_mode, st_uid=os.geteuid() + 1)\n"
        "    return info\n"
        "os.fstat = fstat_with_other_owner\n"
    )


def _btrfs_stage_listing(os_module):
    """Model the first listing of a staging directory using its state at open."""
    real_open, real_listdir = os_module.open, os_module.listdir
    initial_entries = {}

    def snapshot_open(path, flags, mode=0o777, *, dir_fd=None):
        fd = real_open(path, flags, mode, dir_fd=dir_fd)
        initial_entries.pop(fd, None)
        if flags & os_module.O_DIRECTORY and isinstance(path, str) and path.startswith(".stage-"):
            initial_entries[fd] = real_listdir(fd)
        return fd

    def snapshot_listdir(path):
        if isinstance(path, int) and path in initial_entries:
            return initial_entries.pop(path)
        return real_listdir(path)

    return snapshot_open, snapshot_listdir


# Pinned SHA-256 digests of the original inline heredocs in oc-sandbox before template extraction.
# Proves local builds emit byte-identical Containerfiles, configs, and image hashes.
EXPECTED_LOCAL_TEMPLATE_SHA256 = {
    "Containerfile.agent": "57a93f1a170f489d09b645310f0f5b58c9d9fdd636b140937d425d4b196e21fc",
    "Containerfile.chromium": "8c5acfce1e347bde18895ef41c48c9a8b39a178474065e33113e7c346713e5af",
    "Containerfile.relay": "66dccfd43c54084d9be2ff293bd6cb4b917ee9d647ec251dfa6568420d093042",
    "bridge-open": "0c31a1fdfb94f16d0275d2ddc7e3e4fa31c53393fd655b4021bb7e0ccad038ea",
    "opencode-sandbox.json": "70a1c16ec284e2c077d6bcb9798157e708c9bdda4cdcce7f822a4e75a44a8d37",
    "zshrc": "cb33e38cda75f329f4b6a0b8b8c9a26a4e41602230d18311d9aba6b90ff599ba",
}


class TemplateParityTests(unittest.TestCase):
    def test_local_templates_and_cli_emit_byte_identical_content_and_hashes(self) -> None:
        self.assertEqual(set(templates.LOCAL_TEMPLATES), set(EXPECTED_LOCAL_TEMPLATE_SHA256))
        emitted: dict[str, bytes] = {}
        for name, expected_sha in EXPECTED_LOCAL_TEMPLATE_SHA256.items():
            text = templates.emit_local_template(name)
            self.assertEqual(sha256(text.encode("utf-8")).hexdigest(), expected_sha, name)
            proc = subprocess.run(
                [sys.executable, "-IB", str(ROOT / "oc_remote/templates.py"), "emit", name],
                capture_output=True,
                check=True,
                timeout=10,
            )
            self.assertEqual(proc.stdout, text.encode("utf-8"))
            emitted[name] = proc.stdout

        # Verify oc-sandbox's exact image-hash formulas stay unchanged.
        receipt = templates.REMOTE_OHMYZSH_RECEIPT.encode("utf-8")
        gitconfig = templates.REMOTE_GITCONFIG.encode("utf-8")
        gitignore = b""
        upd = (ROOT / "oc-opencode-update.py").read_bytes()
        run_py = (ROOT / "oc-opencode-run.py").read_bytes()
        agent_hash = sha256(
            emitted["Containerfile.agent"]
            + receipt
            + emitted["zshrc"]
            + gitconfig
            + gitignore
            + emitted["bridge-open"]
            + emitted["opencode-sandbox.json"]
            + upd
            + run_py
        ).hexdigest()
        agent_hash_direct = sha256(
            templates.CONTAINERFILE_AGENT.encode("utf-8")
            + receipt
            + templates.ZSHRC.encode("utf-8")
            + gitconfig
            + gitignore
            + templates.BRIDGE_OPEN_LOCAL.encode("utf-8")
            + templates.OPENCODE_SANDBOX_LOCAL_JSON.encode("utf-8")
            + upd
            + run_py
        ).hexdigest()
        self.assertEqual(agent_hash, agent_hash_direct)
        self.assertEqual(
            sha256(emitted["Containerfile.chromium"]).hexdigest(),
            EXPECTED_LOCAL_TEMPLATE_SHA256["Containerfile.chromium"],
        )
        self.assertEqual(
            sha256(emitted["Containerfile.relay"]).hexdigest(),
            EXPECTED_LOCAL_TEMPLATE_SHA256["Containerfile.relay"],
        )

    def test_template_cli_errors_runpy_main_and_nofollow_fifo_caps(self) -> None:
        self.assertTrue(templates._REG_OPEN_FLAGS & os.O_NONBLOCK)
        self.assertTrue(templates._REG_OPEN_FLAGS & os.O_CLOEXEC)
        self.assertTrue(templates._DIR_OPEN_FLAGS & os.O_CLOEXEC)

        stderr = io.StringIO()
        with patch("sys.stderr", stderr):
            self.assertEqual(templates.main(["bad"]), 2)
            self.assertEqual(templates.main(["emit", "missing-template"]), 2)
        self.assertIn("usage:", stderr.getvalue())
        self.assertIn("unknown template", stderr.getvalue())
        with self.assertRaises(ValueError):
            templates.emit_local_template("does-not-exist")
        with patch("sys.argv", ["templates.py", "emit", "Containerfile.relay"]):
            buf = io.BytesIO()
            with patch("sys.stdout", type("Out", (), {"buffer": buf})()):
                self.assertEqual(templates.main(), 0)
            self.assertEqual(buf.getvalue(), templates.CONTAINERFILE_RELAY.encode("utf-8"))

        buf2 = io.BytesIO()
        with (
            patch.object(sys, "argv", [str(ROOT / "oc_remote/templates.py"), "emit", "Containerfile.relay"]),
            patch.object(sys, "stdout", type("Out", (), {"buffer": buf2})()),
            self.assertRaises(SystemExit) as raised,
        ):
            runpy.run_path(str(ROOT / "oc_remote/templates.py"), run_name="__main__")
        self.assertEqual(raised.exception.code, 0)
        self.assertEqual(buf2.getvalue(), templates.CONTAINERFILE_RELAY.encode("utf-8"))

        with tempfile.TemporaryDirectory(prefix="oc-tpl-") as tmp:
            tdir = Path(tmp)
            subdir = tdir / "oc-opencode-update.py"
            subdir.mkdir()
            with self.assertRaises(ValueError):
                templates.remote_build_context(tdir)
            subdir.rmdir()

            # FIFO at helper fails immediately (O_NONBLOCK prevents hang).
            os.mkfifo(subdir)
            with self.assertRaises(ValueError):
                templates.remote_build_context(tdir)
            subdir.unlink()

            # Symlink at helper fails closed.
            target = tdir / "real.py"
            target.write_bytes(b"x")
            subdir.symlink_to(target)
            with self.assertRaises(OSError):
                templates.remote_build_context(tdir)
            subdir.unlink()

            # Oversized helper (st_size > cap) and post-fstat growing read (> cap) both refused.
            subdir.write_bytes(b"0123456789")
            (tdir / "oc-opencode-run.py").write_bytes(b"ok")
            with patch.object(templates, "MAX_HELPER_BYTES", 4):
                with self.assertRaises(ValueError):
                    templates.remote_build_context(tdir)
            real_fstat = os.fstat
            with (
                patch.object(templates, "MAX_HELPER_BYTES", 4),
                patch("os.fstat", side_effect=lambda fd: type("St", (), {"st_mode": real_fstat(fd).st_mode, "st_size": 1})()),
            ):
                with self.assertRaises(ValueError):
                    templates.remote_build_context(tdir)

    def test_remote_build_context_disables_host_bridge_and_omits_chromium(self) -> None:
        ctx = templates.remote_build_context(ROOT)
        self.assertNotIn("Containerfile.chromium", ctx)
        self.assertEqual(ctx["Containerfile.agent"], templates.CONTAINERFILE_AGENT.encode("utf-8"))
        self.assertEqual(ctx["Containerfile.relay"], templates.CONTAINERFILE_RELAY.encode("utf-8"))
        self.assertNotIn(b"chrome-devtools", ctx["opencode-sandbox.json"])
        self.assertNotIn(b"bcompare", ctx["gitconfig"])
        self.assertEqual(ctx["gitignore_global"], b"")
        self.assertIn(templates.OHMYZSH_COMMIT.encode("ascii"), ctx["oh-my-zsh-pinned.receipt"])
        self.assertIn(templates.ZSH_VI_MODE_COMMIT.encode("ascii"), ctx["oh-my-zsh-pinned.receipt"])
        self.assertIn(b"source=upstream-pinned\n", ctx["oh-my-zsh-pinned.receipt"])
        hashes = templates.remote_build_context_hashes(ctx)
        self.assertEqual(set(hashes), {"agent", "relay"})
        self.assertEqual(hashes["relay"], EXPECTED_LOCAL_TEMPLATE_SHA256["Containerfile.relay"])

        proc = subprocess.run(["/bin/sh", "-s"], input=ctx["bridge-open"], capture_output=True, timeout=5)
        self.assertEqual(proc.returncode, 1)
        self.assertIn(b"host bridge disabled on remote sandbox", proc.stderr)


class RemoteBundleTests(unittest.TestCase):
    def test_build_bundle_is_deterministic_and_excludes_chromium(self) -> None:
        self.assertTrue(bundle._REG_OPEN_FLAGS & os.O_NONBLOCK)
        self.assertTrue(bundle._REG_OPEN_FLAGS & os.O_CLOEXEC)
        self.assertTrue(bundle._DIR_OPEN_FLAGS & os.O_CLOEXEC)
        self.assertTrue(bundle._WRITE_OPEN_FLAGS & os.O_CLOEXEC)

        b1 = bundle.build_remote_bundle(ROOT)
        b2 = bundle.build_remote_bundle(ROOT)
        self.assertEqual(b1.bundle_hash, b2.bundle_hash)
        self.assertEqual(b1.tar_bytes, b2.tar_bytes)
        self.assertEqual(b1.manifest_sha256, b2.manifest_sha256)
        self.assertEqual(sha256(b1.manifest_sha256.encode("ascii")).hexdigest(), b1.bundle_hash)
        self.assertLessEqual(len(b1.tar_bytes), bundle.MAX_BUNDLE_BYTES)
        self.assertNotIn("Containerfile.chromium", b1.manifest_sha256)
        self.assertIn("build/Containerfile.agent", b1.manifest_sha256)
        self.assertIn("build/Containerfile.relay", b1.manifest_sha256)
        self.assertIn("oc_openai/session_relay.py", b1.manifest_sha256)
        self.assertIn("oc_claude/t2c_relay.py", b1.manifest_sha256)
        self.assertIn("oc_claude/t2c_shim.py", b1.manifest_sha256)
        self.assertNotIn("oc_providers/claude_effort.py", b1.manifest_sha256)
        self.assertNotIn("oc_claude/t2c_session_adapter.py", b1.manifest_sha256)
        self.assertNotIn("oc_providers/catalog.py", b1.manifest_sha256)
        self.assertEqual(set(b1.build_context_hashes), {"agent", "relay"})
        # Verify both Claude T2c standalone modules use stdlib-only imports
        stdlib_names = set(sys.stdlib_module_names)
        for rel in ("oc_claude/t2c_relay.py", "oc_claude/t2c_shim.py"):
            tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertIn(alias.name.split(".")[0], stdlib_names, rel)
                elif isinstance(node, ast.ImportFrom):
                    self.assertEqual(node.level, 0, rel)
                    self.assertIn((node.module or "").split(".")[0], stdlib_names, rel)

    def test_build_bundle_picks_up_worker_and_rejects_bad_inputs_and_symlink_ancestors(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oc-bs-") as tmp:
            copy_root = Path(tmp) / "repo"
            for rel in (
                "oc_claude/t2c_relay.py",
                "oc_claude/t2c_shim.py",
                "oc_openai/session_relay.py",
                "oc_openai/managed/relay.py",
                "oc_providers/contracts.py",
                "oc_remote/image_builder.py",
                "oc_remote/image_ledger.py",
                "oc_remote/templates.py",
                "oc_remote/transfer.py",
                "oc-opencode-run.py",
                "oc-opencode-update.py",
            ):
                dst = copy_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel, dst)
            built_no_worker = bundle.build_remote_bundle(copy_root)
            self.assertNotIn("oc_remote/worker.py", built_no_worker.manifest_sha256)
            (copy_root / "oc_remote/worker.py").write_bytes(b"def run_command(c, p, **kw): return 0\n")
            built = bundle.build_remote_bundle(copy_root, extra_files={"extra/info.txt": b"hi"})
            self.assertIn("oc_remote/worker.py", built.manifest_sha256)
            self.assertIn("extra/info.txt", built.manifest_sha256)

            with self.assertRaises(bundle.BundleError):
                bundle.build_remote_bundle(Path(tmp) / "does-not-exist")
            with self.assertRaises(bundle.BundleError):
                bundle.build_remote_bundle(copy_root, extra_files={"MANIFEST.sha256": b"x"})
            with self.assertRaises(bundle.BundleError):
                bundle.build_remote_bundle(copy_root, extra_files={"a.txt": "not-bytes"})  # type: ignore[dict-item]
            for bad in ("", "/abs", "../up", "a/../b", "a//b", "a\\b", "bad space"):
                with self.assertRaises(bundle.BundleError):
                    bundle.build_remote_bundle(copy_root, extra_files={bad: b"x"})
            with patch.object(bundle, "MAX_BUNDLE_FILES", 2):
                with self.assertRaises(bundle.BundleError):
                    bundle.build_remote_bundle(copy_root)
            with patch.object(bundle, "MAX_BUNDLE_BYTES", 16):
                with self.assertRaises(bundle.BundleError):
                    bundle.build_remote_bundle(copy_root)

            # Growing source file read exceeding cap after fstat fails closed.
            real_fstat = os.fstat
            with (
                patch.object(bundle, "MAX_BUNDLE_BYTES", 16),
                patch("os.fstat", side_effect=lambda fd: type("St", (), {"st_mode": real_fstat(fd).st_mode, "st_size": 1})()),
            ):
                with self.assertRaises(bundle.BundleError):
                    bundle.build_remote_bundle(copy_root)

            # Non-regular or missing source file fails closed.
            (copy_root / "oc_remote/worker.py").unlink()
            (copy_root / "oc_remote/worker.py").mkdir()
            with self.assertRaises(bundle.BundleError):
                bundle.build_remote_bundle(copy_root)
            (copy_root / "oc_remote/worker.py").rmdir()

            # Symlinked intermediate directory (script_dir/oc_remote) refused by dir_fd walk.
            real_remote = Path(tmp) / "real_oc_remote"
            shutil.move(str(copy_root / "oc_remote"), str(real_remote))
            (copy_root / "oc_remote").symlink_to(real_remote)
            with self.assertRaises(bundle.BundleError):
                bundle.build_remote_bundle(copy_root)
            (copy_root / "oc_remote").unlink()
            shutil.move(str(real_remote), str(copy_root / "oc_remote"))

            (copy_root / "oc_remote/templates.py").unlink()
            with self.assertRaises(bundle.BundleError):
                bundle.build_remote_bundle(copy_root)

    def test_install_verify_fifo_growing_read_and_tamper_refusals(self) -> None:
        built = bundle.build_remote_bundle(ROOT)
        with tempfile.TemporaryDirectory(prefix="oc-bi-") as tmp:
            broot = Path(tmp) / "bundles"
            broot.mkdir(mode=0o700)
            installed = bundle.install_bundle_tar(broot, built.bundle_hash, built.tar_bytes)
            self.assertEqual(bundle.install_bundle_tar(broot, built.bundle_hash, built.tar_bytes), installed)
            verified = bundle.verify_bundle_dir(installed, built.bundle_hash)
            self.assertIn("oc_openai/session_relay.py", verified)

            # Concurrent rename race: if peer completes install during rename, verify and succeed.
            broot2 = Path(tmp) / "bundles2"
            broot2.mkdir(mode=0o700)
            real_rename = os.rename

            def _raced_rename(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
                real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
                raise OSError("already moved by peer")

            with patch("os.rename", side_effect=_raced_rename):
                raced_path = bundle.install_bundle_tar(broot2, built.bundle_hash, built.tar_bytes)
            self.assertEqual(raced_path, broot2 / built.bundle_hash)

            # Rename failure when target absent cleans up nested stage tree via dir_fd _rmtree_fd.
            broot3 = Path(tmp) / "bundles3"
            broot3.mkdir(mode=0o700)
            with patch("os.rename", side_effect=OSError("disk error")):
                with self.assertRaises(OSError):
                    bundle.install_bundle_tar(broot3, built.bundle_hash, built.tar_bytes)
            self.assertEqual(list(broot3.iterdir()), [])

            # _mkdir_private_chain closes cur_fd cleanly when an unsafe pre-existing subdir is encountered.
            chain_root = Path(tmp) / "chain"
            chain_root.mkdir(mode=0o700)
            (chain_root / "sub").mkdir(mode=0o755)
            cfd = os.open(chain_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                with self.assertRaises(bundle.BundleError):
                    bundle._mkdir_private_chain(cfd, ("sub", "leaf"))
            finally:
                os.close(cfd)

            # FIFO at MANIFEST.sha256 fails immediately without hanging (O_NONBLOCK).
            fifo_dir = Path(tmp) / "fifo-bundle"
            fifo_dir.mkdir(mode=0o700)
            os.mkfifo(fifo_dir / "MANIFEST.sha256", 0o600)
            with self.assertRaises(bundle.BundleError):
                bundle.verify_bundle_dir(fifo_dir, built.bundle_hash)

            # Growing file exceeding cap after fstat fails closed in _read_private_regular_fd.
            real_fstat = os.fstat
            with (
                patch.object(bundle, "MAX_BUNDLE_BYTES", 8),
                patch(
                    "os.fstat",
                    side_effect=lambda fd: type(
                        "St",
                        (),
                        {
                            "st_mode": real_fstat(fd).st_mode,
                            "st_uid": real_fstat(fd).st_uid,
                            "st_nlink": real_fstat(fd).st_nlink,
                            "st_size": 1,
                        },
                    )(),
                ),
            ):
                with self.assertRaises(bundle.BundleError):
                    bundle.verify_bundle_dir(installed, built.bundle_hash)

            # Extra shadowing file rejected (1:1 membership).
            shadow = installed / "shadow.py"
            shadow.write_bytes(b"evil")
            os.chmod(shadow, 0o600)
            with self.assertRaises(bundle.BundleError):
                bundle.verify_bundle_dir(installed, built.bundle_hash)
            with self.assertRaises(bundle.BundleError):
                bundle.install_bundle_tar(broot, built.bundle_hash, built.tar_bytes)
            shadow.unlink()

            # Extra directory (__pycache__) rejected.
            extra_dir = installed / "__pycache__"
            extra_dir.mkdir(mode=0o700)
            with self.assertRaises(bundle.BundleError):
                bundle.verify_bundle_dir(installed, built.bundle_hash)
            extra_dir.rmdir()

            # Symlink inside bundle rejected.
            sym = installed / "link"
            sym.symlink_to(installed / "MANIFEST.sha256")
            with self.assertRaises(bundle.BundleError):
                bundle.verify_bundle_dir(installed, built.bundle_hash)
            sym.unlink()

            # Hardlinked file rejected.
            target = installed / "oc_remote/templates.py"
            hard = Path(tmp) / "hardlink"
            os.link(target, hard)
            with self.assertRaises(bundle.BundleError):
                bundle.verify_bundle_dir(installed, built.bundle_hash)
            hard.unlink()

            # Non-private file mode rejected.
            os.chmod(target, 0o644)
            with self.assertRaises(bundle.BundleError):
                bundle.verify_bundle_dir(installed, built.bundle_hash)
            os.chmod(target, 0o600)

            # Tampered file content rejected.
            orig_bytes = target.read_bytes()
            target.write_bytes(orig_bytes + b"# tamper\n")
            with self.assertRaises(bundle.BundleError):
                bundle.verify_bundle_dir(installed, built.bundle_hash)
            target.write_bytes(orig_bytes)

            # Wrong owner / non-private dir / missing dir / bad manifest cases.
            with patch("os.geteuid", return_value=os.geteuid() + 1):
                with self.assertRaises(bundle.BundleError):
                    bundle.verify_bundle_dir(installed, built.bundle_hash)
            os.chmod(installed, 0o755)
            with self.assertRaises(bundle.BundleError):
                bundle.verify_bundle_dir(installed, built.bundle_hash)
            os.chmod(installed, 0o700)
            with self.assertRaises(bundle.BundleError):
                bundle.verify_bundle_dir(broot / ("0" * 64), "0" * 64)

            mpath = installed / "MANIFEST.sha256"
            orig_m = mpath.read_bytes()
            mpath.write_bytes(b"\xff\xfe")
            with self.assertRaises(bundle.BundleError):
                bundle.verify_bundle_dir(installed, sha256(b"\xff\xfe").hexdigest())
            mpath.write_bytes(b"badline\n")
            with self.assertRaises(bundle.BundleError):
                bundle.verify_bundle_dir(installed, sha256(b"badline\n").hexdigest())
            mpath.write_bytes(b"")
            with self.assertRaises(bundle.BundleError):
                bundle.verify_bundle_dir(installed, sha256(b"").hexdigest())
            mpath.write_bytes(orig_m)
            with patch.object(
                bundle,
                "_walk_private_tree",
                side_effect=lambda _fd, _p, f, d: (
                    f.update(verified),
                    f.update({"MANIFEST.sha256": b"changed"}),
                    d.update({"oc_openai", "oc_openai/managed", "oc_providers", "oc_remote", "build"}),
                ),
            ):
                with self.assertRaises(bundle.BundleError):
                    bundle.verify_bundle_dir(installed, built.bundle_hash)

            with patch("os.open", side_effect=OSError("boom")):
                with self.assertRaises(bundle.BundleError):
                    bundle._read_private_regular_fd(0, "x")
                with self.assertRaises(bundle.BundleError):
                    bundle._write_new_private_file(0, "x", b"1")

    def test_hostile_bundle_tars_are_refused(self) -> None:
        def make_tar(members: list[tuple[tarfile.TarInfo, bytes | None]], *, fmt=tarfile.USTAR_FORMAT) -> bytes:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w", format=fmt) as tf:
                for info, data in members:
                    tf.addfile(info, None if data is None else io.BytesIO(data))
            return buf.getvalue()

        with tempfile.TemporaryDirectory(prefix="oc-ht-") as tmp:
            broot = Path(tmp) / "bundles"
            broot.mkdir(mode=0o700)
            h = "a" * 64

            sym = tarfile.TarInfo("evil")
            sym.type = tarfile.SYMTYPE
            sym.linkname = "/etc/passwd"
            with self.assertRaises(bundle.BundleError):
                bundle.install_bundle_tar(broot, h, make_tar([(sym, None)]))

            pax = tarfile.TarInfo("a.txt")
            pax.size = 1
            pax.pax_headers = {"path": "../escape"}
            with self.assertRaises(bundle.BundleError):
                bundle.install_bundle_tar(broot, h, make_tar([(pax, b"x")], fmt=tarfile.PAX_FORMAT))

            m1, m2 = tarfile.TarInfo("a.txt"), tarfile.TarInfo("a.txt")
            m1.size = m2.size = 1
            with self.assertRaises(bundle.BundleError):
                bundle.install_bundle_tar(broot, h, make_tar([(m1, b"x"), (m2, b"y")]))

            plain_info = tarfile.TarInfo("a.txt")
            plain_info.size = 1
            gz_tar = gzip.compress(make_tar([(plain_info, b"x")]))
            with self.assertRaises(bundle.BundleError):
                bundle.install_bundle_tar(broot, h, gz_tar)

            with self.assertRaises(bundle.BundleError):
                bundle.install_bundle_tar(broot, h, b"not-a-tar-stream")

            with patch.object(bundle, "MAX_BUNDLE_BYTES", 8):
                with self.assertRaises(bundle.BundleError):
                    bundle.install_bundle_tar(broot, h, b"0" * 16)

            # Streaming file-count cap stops empty-header flood without getmembers().
            flood = []
            for idx in range(5):
                ti = tarfile.TarInfo(f"f{idx}.txt")
                ti.size = 0
                flood.append((ti, b""))
            flood_tar = make_tar(flood)
            with (
                patch.object(bundle, "MAX_BUNDLE_FILES", 2),
                patch.object(tarfile.TarFile, "getmembers", side_effect=AssertionError("must stream")),
            ):
                with self.assertRaises(bundle.BundleError):
                    bundle.install_bundle_tar(broot, h, flood_tar)

            big = tarfile.TarInfo("a.txt")
            big.size = 10
            big_tar = make_tar([(big, b"0" * 10)])
            with patch("tarfile.TarFile.extractfile", return_value=None):
                with self.assertRaises(bundle.BundleError):
                    bundle.install_bundle_tar(broot, h, big_tar)

            self.assertEqual(list(broot.iterdir()), [])

    def test_installers_reopen_directory_after_extraction(self) -> None:
        built = bundle.build_remote_bundle(ROOT)
        expected_files = {line.split("  ", 1)[1] for line in built.manifest_sha256.splitlines()}
        with tempfile.TemporaryDirectory(prefix="oc-stage-list-") as tmp:
            root = Path(tmp)
            with self.subTest(installer="local"):
                bundles_root = root / "bundles"
                bundles_root.mkdir(mode=0o700)
                fake_open, fake_listdir = _btrfs_stage_listing(os)
                with patch.object(os, "open", fake_open), patch.object(os, "listdir", fake_listdir):
                    installed = bundle.install_bundle_tar(bundles_root, built.bundle_hash, built.tar_bytes)
                self.assertEqual(installed, bundles_root / built.bundle_hash)
                self.assertEqual(set(bundle.verify_bundle_dir(installed, built.bundle_hash)), expected_files)

            with self.subTest(installer="bootstrap"):
                home = root / "home"
                home.mkdir(mode=0o700)
                prelude = (
                    "import os\n" + inspect.getsource(_btrfs_stage_listing)
                    + "\nos.open, os.listdir = _btrfs_stage_listing(os)\n"
                )
                bootstrap = bundle.build_stdin_bootstrap(
                    bundle_hash=built.bundle_hash, command="install-bundle", payload={}, tar_bytes=built.tar_bytes,
                )
                result = subprocess.run(
                    [sys.executable, "-IBS", "-"], input=prelude.encode("ascii") + bootstrap,
                    env={"HOME": str(home), "PATH": "/usr/bin:/bin"}, capture_output=True, timeout=15,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout), {
                    "ok": True, "bundle_hash": built.bundle_hash, "files": len(expected_files),
                })

    def test_bootstrap_failure_table_matches_the_emitted_markers(self) -> None:
        bootstrap = bundle.build_stdin_bootstrap(bundle_hash="a" * 64, command="install-bundle", payload={})
        source = base64.urlsafe_b64decode(bootstrap.split(b"b'", 1)[1].split(b"'", 1)[0])
        tree = ast.parse(source)
        assignments = {
            node.targets[0].id: node.value
            for node in tree.body
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
        }
        reasons = {ssh.REMOTE_PYTHON_MISSING}
        for name in ("BUNDLE_PATH_ERROR", "INTERNAL_DIR_ERROR", "SYSTEM_FAILURE_REASON"):
            reasons.add(ast.literal_eval(assignments[name]))
        rules = ast.literal_eval(assignments["BUNDLE_DIRECTORY_RULES"])
        for _, owner_error, mode_error in (ast.literal_eval(assignments["BUNDLE_HOME_RULE"]), *(rule for _, rule in rules)):
            reasons.update((owner_error, mode_error))
        reasons.update(ast.literal_eval(value) for value in assignments["OS_FAILURE_REASONS"].values)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
                continue
            if node.func.id == "req":
                value = node.args[1]
                if isinstance(value, ast.Name):
                    self.assertIn(value.id, {"path_error", "owner_error", "mode_error"})
                else:
                    reasons.add(ast.literal_eval(value))
            elif node.func.id == "SystemExit":
                arg = node.args[0]
                if isinstance(arg, ast.Name) and arg.id in assignments:
                    arg = assignments[arg.id]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    reasons.add(arg.value)
        self.assertEqual(set(session._BUNDLE_INSTALL_FAILURE_REASONS), {reason.encode("ascii") for reason in reasons})

    def test_bootstrap_reports_errno_failures_without_system_text(self) -> None:
        built = bundle.build_remote_bundle(ROOT)
        bootstrap = bundle.build_stdin_bootstrap(
            bundle_hash=built.bundle_hash, command="install-bundle", payload={}, tar_bytes=built.tar_bytes,
        )
        cases = (
            (errno.ENOSPC, b"bundle_disk_full\n"),
            (errno.EDQUOT, b"bundle_quota_full\n"),
            (errno.EROFS, b"bundle_read_only\n"),
            (errno.EACCES, b"bundle_permission_denied\n"),
            (errno.EPERM, b"bundle_operation_not_permitted\n"),
            (errno.EIO, b"bundle_system_error\n"),
        )
        with tempfile.TemporaryDirectory(prefix="oc-bootstrap-error-") as tmp:
            home = Path(tmp) / "home"
            home.mkdir(mode=0o700)
            env = {"HOME": str(home), "PATH": "/usr/bin:/bin"}
            for error, expected in cases:
                with self.subTest(errno=error):
                    prelude = (
                        "import os\n"
                        "real_mkdir = os.mkdir\n"
                        "def mkdir(path, *args, **kwargs):\n"
                        "    if isinstance(path, str) and path.startswith('.stage-'):\n"
                        f"        raise OSError({error}, 'private remote detail')\n"
                        "    return real_mkdir(path, *args, **kwargs)\n"
                        "os.mkdir = mkdir\n"
                    )
                    result = subprocess.run(
                        [sys.executable, "-IBS", "-"], input=prelude.encode("ascii") + bootstrap,
                        env=env, capture_output=True, timeout=15,
                    )
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stderr, expected)

    def test_stdin_bootstrap_install_and_persistent_control_execution(self) -> None:
        fake_worker = (
            b"import json, sys\n"
            b"from oc_remote.templates import OHMYZSH_COMMIT\n"
            b"def run_command(command, payload, *, bundle_files, bundle_dir):\n"
            b"    sys.stdout.buffer.write((json.dumps({'cmd': command, 'p': payload, 'n': len(bundle_files), 'omz': OHMYZSH_COMMIT}) + '\\n').encode())\n"
            b"    sys.stdout.buffer.flush()\n"
            b"    extra = sys.stdin.buffer.read(6)\n"
            b"    sys.stdout.buffer.write(extra)\n"
            b"    sys.stdout.buffer.flush()\n"
            b"    return 0\n"
        )
        built = bundle.build_remote_bundle(ROOT, extra_files={"oc_remote/worker.py": fake_worker})

        with tempfile.TemporaryDirectory(prefix="oc-bt-") as tmp:
            fake_home = Path(tmp) / "home"
            fake_home.mkdir(mode=0o755)
            (fake_home / ".local").mkdir(mode=0o755)
            (fake_home / ".local/share").mkdir(mode=0o755)
            env = {"HOME": str(fake_home), "PATH": "/usr/bin:/bin"}

            boot_install = bundle.build_stdin_bootstrap(
                bundle_hash=built.bundle_hash,
                command="install-bundle",
                payload={},
                tar_bytes=built.tar_bytes,
            )
            p1 = subprocess.run(
                [sys.executable, "-IBS", "-"],
                input=boot_install,
                env=env,
                capture_output=True,
                check=True,
                timeout=15,
            )
            out1 = json.loads(p1.stdout.decode("utf-8"))
            self.assertTrue(out1["ok"])
            self.assertEqual(out1["bundle_hash"], built.bundle_hash)
            self.assertEqual(os.stat(fake_home / ".local/share/oc-sandbox-remote").st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(fake_home / ".local/share/oc-sandbox-remote/bundles").st_mode & 0o777, 0o700)

            boot_ctrl = bundle.build_stdin_bootstrap(
                bundle_hash=built.bundle_hash,
                command="serve-session",
                payload={"instance": "demo"},
            )
            self.assertLessEqual(len(boot_ctrl), bundle.MAX_CONTROL_BOOTSTRAP_BYTES)
            self.assertEqual(boot_ctrl.count(b"\n"), 1)
            self.assertTrue(boot_ctrl.endswith(b"\n"))
            ctrl_cmd = "import sys;exec(sys.stdin.buffer.raw.readline(131072))"
            with subprocess.Popen(
                [sys.executable, "-IBS", "-c", ctrl_cmd],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            ) as proc:
                assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
                proc.stdin.write(boot_ctrl + b"\x00\xffBIN!")
                proc.stdin.flush()
                first = json.loads(proc.stdout.readline().decode("utf-8"))
                self.assertEqual(first["cmd"], "serve-session")
                self.assertEqual(first["p"], {"instance": "demo"})
                self.assertEqual(first["omz"], templates.OHMYZSH_COMMIT)
                proc.stdin.close()
                tail = proc.stdout.read()
                err = proc.stderr.read()
                self.assertEqual(proc.wait(timeout=5), 0, err)
                self.assertEqual(tail, b"\x00\xffBIN!")

            bdir = fake_home / ".local/share/oc-sandbox-remote/bundles" / built.bundle_hash
            (bdir / "shadow.py").write_bytes(b"evil")
            os.chmod(bdir / "shadow.py", 0o600)
            p_bad = subprocess.run(
                [sys.executable, "-IBS", "-"],
                input=boot_ctrl,
                env=env,
                capture_output=True,
                timeout=10,
            )
            self.assertNotEqual(p_bad.returncode, 0)

        with self.assertRaises(bundle.BundleError):
            bundle.build_stdin_bootstrap(
                bundle_hash=built.bundle_hash,
                command="serve-session",
                payload={"big": "x" * 130_000},
            )
        with self.assertRaises(bundle.BundleError):
            bundle.build_stdin_bootstrap(bundle_hash=built.bundle_hash, command="BAD CMD", payload={})


@dataclass(frozen=True)
class _FakeProfile:
    podman_bin: str = "/usr/bin/podman"


@dataclass(frozen=True)
class _FakeRunResult:
    returncode: int
    stdout: bytes
    stderr: bytes = b""


class _FakeTunnelProc:
    def __init__(
        self,
        *,
        hang_on_terminate: bool = False,
        already_exited: bool = False,
        pid: object = 999_999,
    ) -> None:
        self._done = already_exited
        self._hang = hang_on_terminate
        self.pid = pid
        self.killed = False
        self.stderr = io.BytesIO(b"")

    def poll(self) -> int | None:
        return 0 if self._done else None

    def terminate(self) -> None:
        if not self._hang:
            self._done = True

    def wait(self, timeout: float | None = None) -> int:
        if not self._done:
            raise subprocess.TimeoutExpired("fake-ssh", timeout or 1.0)
        return 0

    def kill(self) -> None:
        self.killed = True
        self._done = True


class _FakeSsh:
    def __init__(
        self,
        responses: list[_FakeRunResult],
        *,
        podman_bin: str = "/usr/bin/podman",
        bridge_tunnel: bool = True,
        hang_tunnel: bool = False,
        already_exited_tunnel: bool = False,
        real_popen_tunnel: bool = False,
    ) -> None:
        self.profile = _FakeProfile(podman_bin=podman_bin)
        self._responses = list(responses)
        self._bridge_tunnel = bridge_tunnel
        self._hang_tunnel = hang_tunnel
        self._already_exited_tunnel = already_exited_tunnel
        self._real_popen_tunnel = real_popen_tunnel
        self.forwards_seen: list[list[tuple[str, str]]] = []
        self.tunnels: list[object] = []
        self._local_sock_for_probe: str | None = None

    def start_reverse_tunnel(self, socket_forwards):
        fwds = list(socket_forwards)
        self.forwards_seen.append(fwds)
        self._local_sock_for_probe = fwds[0][1]
        if self._real_popen_tunnel:
            proc: object = subprocess.Popen(
                [sys.executable, "-IBS", "-c", "import time; time.sleep(30)"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
        else:
            proc = _FakeTunnelProc(
                hang_on_terminate=self._hang_tunnel,
                already_exited=self._already_exited_tunnel,
            )
        self.tunnels.append(proc)
        return proc

    def run_exec(
        self,
        *,
        stdin_bytes: bytes,
        timeout_s: float = 30.0,
        max_stdout: int = 1_048_576,
        max_stderr: int = 65_536,
        check_running=None,
    ):
        if check_running is not None:
            check_running()
        if self._responses:
            return self._responses.pop(0)
        if self._bridge_tunnel and self._local_sock_for_probe is not None:
            b64 = stdin_bytes.decode("ascii").split("b'")[1].split("'")[0]
            src = base64.urlsafe_b64decode(b64).decode("utf-8")
            marker = "cfg = json.loads("
            start = src.index(marker) + len(marker)
            end = src.index(")\n", start)
            cfg = json.loads(ast.literal_eval(src[start:end]))
            patched_cfg = {**cfg, "remote_sock": self._local_sock_for_probe}
            patched_src = preflight._REMOTE_NONCE_PROBE_SCRIPT.format(
                cfg_json=json.dumps(patched_cfg, separators=(",", ":"))
            )
            p = subprocess.run(
                [sys.executable, "-IBS", "-"],
                input=preflight._wrap_single_line(patched_src),
                capture_output=True,
                timeout=10,
            )
            return _FakeRunResult(p.returncode, p.stdout, p.stderr)
        return _FakeRunResult(1, b'{"ok":false,"code":"streamlocal_forwarding_failed"}')


class RemotePreflightAndLedgerTests(unittest.TestCase):
    def test_streamlocal_probe_stops_on_tunnel_exit_and_keeps_only_the_reason(self):
        for already_exited in (True, False):
            with self.subTest(already_exited=already_exited), tempfile.TemporaryFile() as stderr:
                stderr.write(b"Private login banner\r\n" * 1024)
                stderr.write(
                    b"\x1b[31mprivate-user@private-host\r\n"
                    b"Error: remote port forwarding failed for listen path /private/runtime.sock\r\n"
                    b"\x1b[0m"
                )
                stderr.seek(0)
                tunnel = _FakeTunnelProc(already_exited=already_exited)
                tunnel.stderr = stderr
                fake = _FakeSsh([])
                nonce_round_trip = MagicMock(return_value=_FakeRunResult(1, b"{}"))

                def probe(*, stdin_bytes, timeout_s, check_running=None):
                    tunnel.terminate()
                    if check_running is not None:
                        check_running()
                    return nonce_round_trip()

                with (
                    patch.object(fake, "start_reverse_tunnel", return_value=tunnel),
                    patch.object(fake, "run_exec", side_effect=probe) as run,
                    self.assertRaises(preflight.PreflightError) as failure,
                ):
                    preflight._run_streamlocal_probe(
                        fake, "/run/user/1001", is_rpm_ostree=False, timeout_s=30,
                    )
                nonce_round_trip.assert_not_called()
                self.assertEqual(run.call_count, 0 if already_exited else 1)
                self.assertTrue(stderr.closed)
                self.assertEqual(failure.exception.code, "streamlocal_forwarding_failed")
                detail = str(failure.exception)
                self.assertIn("Remote port forwarding failed for the Unix listen path", detail)
                self.assertTrue(detail.isascii() and detail.isprintable())
                for private in ("Private login banner", "private-user", "private-host", "/private/runtime.sock"):
                    self.assertNotIn(private, detail)
                for advice in (
                    "AllowTcpForwarding remote", "AllowStreamLocalForwarding remote", "Existing yes or all values",
                    "PermitListen none", "PermitOpen none", "DisableForwarding yes", "restrict", "no-port-forwarding",
                ):
                    self.assertIn(advice, failure.exception.remediation)

    def test_streamlocal_remediation_fits_cli_output(self):
        fallback = preflight.format_remediation("streamlocal_forwarding_failed")
        advice_by_reason = [(reason, advice) for _, reason, advice in preflight._TUNNEL_FAILURES]
        advice_by_reason.append(("The forwarding connection ended", fallback))
        for reason, advice in advice_by_reason:
            with self.subTest(reason=reason):
                self.assertLessEqual(len(advice), 240)
                failure = preflight.PreflightError("streamlocal_forwarding_failed", reason, remediation=advice)
                self.assertIn(f"); {advice}", session.format_remote_error(failure))

    def test_preflight_reports_missing_python_after_ssh_warning(self) -> None:
        built = bundle.build_remote_bundle(ROOT)
        client = _FakeSsh([_FakeRunResult(127, b"", b"SSH warning\npython3_missing\n")])
        with self.assertRaises(preflight.PreflightError) as failure:
            preflight.run_remote_preflight(client, built)
        self.assertEqual(failure.exception.code, "python3_missing")
        self.assertIn("Python 3 is unavailable on the remote host", str(failure.exception))
        self.assertNotIn("SSH warning", str(failure.exception))

    def test_streamlocal_tunnel_drains_large_stderr_after_exit(self):
        limit = preflight._TUNNEL_STDERR_EXIT_BYTES
        stale_reason = b"\nConnection refused\n"
        cases = (
            (b"x" * (96 * 1024), "Remote port forwarding failed for the Unix listen path"),
            (b"x" * (limit - len(stale_reason)) + stale_reason, "The forwarding connection ended"),
        )
        for banner, reason in cases:
            with self.subTest(banner_bytes=len(banner)), tempfile.TemporaryFile() as stderr:
                stderr.write(banner)
                stderr.write(b"\nError: remote port forwarding failed for listen path /private/late.sock\n")
                stderr.seek(0)
                tunnel = _FakeTunnelProc(already_exited=True)
                tunnel.stderr = stderr
                tail = bytearray()
                with self.assertRaises(preflight.PreflightError) as failure:
                    preflight._require_tunnel_running(tunnel, tail, remediation="Check remote SSH.")
                self.assertIn(reason, str(failure.exception))
                self.assertNotIn("Connection refused", str(failure.exception))
                self.assertLessEqual(len(tail), 4096)
                self.assertLessEqual(os.lseek(stderr.fileno(), 0, os.SEEK_CUR), limit + 1)

    def test_streamlocal_tunnel_drains_pipe_while_ssh_is_running(self):
        script = (
            "import sys\n"
            "sys.stderr.buffer.write(b'x' * (96 * 1024) + b'\\nError: remote port ')\n"
            "sys.stderr.buffer.flush()\n"
            "sys.stdin.buffer.read(1)\n"
            "sys.stderr.buffer.write(b'forwarding failed for listen path /private/live.sock\\n')\n"
        )
        with subprocess.Popen(
            [sys.executable, "-IBS", "-c", script], stdin=subprocess.PIPE, stderr=subprocess.PIPE,
        ) as tunnel:
            try:
                tail = bytearray()
                deadline = time.monotonic() + 5
                while not tail.endswith(b"remote port "):
                    remaining = deadline - time.monotonic()
                    self.assertGreater(remaining, 0, "the live stderr writer did not make progress")
                    ready, _, _ = select.select([tunnel.stderr], [], [], remaining)
                    self.assertTrue(ready, "the live stderr writer stopped producing output")
                    preflight._require_tunnel_running(tunnel, tail, remediation="Check remote SSH.")
                self.assertIsNone(tunnel.poll())
                self.assertEqual(len(tail), 4096)
                tunnel.stdin.write(b"x")
                tunnel.stdin.flush()
                self.assertEqual(tunnel.wait(timeout=5), 0)
                with self.assertRaises(preflight.PreflightError) as failure:
                    preflight._require_tunnel_running(tunnel, tail, remediation="Check remote SSH.")
                self.assertIn("Remote port forwarding failed for the Unix listen path", str(failure.exception))
                self.assertNotIn("/private/live.sock", str(failure.exception))
            finally:
                if tunnel.poll() is None:
                    tunnel.kill()

    def test_streamlocal_tunnel_gives_failure_specific_remediation(self):
        cases = (
            (b"ssh: connect to host private-host port 22: Connection refused",
             "Connection refused", "Check that sshd is listening"),
            (b"ssh: connect to host private-host port 22: Connection timed out",
             "Connection timed out", "Check the network route and firewall"),
            (b"Host key verification failed.", "Host key verification failed", "known_hosts pin"),
            (b"private-user@private-host: Permission denied (publickey).",
             "Public-key authentication was refused", "key loaded in the SSH agent"),
            (b"Error: remote port forwarding failed for listen path /private/runtime.sock\n"
             + b"Private banner line\n" * 1024,
             "The forwarding connection ended", "Check the remote SSH log"),
        )
        generic_advice = preflight.format_remediation("streamlocal_forwarding_failed")
        for diagnostic, reason, advice in cases:
            with self.subTest(reason=reason), tempfile.TemporaryFile() as stderr:
                stderr.write(diagnostic)
                stderr.seek(0)
                tunnel = _FakeTunnelProc(already_exited=True)
                tunnel.stderr = stderr
                with self.assertRaises(preflight.PreflightError) as failure:
                    preflight._require_tunnel_running(tunnel, bytearray(), remediation=generic_advice)
                detail = str(failure.exception)
                self.assertIn(reason, detail)
                self.assertIn(advice, failure.exception.remediation)
                for private in ("Private banner line", "private-user", "private-host", "/private/runtime.sock"):
                    self.assertNotIn(private, detail)
                self.assertNotIn("AllowTcpForwarding", failure.exception.remediation)
                self.assertNotIn("AllowStreamLocalForwarding", failure.exception.remediation)

        with self.subTest(stderr=None):
            tunnel = _FakeTunnelProc()
            tunnel.stderr = None
            tail = bytearray()
            self.assertIsNone(preflight._require_tunnel_running(tunnel, tail, remediation=generic_advice))
            tunnel.terminate()
            with self.assertRaises(preflight.PreflightError) as failure:
                preflight._require_tunnel_running(tunnel, tail, remediation=generic_advice)
            self.assertIn("The forwarding connection ended", str(failure.exception))
            self.assertEqual(failure.exception.remediation, generic_advice)

    def setUp(self) -> None:
        super().setUp()
        self._signal_calls: list[tuple[str, object, int]] = []
        real_kill = os.kill
        real_killpg = os.killpg

        def _guarded_kill(pid: object, sig: int) -> None:
            self._signal_calls.append(("kill", pid, int(sig)))
            if type(pid) is not int or pid <= 1:
                raise AssertionError(f"unsafe os.kill({pid!r}, {sig!r})")
            real_kill(pid, sig)

        def _guarded_killpg(pgid: object, sig: int) -> None:
            self._signal_calls.append(("killpg", pgid, int(sig)))
            if type(pgid) is not int or pgid <= 1:
                raise AssertionError(f"unsafe os.killpg({pgid!r}, {sig!r})")
            real_killpg(pgid, sig)

        p_kill = patch("os.kill", side_effect=_guarded_kill)
        p_killpg = patch("os.killpg", side_effect=_guarded_killpg)
        p_kill.start()
        p_killpg.start()
        self.addCleanup(p_killpg.stop)
        self.addCleanup(p_kill.stop)

    def test_stop_process_guards_invalid_pid_pgid_and_tunnel_start_error(self) -> None:
        for bad_pid in (1, 0, -1, True, MagicMock()):
            with self.subTest(bad_pid=bad_pid):
                self._signal_calls.clear()
                proc = _FakeTunnelProc(hang_on_terminate=True, pid=bad_pid)
                preflight._stop_process(proc)  # type: ignore[arg-type]
                self.assertEqual(self._signal_calls, [])
                self.assertTrue(proc.killed)
                self.assertTrue(proc.stderr.closed)

        for non_leader_pgid in (42000, 1):
            with self.subTest(non_leader_pgid=non_leader_pgid):
                self._signal_calls.clear()
                proc = _FakeTunnelProc(hang_on_terminate=True, pid=42424)
                with patch("os.getpgid", return_value=non_leader_pgid):
                    preflight._stop_process(proc)  # type: ignore[arg-type]
                self.assertEqual(self._signal_calls, [])
                self.assertTrue(proc.killed)

        # If start_reverse_tunnel raises, worker stops cleanly before server.close().
        built = bundle.build_remote_bundle(ROOT)
        good_payload = {
            "ok": True,
            "runtime_root": "/run/user/1000",
            "podman_version": "6.2.1",
            "selinux_enforcing": True,
            "disk_free_bytes": 10 * 1024**3,
            "image_ids": {},
            "is_rpm_ostree": False,
        }

        class _BoomTunnelSsh(_FakeSsh):
            def start_reverse_tunnel(self, socket_forwards):
                raise RuntimeError("tunnel failed to start")

        with self.assertRaisesRegex(RuntimeError, "tunnel failed to start"):
            preflight.run_remote_preflight(
                _BoomTunnelSsh([_FakeRunResult(0, json.dumps(good_payload).encode("utf-8"))]),
                built,
            )

    def test_image_ledger_custody_fifo_growing_read_and_exact_id_lookup(self) -> None:
        self.assertTrue(preflight._REG_OPEN_FLAGS & os.O_NONBLOCK)
        self.assertTrue(preflight._REG_OPEN_FLAGS & os.O_CLOEXEC)
        self.assertTrue(preflight._DIR_OPEN_FLAGS & os.O_CLOEXEC)
        self.assertTrue(preflight._WRITE_OPEN_FLAGS & os.O_CLOEXEC)

        h_agent = "a" * 64
        img_id = "b" * 64
        with tempfile.TemporaryDirectory(prefix="oc-lg-") as tmp:
            ldir = Path(tmp) / "state"
            ldir.mkdir(mode=0o700)
            lpath = ldir / "image-ledger.json"
            ledger = preflight.RemoteImageLedger(lpath)

            self.assertEqual(ledger.load(), {})
            self.assertIsNone(ledger.lookup("agent", h_agent, inspect_image=lambda _i: img_id, now=1000))

            ledger.record("agent", h_agent, img_id, now=1000)
            self.assertEqual(os.stat(lpath).st_mode & 0o777, 0o600)
            self.assertEqual(ledger.lookup("agent", h_agent, inspect_image=lambda _i: img_id, now=1000 + 3600), img_id)
            self.assertIsNone(ledger.lookup("agent", h_agent, inspect_image=lambda _i: "c" * 64, now=1000 + 3600))
            self.assertIsNone(
                ledger.lookup(
                    "agent",
                    h_agent,
                    inspect_image=lambda _i: img_id,
                    now=1000 + preflight.MAX_IMAGE_AGE_SECONDS + 1,
                )
            )
            self.assertIsNone(ledger.lookup("agent", h_agent, inspect_image=lambda _i: img_id, now=500))

            with self.assertRaises(preflight.PreflightError):
                ledger.lookup("chromium", h_agent, inspect_image=lambda _i: img_id)
            with self.assertRaises(preflight.PreflightError):
                ledger.record("agent", "short", img_id)

            os.chmod(lpath, 0o644)
            with self.assertRaises(preflight.PreflightError):
                ledger.load()
            os.chmod(lpath, 0o600)

            hard = Path(tmp) / "hlink"
            os.link(lpath, hard)
            with self.assertRaises(preflight.PreflightError):
                ledger.load()
            hard.unlink()

            lpath.write_bytes(b"not-json")
            with self.assertRaises(preflight.PreflightError):
                ledger.load()
            lpath.write_text("[]", encoding="utf-8")
            with self.assertRaises(preflight.PreflightError):
                ledger.load()
            lpath.write_text('{"badkey": {}}', encoding="utf-8")
            with self.assertRaises(preflight.PreflightError):
                ledger.load()
            lpath.write_text(json.dumps({f"agent:{h_agent}": "not-dict"}), encoding="utf-8")
            with self.assertRaises(preflight.PreflightError):
                ledger.load()
            lpath.write_text(
                json.dumps({f"agent:{h_agent}": {"image_id": img_id, "built_at_epoch": True}}),
                encoding="utf-8",
            )
            with self.assertRaises(preflight.PreflightError):
                ledger.load()

            # Growing ledger read exceeding cap after fstat refused.
            real_fstat = os.fstat
            with (
                patch.object(image_ledger, "MAX_LEDGER_BYTES", 4),
                patch(
                    "os.fstat",
                    side_effect=lambda fd: type(
                        "St",
                        (),
                        {
                            "st_mode": real_fstat(fd).st_mode,
                            "st_uid": real_fstat(fd).st_uid,
                            "st_nlink": real_fstat(fd).st_nlink,
                            "st_size": 1,
                        },
                    )(),
                ),
            ):
                with self.assertRaises(preflight.PreflightError):
                    ledger.load()

            with patch.object(image_ledger, "MAX_LEDGER_BYTES", 4):
                with self.assertRaises(preflight.PreflightError):
                    ledger.load()
                lpath.unlink()
                with self.assertRaises(preflight.PreflightError):
                    ledger.record("agent", h_agent, img_id, now=1000)

            # FIFO at image-ledger.json fails immediately without hanging (O_NONBLOCK).
            os.mkfifo(lpath, 0o600)
            with self.assertRaises(preflight.PreflightError):
                ledger.load()
            lpath.unlink()

            real = Path(tmp) / "real.json"
            real.write_text("{}", encoding="utf-8")
            os.chmod(real, 0o600)
            lpath.symlink_to(real)
            with self.assertRaises(preflight.PreflightError):
                ledger.load()
            lpath.unlink()

            lpath.mkdir(mode=0o700)
            with self.assertRaises(preflight.PreflightError):
                ledger.load()
            lpath.rmdir()

            os.chmod(ldir, 0o755)
            with self.assertRaises(preflight.PreflightError):
                ledger.load()
            os.chmod(ldir, 0o700)
            with self.assertRaises(preflight.PreflightError):
                preflight.RemoteImageLedger(Path(tmp) / "missing" / "image-ledger.json").load()

            with patch("os.replace", side_effect=OSError("disk full")):
                with self.assertRaises(preflight.PreflightError):
                    ledger.record("agent", h_agent, img_id, now=1000)

    def test_remediation_is_os_aware(self) -> None:
        self.assertIn("dnf install", preflight.format_remediation("podman_missing", is_rpm_ostree=False))
        self.assertIn("rpm-ostree install", preflight.format_remediation("podman_missing", is_rpm_ostree=True))
        self.assertIn("Verify remote SSH", preflight.format_remediation("unknown_code"))

    def test_run_remote_preflight_happy_path_sanitization_and_failures(self) -> None:
        built = bundle.build_remote_bundle(ROOT)
        good_payload = {
            "ok": True,
            "runtime_root": "/run/user/1000",
            "podman_version": "6.2.1",
            "selinux_enforcing": True,
            "disk_free_bytes": 10 * 1024**3,
            "image_ids": {"agent": "a" * 64, "relay": "b" * 64},
            "is_rpm_ostree": False,
        }

        # Happy path executing real _REMOTE_NONCE_PROBE_SCRIPT + real Popen(stderr=PIPE, start_new_session=True).
        # Proves zero ResourceWarning, tunnel.stderr closed, and process group killed cleanly.
        ssh_real = _FakeSsh([_FakeRunResult(0, json.dumps(good_payload).encode("utf-8"))], real_popen_tunnel=True)
        res = preflight.run_remote_preflight(ssh_real, built)
        self.assertEqual(res.runtime_root, "/run/user/1000")
        self.assertEqual(res.podman_version, "6.2.1")
        self.assertTrue(res.selinux_enforcing)
        self.assertEqual(res.image_ids, {"agent": "a" * 64, "relay": "b" * 64})
        real_proc = ssh_real.tunnels[0]
        assert isinstance(real_proc, subprocess.Popen)
        self.assertIsNotNone(real_proc.poll())
        assert real_proc.stderr is not None
        self.assertTrue(real_proc.stderr.closed)
        self.assertLessEqual(len(ssh_real.forwards_seen[0][0][0]), preflight.MAX_REMOTE_SOCK_LEN)

        # Fallback /tmp/oc-rs-<uid> runtime_root accepted, and OSC-52/CSI in podman_version sanitized.
        osc_payload = {
            **good_payload,
            "runtime_root": "/tmp/oc-rs-1000",
            "podman_version": "\x1b]52;c;QUJD\x07\x1b[31m6.2.1\x1b[0m\r\n",
        }
        ssh_osc = _FakeSsh([_FakeRunResult(0, json.dumps(osc_payload).encode("utf-8"))], hang_tunnel=True)
        res_osc = preflight.run_remote_preflight(ssh_osc, built)
        self.assertEqual(res_osc.runtime_root, "/tmp/oc-rs-1000")
        self.assertEqual(res_osc.podman_version, "6.2.1")
        self.assertNotIn("\x1b", res_osc.podman_version)
        self.assertNotIn("\x07", res_osc.podman_version)
        assert isinstance(ssh_osc.tunnels[0], _FakeTunnelProc)
        self.assertTrue(ssh_osc.tunnels[0].killed)

        # Already-exited tunnel + failed StreamLocal probe completes rapidly (< 1.0s, no 2s accept stall).
        t0 = time.monotonic()
        ssh_exited = _FakeSsh(
            [_FakeRunResult(0, json.dumps(good_payload).encode("utf-8"))],
            bridge_tunnel=False,
            already_exited_tunnel=True,
        )
        with self.assertRaises(preflight.PreflightError) as cm:
            preflight.run_remote_preflight(ssh_exited, built)
        self.assertEqual(cm.exception.code, "streamlocal_forwarding_failed")
        self.assertLess(time.monotonic() - t0, 1.0)

        # Clean terminate path (with same-pgrp pid so killpg is skipped safely) + long $TMPDIR fallback.
        with patch("tempfile.gettempdir", return_value="/" + "x" * 95):
            self.assertEqual(preflight._short_socket_tmp_base(), os.path.join(os.sep, "tmp"))
        same_pg_tunnel = _FakeTunnelProc(hang_on_terminate=False)
        same_pg_tunnel.pid = os.getpid()  # type: ignore[attr-defined]
        preflight._stop_process(same_pg_tunnel)  # type: ignore[arg-type]
        self.assertEqual(same_pg_tunnel.poll(), 0)

        # Delayed failed probe deterministically covers TimeoutError continue + stop_event loop exit.
        class _SlowFailSsh(_FakeSsh):
            def run_exec(self, *, stdin_bytes, timeout_s=30.0, max_stdout=1_048_576, max_stderr=65_536, check_running=None):
                if self._responses:
                    return self._responses.pop(0)
                time.sleep(0.15)
                return _FakeRunResult(1, b'{"ok":false,"code":"streamlocal_forwarding_failed"}')

        ssh_fail_sl = _SlowFailSsh(
            [_FakeRunResult(0, json.dumps(good_payload).encode("utf-8"))],
            bridge_tunnel=False,
            hang_tunnel=False,
        )
        with self.assertRaises(preflight.PreflightError) as cm:
            preflight.run_remote_preflight(ssh_fail_sl, built)
        self.assertEqual(cm.exception.code, "streamlocal_forwarding_failed")
        self.assertIn("Check the remote SSH log", cm.exception.remediation)
        self.assertNotIn("AllowStreamLocalForwarding", cm.exception.remediation)

        # Probe returns rc=0 with bad JSON -> fails closed.
        ssh_bad_sl_json = _FakeSsh([
            _FakeRunResult(0, json.dumps(good_payload).encode("utf-8")),
            _FakeRunResult(0, b"not-json"),
        ])
        with self.assertRaises(preflight.PreflightError) as cm:
            preflight.run_remote_preflight(ssh_bad_sl_json, built)
        self.assertEqual(cm.exception.code, "streamlocal_forwarding_failed")

        # Invalid local inputs fail before SSH.
        for bad_bin in ("relative/podman", "/usr/../bin/podman"):
            with self.assertRaises(preflight.PreflightError) as cm:
                preflight.run_remote_preflight(_FakeSsh([], podman_bin=bad_bin), built)
            self.assertEqual(cm.exception.code, "podman_missing")
        with self.assertRaises(preflight.PreflightError) as cm:
            preflight.run_remote_preflight(_FakeSsh([]), built, min_free_bytes=-1)
        self.assertEqual(cm.exception.code, "disk_low")

        # Terminal escape injection in remote error code and detail is stripped and bounded.
        esc_err = _FakeRunResult(
            1,
            json.dumps(
                {
                    "ok": False,
                    "code": "\x1b]52;c;QUJD\x07bad",
                    "detail": "\x1b[31mFAKE\x1b[0m\r\n\u202ehidden",
                    "is_rpm_ostree": False,
                }
            ).encode("utf-8"),
        )
        with self.assertRaises(preflight.PreflightError) as cm:
            preflight.run_remote_preflight(_FakeSsh([esc_err]), built)
        self.assertEqual(cm.exception.code, "remote_probe_failed")
        self.assertNotIn("\x1b", str(cm.exception))
        self.assertNotIn("\x07", str(cm.exception))
        self.assertNotIn("\n", str(cm.exception))
        self.assertNotIn("\u202e", str(cm.exception))
        self.assertIn("FAKE", cm.exception.message)
        self.assertEqual(preflight._sanitize_ascii(123), "")

        # Arbitrary runtime_root values (/etc, /tmp, /, /var/tmp/oc-rs-1000) strictly rejected.
        bad_first_responses = [
            (_FakeRunResult(1, b"not-json"), "remote_probe_failed"),
            (_FakeRunResult(0, b"[]"), "remote_probe_failed"),
            (
                _FakeRunResult(
                    1,
                    json.dumps(
                        {"ok": False, "code": "selinux_not_enforcing", "detail": "Permissive", "is_rpm_ostree": True}
                    ).encode(),
                ),
                "selinux_not_enforcing",
            ),
            (_FakeRunResult(0, json.dumps({**good_payload, "runtime_root": "/etc"}).encode()), "runtime_root_unavailable"),
            (_FakeRunResult(0, json.dumps({**good_payload, "runtime_root": "/tmp"}).encode()), "runtime_root_unavailable"),
            (_FakeRunResult(0, json.dumps({**good_payload, "runtime_root": "/"}).encode()), "runtime_root_unavailable"),
            (_FakeRunResult(0, json.dumps({**good_payload, "runtime_root": "/var/tmp/oc-rs-1000"}).encode()), "runtime_root_unavailable"),
            (_FakeRunResult(0, json.dumps({**good_payload, "runtime_root": "/run/user/" + "1" * 40}).encode()), "runtime_root_unavailable"),
            (_FakeRunResult(0, json.dumps({**good_payload, "podman_version": ""}).encode()), "podman_missing"),
            (_FakeRunResult(0, json.dumps({**good_payload, "podman_version": "\x1b]52;c;QQ==\x07"}).encode()), "podman_missing"),
            (_FakeRunResult(0, json.dumps({**good_payload, "selinux_enforcing": False}).encode()), "selinux_not_enforcing"),
            (_FakeRunResult(0, json.dumps({**good_payload, "disk_free_bytes": 100}).encode()), "disk_low"),
            (_FakeRunResult(0, json.dumps({**good_payload, "image_ids": []}).encode()), "ledger_corrupt"),
            (_FakeRunResult(0, json.dumps({**good_payload, "image_ids": {"chromium": "a" * 64}}).encode()), "ledger_corrupt"),
            (_FakeRunResult(0, json.dumps({**good_payload, "image_ids": {"agent": "bad"}}).encode()), "invalid_digest"),
        ]
        for first_resp, expected_code in bad_first_responses:
            with self.subTest(expected_code=expected_code):
                with self.assertRaises(preflight.PreflightError) as err:
                    preflight.run_remote_preflight(_FakeSsh([first_resp]), built)
                self.assertEqual(err.exception.code, expected_code)

        # Remote and local probe socket length caps.
        with patch.object(preflight, "MAX_REMOTE_SOCK_LEN", 10):
            with self.assertRaises(preflight.PreflightError) as err:
                preflight.run_remote_preflight(_FakeSsh([_FakeRunResult(0, json.dumps(good_payload).encode())]), built)
            self.assertEqual(err.exception.code, "runtime_root_unavailable")

        # Echo thread handles immediate EOF cleanly + OSError on accept exits thread cleanly.
        class _EofSsh(_FakeSsh):
            def run_exec(self, *, stdin_bytes, timeout_s=30.0, max_stdout=1_048_576, max_stderr=65_536, check_running=None):
                if self._responses:
                    return self._responses.pop(0)
                assert self._local_sock_for_probe is not None
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC) as s:
                    s.connect(self._local_sock_for_probe)
                    s.shutdown(socket.SHUT_WR)
                    s.recv(1)
                return _FakeRunResult(1, b"{}")

        with self.assertRaises(preflight.PreflightError):
            preflight.run_remote_preflight(_EofSsh([_FakeRunResult(0, json.dumps(good_payload).encode())]), built)

    def test_remote_preflight_and_nonce_scripts_execute_directly_with_fakes(self) -> None:
        built = bundle.build_remote_bundle(ROOT)
        agent_img = "1" * 64
        with tempfile.TemporaryDirectory(prefix="oc-rps-") as tmp:
            fake_home = Path(tmp) / "home"
            fake_home.mkdir(mode=0o700)
            env_log = Path(tmp) / "podman-env.json"
            fake_podman = Path(tmp) / "podman"
            fake_podman.write_text(
                f"#!{sys.executable}\n"
                "import json, os, sys\n"
                f"open({str(env_log)!r}, 'w', encoding='utf-8').write(json.dumps(dict(os.environ)))\n"
                "if sys.argv[1:3] == ['info', '--format']:\n"
                f"    print(json.dumps({{'host': {{'security': {{'rootless': True, 'selinuxEnabled': True}}}}, 'store': {{'graphRoot': {str(fake_home / 'missing-store')!r}}}, 'version': {{'Version': '6.2.1'}}}}))\n"
                "elif sys.argv[1:3] == ['image', 'inspect']:\n"
                "    print('sha256:' + sys.argv[-1])\n",
                encoding="utf-8",
            )
            os.chmod(fake_podman, 0o755)

            # Populate a valid 0600 image-ledger.json under fake_home.
            ledger_dir = fake_home / ".local" / "share" / "oc-sandbox-remote"
            ledger_dir.mkdir(parents=True, mode=0o700)
            os.chmod(fake_home / ".local", 0o755)
            os.chmod(fake_home / ".local/share", 0o755)
            os.chmod(ledger_dir, 0o700)
            ledger_file = ledger_dir / "image-ledger.json"
            ledger = preflight.RemoteImageLedger(ledger_file)
            ledger.record("agent", built.build_context_hashes["agent"], agent_img, now=time.time())

            def _run_preflight_script(
                *,
                enforcing: int = 1,
                podman_path: Path = fake_podman,
                root_fake_paths: bool = True,
                wrong_owner: Path | None = None,
            ) -> subprocess.CompletedProcess[bytes]:
                cfg_json = json.dumps(
                    {
                        "podman_bin": str(podman_path),
                        "min_free_bytes": 1,
                        "build_context_hashes": dict(built.build_context_hashes),
                    },
                    separators=(",", ":"),
                )
                src = preflight._preflight_script(cfg_json)
                harness = (
                    "import ctypes, os, stat, types\n"
                    f"pod_bin = {str(podman_path)!r}\n"
                    f"pod_ancestors = {sorted({str(podman_path), *(str(a) for a in podman_path.parents), str(podman_path.resolve()), *(str(a) for a in podman_path.resolve().parents), '/tmp'})!r}\n"
                    f"fake_root = {root_fake_paths!r}\n"
                    "real_lstat, real_fstat = os.lstat, os.fstat\n"
                    "def _wrap_st(st, force_root=False):\n"
                    "    if not force_root:\n"
                    "        return st\n"
                    "    mode = (st.st_mode & ~0o022)\n"
                    "    return types.SimpleNamespace(st_mode=mode, st_uid=0, st_nlink=st.st_nlink, st_size=st.st_size)\n"
                    "def _lstat(p, *a, **kw):\n"
                    "    st = real_lstat(p, *a, **kw)\n"
                    "    if fake_root and not a and not kw and isinstance(p, str) and p in pod_ancestors:\n"
                    "        return _wrap_st(st, True)\n"
                    "    return st\n"
                    "def _fstat(fd):\n"
                    "    st = real_fstat(fd)\n"
                    "    try:\n"
                    "        p = os.readlink(f'/proc/self/fd/{fd}')\n"
                    "    except OSError:\n"
                    "        p = ''\n"
                    "    if fake_root and p in (pod_bin, '/tmp'):\n"
                    "        return _wrap_st(st, True)\n"
                    "    return st\n"
                    "os.lstat = _lstat\n"
                    "os.fstat = _fstat\n"
                    "class _Fn:\n"
                    "    def __init__(self, rv): self._rv = rv\n"
                    "    def __call__(self, *a): return self._rv\n"
                    "class _FakeSelinux:\n"
                    f"    is_selinux_enabled = _Fn({enforcing})\n"
                    f"    security_getenforce = _Fn({enforcing})\n"
                    "    setsockcreatecon = _Fn(0)\n"
                    "ctypes.CDLL = lambda name: _FakeSelinux()\n"
                    "os.environ['LD_PRELOAD'] = '/nonexistent/evil.so'\n"
                )
                if wrong_owner is not None:
                    harness += _wrong_bundle_owner_prelude(wrong_owner)
                harness += f"exec(compile({src!r}, '<remote-preflight>', 'exec'))\n"
                env = {
                    "HOME": str(fake_home),
                    "PATH": "/usr/bin:/bin",
                    "CONTAINER_HOST": "unix:///evil.sock",
                    "CONTAINERS_CONF": "/evil/containers.conf",
                    "CONTAINERS_STORAGE_CONF": "/evil/storage.conf",
                }
                return subprocess.run(
                    [sys.executable, "-IBS", "-c", harness],
                    env=env,
                    capture_output=True,
                    timeout=15,
                )

            # 1. Happy path: minimal subprocess env stripped hostile vars, nearest existing graphRoot worked,
            #    and fresh valid agent image ID was returned!
            ok_proc = _run_preflight_script(enforcing=1)
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
            out = json.loads(ok_proc.stdout.decode("utf-8"))
            self.assertTrue(out["ok"])
            self.assertEqual(out["inspected_ids"], {agent_img: agent_img})
            ids_cls, status_cls = image_ledger.RemoteImageLedger.classify_entries(
                out["ledger_entries"],
                build_context_hashes=built.build_context_hashes,
                inspected_ids=out["inspected_ids"],
                now=out["remote_now_epoch"],
            )
            self.assertEqual(ids_cls, {"agent": agent_img})
            self.assertEqual(status_cls, {"agent": "ok", "relay": "missing"})
            seen_env = json.loads(env_log.read_text(encoding="utf-8"))
            for forbidden in ("CONTAINER_HOST", "CONTAINERS_CONF", "CONTAINERS_STORAGE_CONF", "LD_PRELOAD"):
                self.assertNotIn(forbidden, seen_env)

            bundles = ledger_dir / "bundles"
            bundles.mkdir(mode=0o700)
            bootstrap = bundle.build_stdin_bootstrap(
                bundle_hash=built.bundle_hash, command="install-bundle", payload={}, tar_bytes=built.tar_bytes,
            )

            def check_folder_error(expected_code, *, wrong_owner=None):
                probe = _run_preflight_script(wrong_owner=wrong_owner)
                self.assertEqual(probe.returncode, 1, probe.stderr)
                self.assertEqual(json.loads(probe.stdout)["code"], expected_code)
                prefix = _wrong_bundle_owner_prelude(wrong_owner).encode("ascii") if wrong_owner else b""
                install = subprocess.run(
                    [sys.executable, "-IBS", "-"], input=prefix + bootstrap,
                    env={"HOME": str(fake_home), "PATH": "/usr/bin:/bin"}, capture_output=True, timeout=15,
                )
                self.assertEqual(install.returncode, 1)
                self.assertEqual(install.stderr, f"{expected_code}\n".encode("ascii"))

            for key, relpath, _, unsafe_mode, _ in _BUNDLE_FOLDER_CASES:
                directory = fake_home / relpath
                with self.subTest(directory=key, fault="mode"):
                    original_mode = stat.S_IMODE(directory.stat().st_mode)
                    directory.chmod(unsafe_mode)
                    try:
                        check_folder_error(f"bundle_{key}_mode")
                    finally:
                        directory.chmod(original_mode)
                with self.subTest(directory=key, fault="owner"):
                    check_folder_error(f"bundle_{key}_owner", wrong_owner=directory)

            # 2. SELinux Permissive / disabled fails closed via libselinux directly.
            perm_proc = _run_preflight_script(enforcing=0)
            self.assertNotEqual(perm_proc.returncode, 0)
            self.assertEqual(json.loads(perm_proc.stdout.decode("utf-8"))["code"], "selinux_not_enforcing")

            # 3. Non-root ancestor on podman_bin rejected by lstat.
            nonroot_proc = _run_preflight_script(enforcing=1, root_fake_paths=False)
            self.assertNotEqual(nonroot_proc.returncode, 0)
            self.assertEqual(json.loads(nonroot_proc.stdout.decode("utf-8"))["code"], "podman_missing")

            # 4. Unrelated corrupt key or negative built_at_epoch in image-ledger.json fails closed!
            ledger_file.write_text(
                json.dumps({"bogus:key": {"image_id": agent_img, "built_at_epoch": 100}}),
                encoding="utf-8",
            )
            bad_ledger_proc = _run_preflight_script(enforcing=1)
            self.assertNotEqual(bad_ledger_proc.returncode, 0)
            self.assertEqual(json.loads(bad_ledger_proc.stdout.decode("utf-8"))["code"], "ledger_corrupt")

            ledger_file.write_text(
                json.dumps({f"agent:{built.build_context_hashes['agent']}": {"image_id": agent_img, "built_at_epoch": -5}}),
                encoding="utf-8",
            )
            neg_epoch_proc = _run_preflight_script(enforcing=1)
            self.assertNotEqual(neg_epoch_proc.returncode, 0)
            self.assertEqual(json.loads(neg_epoch_proc.stdout.decode("utf-8"))["code"], "ledger_corrupt")

            # 5. _REMOTE_NONCE_PROBE_SCRIPT fails immediately on non-private 0644 socket mode.
            rt_dir = Path(tmp) / "rt"
            ocrs_dir = rt_dir / "oc-rs"
            rt_dir.mkdir(mode=0o700)
            ocrs_dir.mkdir(mode=0o700)
            bad_sock_path = ocrs_dir / "bad.sock"
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC) as s:
                s.bind(str(bad_sock_path))
                os.chmod(bad_sock_path, 0o644)
                s.listen(1)
                cfg_bad = json.dumps(
                    {"remote_sock": str(bad_sock_path), "nonce_hex": "00" * 16, "wait_s": 5.0},
                    separators=(",", ":"),
                )
                t0 = time.monotonic()
                p_mode = subprocess.run(
                    [sys.executable, "-IBS", "-"],
                    input=preflight._wrap_single_line(preflight._REMOTE_NONCE_PROBE_SCRIPT.format(cfg_json=cfg_bad)),
                    capture_output=True,
                    timeout=5,
                )
                self.assertNotEqual(p_mode.returncode, 0)
                self.assertEqual(json.loads(p_mode.stdout.decode("utf-8"))["code"], "streamlocal_forwarding_failed")
                self.assertLess(time.monotonic() - t0, 1.0)

            # 6. _REMOTE_NONCE_PROBE_SCRIPT retries transient ECONNREFUSED until socket listens.
            retry_sock = ocrs_dir / "retry.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
            try:
                srv.bind(str(retry_sock))
                os.chmod(retry_sock, 0o600)
                nonce_hex = "ab" * 16
                cfg_retry = json.dumps(
                    {"remote_sock": str(retry_sock), "nonce_hex": nonce_hex, "wait_s": 3.0},
                    separators=(",", ":"),
                )

                def _delayed_listen() -> None:
                    time.sleep(0.12)
                    srv.listen(1)
                    srv.settimeout(2.0)
                    conn, _ = srv.accept()
                    with conn:
                        data = conn.recv(16)
                        conn.sendall(data)

                t_srv = threading.Thread(target=_delayed_listen, daemon=True)
                t_srv.start()
                p_retry = subprocess.run(
                    [sys.executable, "-IBS", "-"],
                    input=preflight._wrap_single_line(preflight._REMOTE_NONCE_PROBE_SCRIPT.format(cfg_json=cfg_retry)),
                    capture_output=True,
                    timeout=5,
                )
                t_srv.join(timeout=2.0)
                self.assertEqual(p_retry.returncode, 0, p_retry.stderr)
                self.assertEqual(json.loads(p_retry.stdout.decode("utf-8")), {"ok": True, "echo_hex": nonce_hex})
            finally:
                srv.close()


def _write_exec(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    os.chmod(path, 0o755)
    return path


class RemoteImageLedgerTests(unittest.TestCase):
    def test_classify_entries_and_record_and_prune_role(self) -> None:
        h_agent = "a" * 64
        h_agent_old = "1" * 64
        h_relay = "b" * 64
        id_agent = "c" * 64
        id_agent_old = "d" * 64
        id_relay = "e" * 64
        now = 10_000

        # ok + outdated + expired + clock_skew + missing
        entries = {
            f"agent:{h_agent}": {"image_id": id_agent, "built_at_epoch": now - 60},
            f"relay:{h_relay}": {"image_id": id_relay, "built_at_epoch": now + 60},
        }
        ids, status = image_ledger.RemoteImageLedger.classify_entries(
            entries,
            build_context_hashes={"agent": h_agent, "relay": h_relay},
            inspected_ids={id_agent: id_agent, id_relay: id_relay},
            now=now,
        )
        self.assertEqual(ids, {"agent": id_agent})
        self.assertEqual(status, {"agent": "ok", "relay": "clock_skew"})

        # expired + outdated
        entries2 = {
            f"agent:{h_agent_old}": {"image_id": id_agent_old, "built_at_epoch": now - 10},
            f"relay:{h_relay}": {"image_id": id_relay, "built_at_epoch": 1},
        }
        ids2, status2 = image_ledger.RemoteImageLedger.classify_entries(
            entries2,
            build_context_hashes={"agent": h_agent, "relay": h_relay},
            inspected_ids={id_relay: id_relay},
            now=1 + image_ledger.MAX_IMAGE_AGE_SECONDS + 10,
        )
        self.assertEqual(ids2, {})
        self.assertEqual(status2, {"agent": "outdated", "relay": "expired"})

        # missing from podman store
        ids3, status3 = image_ledger.RemoteImageLedger.classify_entries(
            {f"agent:{h_agent}": {"image_id": id_agent, "built_at_epoch": now - 5}},
            build_context_hashes={"agent": h_agent, "relay": h_relay},
            inspected_ids={id_agent: ""},
            now=now,
        )
        self.assertEqual(ids3, {})
        self.assertEqual(status3, {"agent": "missing", "relay": "missing"})

        # record_and_prune_role prunes older same-role entries and keeps shared IDs unpruned
        with tempfile.TemporaryDirectory(prefix="oc-il-") as tmp:
            root = Path(tmp) / "state"
            root.mkdir(mode=0o700)
            ledger = image_ledger.RemoteImageLedger(root / "image-ledger.json")
            ledger.record("agent", h_agent_old, id_agent_old, now=100)
            ledger.record("relay", h_relay, id_relay, now=100)
            pruned = ledger.record_and_prune_role("agent", h_agent, id_agent, now=200)
            self.assertEqual(pruned, [id_agent_old])
            loaded = ledger.load()
            self.assertEqual(set(loaded), {f"agent:{h_agent}", f"relay:{h_relay}"})

            # If another role shares the same image_id, do not return it for pruning.
            ledger.record("agent", h_agent_old, id_relay, now=210)
            pruned2 = ledger.record_and_prune_role("agent", h_agent, id_agent, now=220)
            self.assertEqual(pruned2, [])


class RemoteImageBuilderTests(unittest.TestCase):
    def _make_fake_git(self, path: Path, log_path: Path, *, mode: str = "ok") -> Path:
        return _write_exec(
            path,
            f"""
import json, os, pathlib, sys
log_p = pathlib.Path({str(log_path)!r})
recs = json.loads(log_p.read_text()) if log_p.exists() else []
recs.append({{"argv": sys.argv[1:], "env": dict(os.environ)}})
log_p.write_text(json.dumps(recs))
args = sys.argv[1:]
mode = {mode!r}
if "init" in args:
    dest = pathlib.Path(args[-1])
    dest.mkdir(parents=True, exist_ok=True)
    (dest / ".git").mkdir(exist_ok=True)
    sys.exit(0)
if "fetch" in args:
    if mode == "fail_fetch":
        sys.stderr.write("fatal: network unreachable\\n")
        sys.exit(128)
    c_idx = args.index("-C")
    dest = pathlib.Path(args[c_idx + 1])
    commit = args[-1]
    (dest / ".git" / "FETCH_HEAD").write_text(commit)
    sys.exit(0)
if "rev-parse" in args:
    c_idx = args.index("-C")
    dest = pathlib.Path(args[c_idx + 1])
    if mode == "bad_fetch_head" and args[-1] == "FETCH_HEAD":
        print("0" * 40)
        sys.exit(0)
    if mode == "bad_head" and args[-1] == "HEAD":
        print("0" * 40)
        sys.exit(0)
    print((dest / ".git" / "FETCH_HEAD").read_text().strip())
    sys.exit(0)
if "checkout" in args:
    c_idx = args.index("-C")
    dest = pathlib.Path(args[c_idx + 1])
    (dest / "oh-my-zsh.sh").write_text("# pinned\\n")
    if mode == "symlink":
        (dest / "evil-link").symlink_to("/etc/passwd")
    sys.exit(0)
sys.exit(1)
""",
        )

    def _make_fake_podman(self, path: Path, log_path: Path, *, behavior: str = "ok") -> Path:
        return _write_exec(
            path,
            f"""
import json, os, pathlib, signal, subprocess, sys, time
log_p = pathlib.Path({str(log_path)!r})
recs = json.loads(log_p.read_text()) if log_p.exists() else []
recs.append({{"argv": sys.argv[1:], "env": dict(os.environ)}})
log_p.write_text(json.dumps(recs))
args = sys.argv[1:]
behavior = {behavior!r}
if args[:2] == ["info", "--format"]:
    print(json.dumps({{"store": {{"graphRoot": str(pathlib.Path(os.environ["HOME"]))}}}}))
    sys.exit(0)
if args[:1] == ["build"]:
    if behavior == "enospc":
        sys.stderr.write("Error: write /var: no space left on device\\n")
        sys.exit(1)
    if behavior == "late_enospc":
        sys.stderr.write(("STEP 1: downloading layers\\n" * 600))
        sys.stderr.write("\\x1b[31mError: write /var/tmp: no space left on device\\x1b[0m\\r\\n")
        sys.exit(1)
    if behavior == "late_fail_build":
        sys.stderr.write(("STEP 1: apk fetch progress\\n" * 600))
        sys.stderr.write("\\x1b]0;title\\x07ERROR: package foo-1.2 not found\\nfinal build line 2\\n")
        sys.exit(1)
    if behavior == "fail_build":
        sys.stderr.write("Error: registry error\\n")
        sys.exit(1)
    if behavior == "ignore_sigterm":
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        child = subprocess.Popen(
            [sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"],
        )
        pid_file = pathlib.Path(os.environ["HOME"]) / "build-pids.json"
        pid_file.write_text(json.dumps({{"parent": os.getpid(), "child": child.pid}}))
        time.sleep(60)
        sys.exit(0)
    if behavior == "fast_parent_stubborn_grandchild":
        signal.signal(signal.SIGTERM, lambda _s, _f: os._exit(0))
        child = subprocess.Popen(
            [sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"],
        )
        pid_file = pathlib.Path(os.environ["HOME"]) / "build-pids.json"
        pid_file.write_text(json.dumps({{"parent": os.getpid(), "child": child.pid}}))
        time.sleep(60)
        sys.exit(0)
    iid_idx = args.index("--iidfile")
    iid_file = pathlib.Path(args[iid_idx + 1])
    role = "relay" if "Containerfile.relay" in " ".join(args) else "agent"
    ctx_dir = pathlib.Path(args[-1])
    if role == "agent":
        assert (ctx_dir / "oh-my-zsh-pinned" / "oh-my-zsh.sh").is_file()
        assert not (ctx_dir / "oh-my-zsh-pinned" / ".oc-omz-receipt.json").exists()
    img = ("1" * 64) if role == "relay" else ("2" * 64)
    if behavior == "second_build":
        img = ("3" * 64) if role == "relay" else ("4" * 64)
    if behavior == "bad_iid":
        iid_file.write_text("not-hex\\n")
        sys.exit(0)
    iid_file.write_text("sha256:" + img + "\\n")
    sys.exit(0)
if args[:3] == ["image", "inspect", "--format"]:
    fmt = args[3]
    target = args[4]
    if behavior == "inspect_mismatch":
        print("f" * 64)
        sys.exit(0)
    if fmt == "{{{{.Id}}}}":
        print(target)
        sys.exit(0)
    if fmt == "json":
        if behavior == "prune_foreign_tag":
            print(json.dumps([{{"Id": target, "Labels": {{"oc.sandbox": "1", "oc.remote": "1", "oc.role": "relay"}}, "RepoTags": ["user/custom:latest"]}}]))
            sys.exit(0)
        if behavior == "prune_bad_inspect":
            sys.exit(1)
        if behavior == "prune_ambiguous":
            print("not-json")
            sys.exit(0)
        role = "relay" if target == ("1" * 64) else "agent"
        print(json.dumps([{{"Id": target, "Labels": {{"oc.sandbox": "1", "oc.remote": "1", "oc.role": role}}, "RepoTags": []}}]))
        sys.exit(0)
if args[:1] == ["rmi"]:
    assert "-f" not in args and "--force" not in args
    if behavior == "rmi_in_use":
        sys.stderr.write("Error: image is in use by a container\\n")
        sys.exit(1)
    sys.exit(0)
sys.exit(1)
""",
        )

    def _open_stdin(self) -> io.FileIO:
        """Return an input that stays open: end of input means the caller is gone and stops a build."""
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, write_fd)
        reader = open(read_fd, "rb", buffering=0)
        self.addCleanup(reader.close)
        return reader

    def _bundle_files(self) -> dict[str, bytes]:
        ctx = templates.remote_build_context(ROOT)
        return {f"build/{k}": v for k, v in ctx.items()}

    def test_happy_path_cache_reuse_rebuild_pruning_and_hardened_git(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oc-ib-") as tmp:
            tpath = Path(tmp)
            home = tpath / "home"
            home.mkdir(mode=0o700)
            state_root = tpath / "state"
            state_root.mkdir(mode=0o700)
            # Plant crash remnants (anchored) and an unrelated file that must NOT be deleted!
            (state_root / ".build-abcdef012345").mkdir(mode=0o700)
            (state_root / ".omz-stage-abcdef012345").mkdir(mode=0o700)
            (state_root / ".omz-old-abcdef012345").mkdir(mode=0o700)
            keep_dir = state_root / ".build-keep"
            keep_dir.mkdir(mode=0o700)

            git_log = tpath / "git.json"
            pod_log = tpath / "podman.json"
            fake_git = self._make_fake_git(tpath / "git", git_log)
            fake_pod = self._make_fake_podman(tpath / "podman", pod_log, behavior="ok")

            r_fd, w_fd = os.pipe()
            try:
                out = io.BytesIO()
                cfg = image_builder.BuildConfig(
                    podman_bin=str(fake_pod),
                    git_bin=str(fake_git),
                    min_free_bytes=1,
                    heartbeat_s=0.05,
                )
                with os.fdopen(r_fd, "rb", buffering=0) as in_s:
                    r_fd = -1
                    rc = image_builder.run_build_images(
                        {},
                        bundle_files=self._bundle_files(),
                        in_stream=in_s,
                        out_stream=out,
                        state_root=state_root,
                        home_dir=home,
                        config_override=cfg,
                        now_fn=lambda: 1000.0,
                    )
                self.assertEqual(rc, 0, out.getvalue())
            finally:
                if r_fd >= 0:
                    os.close(r_fd)
                os.close(w_fd)

            lines = [json.loads(ln) for ln in out.getvalue().decode("utf-8").splitlines()]
            self.assertEqual(lines[-1]["event"], "result")
            self.assertEqual(lines[-1]["built_roles"], ["relay", "agent"])
            self.assertEqual(lines[-1]["image_ids"], {"relay": "1" * 64, "agent": "2" * 64})
            # Anchored remnants swept; non-matching dir untouched; lock still present.
            self.assertFalse((state_root / ".build-abcdef012345").exists())
            self.assertFalse((state_root / ".omz-stage-abcdef012345").exists())
            self.assertFalse((state_root / ".omz-old-abcdef012345").exists())
            self.assertTrue(keep_dir.exists())
            self.assertTrue((state_root / "image-build.lock").exists())
            self.assertEqual(stat.S_IMODE(os.lstat(state_root / "image-ledger.json").st_mode), 0o600)

            # Verify hardened git environment & flags.
            git_calls = json.loads(git_log.read_text())
            self.assertGreaterEqual(len(git_calls), 8)
            first_git = git_calls[0]
            self.assertEqual(first_git["env"]["GIT_CONFIG_NOSYSTEM"], "1")
            self.assertEqual(first_git["env"]["GIT_CONFIG_GLOBAL"], "/dev/null")
            self.assertEqual(first_git["env"]["GIT_CONFIG_SYSTEM"], "/dev/null")
            self.assertEqual(first_git["env"]["GIT_ATTR_NOSYSTEM"], "1")
            self.assertEqual(first_git["env"]["GIT_ALLOW_PROTOCOL"], "https")
            self.assertEqual(first_git["env"]["GIT_SSH_COMMAND"], "/bin/false")
            self.assertIn("--template=", first_git["argv"])
            self.assertIn("http.followRedirects=false", first_git["argv"])
            self.assertIn("protocol.allow=never", first_git["argv"])
            self.assertIn("protocol.https.allow=always", first_git["argv"])
            self.assertIn("transfer.fsckObjects=true", first_git["argv"])

            # Verify podman build args (labels + --build-arg OHMYZSH_DIR=oh-my-zsh-pinned).
            pod_calls = json.loads(pod_log.read_text())
            agent_build = next(c["argv"] for c in pod_calls if c["argv"][0] == "build" and "Containerfile.agent" in " ".join(c["argv"]))
            self.assertIn("--build-arg", agent_build)
            self.assertIn("OHMYZSH_DIR=oh-my-zsh-pinned", agent_build)
            self.assertIn("oc.sandbox=1", agent_build)
            self.assertIn("oc.remote=1", agent_build)
            self.assertIn("oc.role=agent", agent_build)

            # Second run with fresh ledger skips both builds and skips git completely.
            git_log.unlink()
            r_fd, w_fd = os.pipe()
            try:
                out2 = io.BytesIO()
                with os.fdopen(r_fd, "rb", buffering=0) as in_s:
                    r_fd = -1
                    rc2 = image_builder.run_build_images(
                        {},
                        bundle_files=self._bundle_files(),
                        in_stream=in_s,
                        out_stream=out2,
                        state_root=state_root,
                        home_dir=home,
                        config_override=cfg,
                        now_fn=lambda: 1100.0,
                    )
                self.assertEqual(rc2, 0)
            finally:
                if r_fd >= 0:
                    os.close(r_fd)
                os.close(w_fd)
            res2 = json.loads(out2.getvalue().decode("utf-8").splitlines()[-1])
            self.assertEqual(res2["built_roles"], [])
            self.assertFalse(git_log.exists())

            # Rebuild with new image IDs swaps oh-my-zsh-pinned (2-step) and non-force prunes old IDs.
            pod_log.unlink()
            fake_pod2 = self._make_fake_podman(tpath / "podman2", pod_log, behavior="second_build")
            cfg_reb = image_builder.BuildConfig(
                podman_bin=str(fake_pod2),
                git_bin=str(fake_git),
                rebuild=True,
                min_free_bytes=1,
            )
            r_fd, w_fd = os.pipe()
            try:
                out3 = io.BytesIO()
                with os.fdopen(r_fd, "rb", buffering=0) as in_s:
                    r_fd = -1
                    rc3 = image_builder.run_build_images(
                        {},
                        bundle_files=self._bundle_files(),
                        in_stream=in_s,
                        out_stream=out3,
                        state_root=state_root,
                        home_dir=home,
                        config_override=cfg_reb,
                        now_fn=lambda: 1200.0,
                    )
                self.assertEqual(rc3, 0, out3.getvalue())
            finally:
                if r_fd >= 0:
                    os.close(r_fd)
                os.close(w_fd)
            res3 = json.loads(out3.getvalue().decode("utf-8").splitlines()[-1])
            self.assertEqual(res3["image_ids"], {"relay": "3" * 64, "agent": "4" * 64})
            pod_calls3 = json.loads(pod_log.read_text())
            rmi_calls = [c["argv"] for c in pod_calls3 if c["argv"][0] == "rmi"]
            self.assertEqual(rmi_calls, [["rmi", "1" * 64], ["rmi", "2" * 64]])

    def test_interrupted_build_ignoring_sigterm_kills_parent_and_grandchild(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oc-abort-") as tmp:
            tpath = Path(tmp)
            home = tpath / "home"
            home.mkdir(mode=0o700)
            state_root = tpath / "state"
            state_root.mkdir(mode=0o700)
            pod_log = tpath / "podman.json"
            fake_pod = self._make_fake_podman(tpath / "podman", pod_log, behavior="ignore_sigterm")
            cfg = image_builder.BuildConfig(
                podman_bin=str(fake_pod),
                min_free_bytes=1,
                kill_grace_s=0.15,
            )

            r_fd, w_fd = os.pipe()
            out = io.BytesIO()
            result_box: list[int] = []

            def _run() -> None:
                with os.fdopen(r_fd, "rb", buffering=0) as in_s:
                    result_box.append(
                        image_builder.run_build_images(
                            {},
                            bundle_files=self._bundle_files(),
                            in_stream=in_s,
                            out_stream=out,
                            state_root=state_root,
                            home_dir=home,
                            config_override=cfg,
                        )
                    )

            t = threading.Thread(target=_run)
            t.start()
            pid_file = home / "build-pids.json"
            deadline = time.monotonic() + 5.0
            while not pid_file.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(pid_file.exists(), "stub podman did not start")
            pids = json.loads(pid_file.read_text())
            # Trigger stdin EOF (simulating SSH disconnect / Ctrl-C)
            os.close(w_fd)
            t.join(timeout=8.0)
            self.assertFalse(t.is_alive())
            self.assertEqual(result_box, [1])
            err = json.loads(out.getvalue().decode("utf-8").splitlines()[-1])
            self.assertEqual(err["code"], "build_aborted")
            # Both parent stub and SIGTERM-ignoring grandchild must be dead!
            for pid in (pids["parent"], pids["child"]):
                kill_deadline = time.monotonic() + 1.5
                while time.monotonic() < kill_deadline:
                    try:
                        os.kill(pid, 0)
                    except ProcessLookupError:
                        break
                    time.sleep(0.02)
                with self.assertRaises(ProcessLookupError):
                    os.kill(pid, 0)
            # No temp dirs left, lock still present and immediately lockable, no ledger written.
            self.assertFalse(any(p.name.startswith(".build-") for p in state_root.iterdir()))
            self.assertFalse((state_root / "image-ledger.json").exists())
            lfd = os.open(state_root / "image-build.lock", os.O_RDWR)
            try:
                fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(lfd, fcntl.LOCK_UN)
            finally:
                os.close(lfd)

    def test_signal_abort_is_lock_free_and_kills_process_group_without_fixed_wait(self) -> None:
        # Proof that _BuildWatchdog holds zero locks on the signal/abort path.
        wd_check = image_builder._BuildWatchdog(in_stream=None, kill_grace_s=0.1)
        self.assertFalse(hasattr(wd_check, "_lock"))
        self.assertFalse(hasattr(wd_check, "_active_proc"))
        self.assertIs(type(wd_check._aborted), bool)
        wd_check.trigger_abort()
        self.assertTrue(wd_check.aborted)

        # Real SIGTERM and SIGHUP delivered to the main thread once stub podman + grandchild signal readiness,
        # including fast-exiting parent with SIGTERM-ignoring grandchild (WNOWAIT keeps PGID pinned for SIGKILL).
        for sig, behavior in (
            (signal.SIGTERM, "ignore_sigterm"),
            (signal.SIGHUP, "fast_parent_stubborn_grandchild"),
        ):
            with self.subTest(sig=sig.name, behavior=behavior), tempfile.TemporaryDirectory(prefix="oc-sig-") as tmp:
                tpath = Path(tmp)
                home = tpath / "home"
                home.mkdir(mode=0o700)
                state_root = tpath / "state"
                state_root.mkdir(mode=0o700)
                pod_log = tpath / "podman.json"
                fake_pod = self._make_fake_podman(tpath / "podman", pod_log, behavior=behavior)
                cfg = image_builder.BuildConfig(
                    podman_bin=str(fake_pod),
                    min_free_bytes=1,
                    kill_grace_s=0.15,
                )
                pid_file = home / "build-pids.json"
                pids_box: dict[str, int] = {}
                main_pid = os.getpid()

                def _signal_when_ready(target_sig=sig, pfile=pid_file, box=pids_box) -> None:
                    deadline = time.monotonic() + 5.0
                    while time.monotonic() < deadline:
                        if pfile.exists():
                            raw = pfile.read_text(encoding="utf-8")
                            if raw.strip().endswith("}"):
                                box.update(json.loads(raw))
                                os.kill(main_pid, target_sig)
                                return
                        time.sleep(0.01)

                signaler = threading.Thread(target=_signal_when_ready, daemon=True)
                signaler.start()
                r_fd, w_fd = os.pipe()
                out = io.BytesIO()
                try:
                    with os.fdopen(r_fd, "rb", buffering=0) as in_s:
                        r_fd = -1
                        rc = image_builder.run_build_images(
                            {},
                            bundle_files=self._bundle_files(),
                            in_stream=in_s,
                            out_stream=out,
                            state_root=state_root,
                            home_dir=home,
                            config_override=cfg,
                        )
                finally:
                    if r_fd >= 0:
                        os.close(r_fd)
                    os.close(w_fd)
                    signaler.join(timeout=5.0)
                self.assertEqual(rc, 1)
                self.assertIn("parent", pids_box)
                self.assertIn("child", pids_box)
                err = json.loads(out.getvalue().decode("utf-8").splitlines()[-1])
                self.assertEqual(err["code"], "build_aborted")
                for pid in (pids_box["parent"], pids_box["child"]):
                    kill_deadline = time.monotonic() + 2.0
                    while time.monotonic() < kill_deadline:
                        try:
                            os.kill(pid, 0)
                        except ProcessLookupError:
                            break
                        time.sleep(0.02)
                    with self.assertRaises(ProcessLookupError):
                        os.kill(pid, 0)
                self.assertFalse(any(p.name.startswith(".build-") for p in state_root.iterdir()))

    def test_late_stderr_tail_preserves_enospc_and_sanitized_last_lines(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oc-tail-") as tmp:
            tpath = Path(tmp)
            home = tpath / "home"
            home.mkdir(mode=0o700)
            pod_log = tpath / "pod.json"

            # 1. >8 KiB leading stderr followed by ANSI-colored ENOSPC -> disk_low with clean tail.
            fp_en = self._make_fake_podman(tpath / "pm-late-en", pod_log, behavior="late_enospc")
            out_en = io.BytesIO()
            rc_en = image_builder.run_build_images(
                {},
                bundle_files=self._bundle_files(),
                in_stream=self._open_stdin(),
                out_stream=out_en,
                state_root=tpath / "sr-en",
                home_dir=home,
                config_override=image_builder.BuildConfig(podman_bin=str(fp_en), min_free_bytes=1),
            )
            self.assertEqual(rc_en, 1)
            err_en = json.loads(out_en.getvalue().decode("utf-8").splitlines()[-1])
            self.assertEqual(err_en["code"], "disk_low")
            self.assertIn("disk full", err_en["message"])
            self.assertIn("no space left on device", err_en["message"])
            self.assertNotIn("\x1b", err_en["message"])

            # 2. >8 KiB leading stderr followed by OSC/control-char error -> last lines reach user cleanly.
            fp_fail = self._make_fake_podman(tpath / "pm-late-fail", pod_log, behavior="late_fail_build")
            out_fail = io.BytesIO()
            rc_fail = image_builder.run_build_images(
                {},
                bundle_files=self._bundle_files(),
                in_stream=self._open_stdin(),
                out_stream=out_fail,
                state_root=tpath / "sr-fail",
                home_dir=home,
                config_override=image_builder.BuildConfig(podman_bin=str(fp_fail), min_free_bytes=1),
            )
            self.assertEqual(rc_fail, 1)
            err_fail = json.loads(out_fail.getvalue().decode("utf-8").splitlines()[-1])
            self.assertEqual(err_fail["code"], "image_build_failed")
            self.assertIn("package foo-1.2 not found", err_fail["message"])
            self.assertIn("final build line 2", err_fail["message"])
            self.assertNotIn("\x1b", err_fail["message"])
            self.assertNotIn("\x07", err_fail["message"])

            # 3. Verify _format_stderr_tail empty & max_chars truncation branches + session formatting.
            self.assertEqual(image_builder._format_stderr_tail("   \n\x1b[31m\x1b[0m  "), "")
            self.assertEqual(image_builder._format_stderr_tail("a" * 50, max_chars=20), "a" * 20)
            rse = session.RemoteSessionError("image_build_failed", f"Remote image build failed on h ({err_fail['message']})", "retry")
            rendered = session.format_remote_error(rse)
            self.assertIn("package foo-1.2 not found", rendered)
            self.assertIn("final build line 2", rendered)

    def test_concurrency_lock_enospc_corrupt_ledger_and_safe_prune_fallbacks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oc-edge-") as tmp:
            tpath = Path(tmp)
            home = tpath / "home"
            home.mkdir(mode=0o700)
            state_root = tpath / "state"
            state_root.mkdir(mode=0o700)
            pod_log = tpath / "pod.json"
            git_log = tpath / "git.json"
            fake_pod = self._make_fake_podman(tpath / "podman", pod_log, behavior="enospc")
            fake_git = self._make_fake_git(tpath / "git", git_log)
            cfg_enospc = image_builder.BuildConfig(podman_bin=str(fake_pod), git_bin=str(fake_git), min_free_bytes=1)

            # 1. Held build lock fails fast with image_build_in_progress.
            lfd = os.open(state_root / "image-build.lock", os.O_RDWR | os.O_CREAT, 0o600)
            fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                out = io.BytesIO()
                rc = image_builder.run_build_images(
                    {},
                    bundle_files=self._bundle_files(),
                    in_stream=self._open_stdin(),
                    out_stream=out,
                    state_root=state_root,
                    home_dir=home,
                    config_override=cfg_enospc,
                )
                self.assertEqual(rc, 1)
                self.assertEqual(json.loads(out.getvalue().decode().splitlines()[-1])["code"], "image_build_in_progress")
            finally:
                fcntl.flock(lfd, fcntl.LOCK_UN)
                os.close(lfd)

            # 2. Corrupt ledger refuses fail-closed without overwriting or deleting the file.
            lpath = state_root / "image-ledger.json"
            lpath.write_text("{corrupt", encoding="utf-8")
            os.chmod(lpath, 0o600)
            out_corrupt = io.BytesIO()
            rc_c = image_builder.run_build_images(
                {},
                bundle_files=self._bundle_files(),
                in_stream=self._open_stdin(),
                out_stream=out_corrupt,
                state_root=state_root,
                home_dir=home,
                config_override=cfg_enospc,
            )
            self.assertEqual(rc_c, 1)
            self.assertEqual(json.loads(out_corrupt.getvalue().decode().splitlines()[-1])["code"], "ledger_corrupt")
            self.assertEqual(lpath.read_text(encoding="utf-8"), "{corrupt")
            lpath.unlink()

            # 3. Mid-build ENOSPC reports disk_low and leaves zero temp build dirs.
            out_en = io.BytesIO()
            r_en, w_en = os.pipe()
            try:
                with os.fdopen(r_en, "rb", buffering=0) as in_en:
                    rc_en = image_builder.run_build_images(
                        {},
                        bundle_files=self._bundle_files(),
                        in_stream=in_en,
                        out_stream=out_en,
                        state_root=state_root,
                        home_dir=home,
                        config_override=cfg_enospc,
                    )
            finally:
                os.close(w_en)
            self.assertEqual(rc_en, 1)
            self.assertEqual(json.loads(out_en.getvalue().decode().splitlines()[-1])["code"], "disk_low")
            self.assertFalse(any(p.name.startswith(".build-") for p in state_root.iterdir()))

            # 4. Safe prune leaves image untouched with note on foreign tag, inspect failure, ambiguous JSON, or rmi error.
            for beh, want_sub in (
                ("prune_foreign_tag", "labels or tags did not match"),
                ("prune_bad_inspect", "inspect unavailable"),
                ("prune_ambiguous", "ambiguous inspect output"),
                ("rmi_in_use", "in use by a container"),
            ):
                p_bin = self._make_fake_podman(tpath / f"pm-{beh}", pod_log, behavior=beh)
                events: list[dict[str, object]] = []
                with image_builder._BuildWatchdog(in_stream=None, kill_grace_s=0.1) as wd:
                    notes = image_builder._prune_old_role_images(
                        str(p_bin),
                        role="relay",
                        old_ids=["1" * 64],
                        home_dir=home,
                        watchdog=wd,
                        emit=events.append,
                    )
                self.assertEqual(len(notes), 1)
                self.assertIn(want_sub, notes[0])

    def test_worker_dispatch_build_images_and_error_paths(self) -> None:
        out = io.BytesIO()
        rc = worker.run_command(
            "build-images",
            {"podman_bin": "/nonexistent/podman"},
            bundle_files={},
            in_stream=self._open_stdin(),
            out_stream=out,
        )
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out.getvalue().decode().splitlines()[-1])["code"], "podman_missing")


class RemoteSshStreamingAndAttachTests(unittest.TestCase):
    def test_run_exec_checks_tunnel_during_communication_and_reaps_child(self):
        home = Path("/tmp")
        profile = RemoteProfile(
            profile_key="default",
            config_path=home / "remote-ssh.env",
            user="dev",
            host="10.20.30.40",
            port=2222,
            known_hosts_path=home / "known_hosts",
            podman_bin="/usr/bin/podman",
            agent_mode="env",
            keeper_bin=None,
            keeper_config=None,
        )
        agent = ssh.ManagedAgent(ssh_auth_sock=home / "agent.sock", mode="external", pid=None)
        client = ssh.HardenedSshClient(profile, "10.20.30.40", agent, home=home)
        cmd = [sys.executable, "-IBS", "-c", "import time; time.sleep(30)"]
        real_popen = subprocess.Popen
        children: list[subprocess.Popen[bytes]] = []

        def record_child(*args, **kwargs):
            child = real_popen(*args, **kwargs)
            self.addCleanup(ssh.terminate_process_group, child)
            children.append(child)
            return child

        check_running = MagicMock(side_effect=[None, ssh.SshTransportError("test reverse tunnel ended")])
        with (
            patch.object(ssh, "exec_ssh_argv", return_value=cmd),
            patch.object(ssh.subprocess, "Popen", side_effect=record_child),
            self.assertRaisesRegex(ssh.SshTransportError, "test reverse tunnel ended"),
        ):
            client.run_exec(stdin_bytes=b"", timeout_s=2, check_running=check_running)

        self.assertEqual(check_running.call_count, 2)
        self.assertEqual(len(children), 1)
        child = children[0]
        self.assertIsNotNone(child.returncode)
        self.assertTrue(child.stdin.closed and child.stdout.closed and child.stderr.closed)

    def test_attach_loader_forwards_quoted_podman_bin_and_rejects_bad_paths(self) -> None:
        h = "a" * 64
        sid = "b" * 32
        b64 = ssh.build_verified_attach_loader_urlsafe_b64(
            bundle_hash=h,
            subcmd="attach-tui",
            target_id=sid,
            podman_bin="/opt/custom/bin/podman",
        )
        src = base64.urlsafe_b64decode(b64).decode("ascii")
        self.assertIn("pbin='/opt/custom/bin/podman'", src)
        self.assertIn("'OC_PODMAN_BIN':pbin", src)

        with self.assertRaises(ssh.SshTransportError):
            ssh.build_verified_attach_loader_urlsafe_b64(
                bundle_hash=h,
                subcmd="attach-tui",
                target_id=sid,
                podman_bin="/usr/bin/podman;evil",
            )

    def test_run_control_stream_keeps_stdin_open_and_enforces_bounds(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oc-cs-") as tmp:
            tpath = Path(tmp)
            kh = tpath / "known_hosts"
            kh.write_text("", encoding="utf-8")
            profile = RemoteProfile(
                profile_key="default",
                config_path=tpath / "remote-ssh.env",
                user="dev",
                host="10.20.30.40",
                port=2222,
                known_hosts_path=kh,
                podman_bin="/usr/bin/podman",
                agent_mode="env",
                keeper_bin=None,
                keeper_config=None,
            )
            agent = ssh.ManagedAgent(ssh_auth_sock=tpath / "agent.sock", mode="external", pid=None)
            client = ssh.HardenedSshClient(profile, "10.20.30.40", agent, home=tpath)

            # Fake control ssh process: reads 1 bootstrap line, verifies stdin is STILL open, emits 2 JSON lines, exits 0.
            def _open_ok():
                code = (
                    "import select, sys\n"
                    "line = sys.stdin.buffer.readline()\n"
                    "assert line.endswith(b'\\n')\n"
                    "r, _, _ = select.select([sys.stdin.buffer], [], [], 0.05)\n"
                    "assert not r, 'stdin must stay open during streaming'\n"
                    "sys.stdout.buffer.write(b'{\"event\":\"progress\",\"status\":\"step1\"}\\n')\n"
                    "sys.stdout.buffer.write(b'{\"event\":\"result\",\"ok\":true}\\n')\n"
                    "sys.stdout.buffer.flush()\n"
                )
                return subprocess.Popen(
                    [sys.executable, "-u", "-c", code],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    start_new_session=True,
                )

            seen: list[bytes] = []
            with mock.patch.object(client, "open_control_process", side_effect=_open_ok):
                res = client.run_control_stream(bootstrap_bytes=b"boot\n", on_line=seen.append)
            self.assertEqual(res.returncode, 0)
            self.assertEqual(len(seen), 2)

            # Exceeding max_line_bytes fails closed and cleans up child.
            def _open_big_line():
                return subprocess.Popen(
                    [sys.executable, "-u", "-c", "import sys; sys.stdout.buffer.write(b'x'*200 + b'\\n'); sys.stdout.buffer.flush()"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    start_new_session=True,
                )

            with mock.patch.object(client, "open_control_process", side_effect=_open_big_line):
                with self.assertRaises(ssh.SshTransportError):
                    client.run_control_stream(bootstrap_bytes=b"b\n", on_line=lambda _l: None, max_line_bytes=32)

            # Exceeding max_lines fails closed.
            def _open_many_lines():
                return subprocess.Popen(
                    [sys.executable, "-u", "-c", "import sys; sys.stdout.buffer.write(b'a\\nb\\nc\\n'); sys.stdout.buffer.flush()"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    start_new_session=True,
                )

            with mock.patch.object(client, "open_control_process", side_effect=_open_many_lines):
                with self.assertRaises(ssh.SshTransportError):
                    client.run_control_stream(bootstrap_bytes=b"b\n", on_line=lambda _l: None, max_lines=2)

            # Idle timeout fails closed.
            def _open_hang():
                return subprocess.Popen(
                    [sys.executable, "-u", "-c", "import time; time.sleep(10)"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    start_new_session=True,
                )

            with mock.patch.object(client, "open_control_process", side_effect=_open_hang):
                with self.assertRaises(ssh.SshTransportError):
                    client.run_control_stream(
                        bootstrap_bytes=b"b\n",
                        on_line=lambda _l: None,
                        wall_timeout_s=5.0,
                        idle_timeout_s=0.1,
                    )


class RemoteBuildSessionAndCliMatrixTests(unittest.TestCase):
    def test_bundle_install_reports_only_exact_bootstrap_reasons(self) -> None:
        built = bundle.build_remote_bundle(ROOT)
        generic = "Remote bundle installation exited 1"
        drift = generic + " (Bundle contents did not match the manifest)"
        marker = b"bundle drift\n"
        limit = ssh._MAX_REMOTE_ERROR_BYTES
        cases = (
            (marker, drift),
            (b"Company login banner\nSSH warning\n" + marker, drift),
            (b"unsafe dir\n" + marker + b"private payload", drift),
            (b"x" * limit + b"\n" + marker, drift),
            (b"x" + marker + b"x" * (limit - len(marker)), generic),
            (b" private-host bundle drift\n", generic),
            (b"bundle drift", generic),
            (b"bundle drift \n", generic),
            (b"bundle_system_error\n", generic + " (The remote computer reported a system error while installing.)"),
            (b"remote traceback\x1b[32m", generic),
            (b"", generic),
        )
        for stderr, expected in cases:
            with self.subTest(stderr=stderr):
                ssh_client = _FakeSsh([_FakeRunResult(1, b"", stderr)])
                with self.assertRaises(session.RemoteSessionError) as failure:
                    session._install_bundle_if_needed(ssh_client, built)
                self.assertEqual(failure.exception.code, "bundle_install_failed")
                self.assertEqual(failure.exception.cause, expected)
                self.assertIn(expected, session.format_remote_error(failure.exception))

    def test_bundle_path_advice_is_specific_and_shared_with_preflight(self) -> None:
        built = bundle.build_remote_bundle(ROOT)
        for key, _, path, _, chmod_mode in _BUNDLE_FOLDER_CASES:
            for kind in ("owner", "mode"):
                with self.subTest(folder=key, fault=kind):
                    code = f"bundle_{key}_{kind}"
                    stderr = f"SSH warning\n{code}\n".encode("ascii")
                    client = _FakeSsh([_FakeRunResult(1, b"", stderr)])
                    with self.assertRaises(session.RemoteSessionError) as failure:
                        session._install_bundle_if_needed(client, built)
                    cause = failure.exception.cause
                    if key == "home":
                        self.assertIn("remote home folder", cause)
                    else:
                        self.assertIn(f"{path} ", cause)
                    advice = failure.exception.next_step
                    if kind == "owner":
                        self.assertIn("does not belong to this account", cause)
                        self.assertNotIn("chmod", advice)
                    else:
                        self.assertIn("group or others", cause)
                        self.assertIn(f"chmod {chmod_mode} {path}'", advice)
                    payload = json.dumps({"ok": False, "code": code, "detail": "private remote text"}).encode("ascii")
                    client = _FakeSsh([_FakeRunResult(1, payload)])
                    with self.assertRaises(preflight.PreflightError) as preflight_failure:
                        preflight.run_remote_preflight(client, built)
                    self.assertTrue(cause.endswith(f"({preflight_failure.exception.message})"))
                    self.assertEqual(preflight_failure.exception.remediation, advice)

    def test_intent_defense_in_depth_refuses_assume_yes_and_rebuild_outside_build_images(self) -> None:
        with self.assertRaises(session.RemoteSessionError) as cm:
            session.RemoteLaunchIntent(None, "default", "launch", assume_yes=True)
        self.assertEqual(cm.exception.code, "invalid_assume_yes")

        with self.assertRaises(session.RemoteSessionError) as cm2:
            session.RemoteLaunchIntent(None, "default", "preflight", rebuild=True)
        self.assertEqual(cm2.exception.code, "invalid_rebuild")

        ok = session.RemoteLaunchIntent(None, "default", "build-images", rebuild=True, assume_yes=True)
        self.assertTrue(ok.assume_yes and ok.rebuild)

    def test_build_images_session_consent_before_write_and_preflight_output(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oc-rsb-") as tmp:
            tpath = Path(tmp)
            cfg_dir = tpath / "cfg"
            state_dir = tpath / "state"
            sb_dir = tpath / "sb"
            for d in (cfg_dir, state_dir, sb_dir):
                d.mkdir(mode=0o700)
            kh = cfg_dir / "known_hosts"
            kh.write_text("[10.20.30.40]:2222 ssh-ed25519 AAAAtest\n", encoding="utf-8")
            os.chmod(kh, 0o600)
            env_file = cfg_dir / "remote-ssh.env"
            env_file.write_text(
                f"OC_SSH_TARGET=dev@10.20.30.40\nOC_SSH_PORT=2222\nOC_SSH_KNOWN_HOSTS={kh}\nOC_SSH_AGENT_MODE=env\n",
                encoding="utf-8",
            )
            os.chmod(env_file, 0o600)
            fake_kg = _write_exec(tpath / "ssh-keygen", "print('[10.20.30.40]:2222 ssh-ed25519 AAAAtest')\n")
            fake_add = _write_exec(tpath / "ssh-add", "print('256 SHA256:abc test (ED25519)')\n")
            agent_sock = tpath / "agent.sock"
            import socket
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(str(agent_sock))
            os.chmod(agent_sock, 0o600)
            self.addCleanup(s.close)

            fake_bundle = bundle.RemoteBundle("a" * 64, b"tar", "m", {"agent": "1" * 64, "relay": "2" * 64})
            pf_missing = preflight.PreflightResult(
                "/run/user/1000", "5.4", True, 10 * 1024**3, {}, {"agent": "missing", "relay": "missing"}
            )
            pf_ready = preflight.PreflightResult(
                "/run/user/1000",
                "5.4",
                True,
                10 * 1024**3,
                {"agent": "c" * 64, "relay": "d" * 64},
                {"agent": "ok", "relay": "ok"},
            )

            # 1. --preflight prints image status + --build-images next step.
            out_pf: list[str] = []
            rc_pf = session.run_remote_session(
                session.RemoteLaunchIntent(None, "default", "preflight"),
                script_dir=ROOT,
                config_dir=cfg_dir,
                state_dir=state_dir,
                sandbox_root=sb_dir,
                home=tpath,
                out_write=out_pf.append,
                env={"SSH_AUTH_SOCK": str(agent_sock)},
                deps=session.RemoteSessionDeps(
                    ssh_keygen_bin=str(fake_kg),
                    ssh_add_bin=str(fake_add),
                    ip_resolver=lambda _h: "10.20.30.40",
                    bundle_builder=lambda _s: fake_bundle,
                    preflight_runner=lambda _ssh, _b: pf_missing,
                ),
            )
            self.assertEqual(rc_pf, 0)
            self.assertTrue(any("images=agent:missing,relay:missing" in ln for ln in out_pf))
            self.assertTrue(any("--build-images" in ln for ln in out_pf))

            # 2. --build-images when already up to date exits 0 with zero writes!
            class _AttendedUpToDateTerm:
                def attended(self) -> bool:
                    return True

            out_up: list[str] = []
            with mock.patch.object(session.HardenedSshClient, "run_exec") as m_exec:
                rc_up = session.run_remote_session(
                    session.RemoteLaunchIntent(None, "default", "build-images"),
                    script_dir=ROOT,
                    config_dir=cfg_dir,
                    state_dir=state_dir,
                    sandbox_root=sb_dir,
                    home=tpath,
                    out_write=out_up.append,
                    terminal=_AttendedUpToDateTerm(),
                    env={"SSH_AUTH_SOCK": str(agent_sock)},
                    deps=session.RemoteSessionDeps(
                        ssh_keygen_bin=str(fake_kg),
                        ssh_add_bin=str(fake_add),
                        ip_resolver=lambda _h: "10.20.30.40",
                        bundle_builder=lambda _s: fake_bundle,
                        preflight_runner=lambda _ssh, _b: pf_ready,
                    ),
                )
            self.assertEqual(rc_up, 0)
            m_exec.assert_not_called()
            self.assertTrue(any("already up to date" in ln for ln in out_up))

            # 3. --build-images declined => zero remote writes (install-bundle never called).
            class _DeclineTerm:
                def attended(self) -> bool:
                    return True

                def confirm(self, _p: str) -> bool:
                    return False

            err_dec: list[str] = []
            with mock.patch.object(session.HardenedSshClient, "run_exec") as m_exec:
                rc_dec = session.run_remote_session(
                    session.RemoteLaunchIntent(None, "default", "build-images"),
                    script_dir=ROOT,
                    config_dir=cfg_dir,
                    state_dir=state_dir,
                    sandbox_root=sb_dir,
                    home=tpath,
                    out_write=lambda _s: None,
                    err_write=err_dec.append,
                    terminal=_DeclineTerm(),
                    env={"SSH_AUTH_SOCK": str(agent_sock)},
                    deps=session.RemoteSessionDeps(
                        ssh_keygen_bin=str(fake_kg),
                        ssh_add_bin=str(fake_add),
                        ip_resolver=lambda _h: "10.20.30.40",
                        bundle_builder=lambda _s: fake_bundle,
                        preflight_runner=lambda _ssh, _b: pf_missing,
                    ),
                )
            self.assertEqual(rc_dec, 1)
            m_exec.assert_not_called()

            # 4. --build-images -y installs bundle AFTER consent, streams progress, re-verifies preflight.
            out_ok: list[str] = []
            pf_seq = iter([pf_missing, pf_ready])

            def _fake_stream(*, bootstrap_bytes, on_line, **_kw):
                on_line(json.dumps({"event": "progress", "role": "relay", "status": "building relay"}).encode())
                on_line(json.dumps({"event": "heartbeat", "role": "relay"}).encode())
                on_line(json.dumps({"event": "note", "message": "Left previous relay image in place"}).encode())
                on_line(json.dumps({"event": "result", "ok": True, "image_ids": {"agent": "c" * 64, "relay": "d" * 64}}).encode())
                return ssh.SshRunResult(0, b"", b"")

            with (
                mock.patch.object(session.HardenedSshClient, "run_exec", return_value=ssh.SshRunResult(0, b"{}", b"")) as m_inst,
                mock.patch.object(session.HardenedSshClient, "run_control_stream", side_effect=_fake_stream),
            ):
                rc_ok = session.run_remote_session(
                    session.RemoteLaunchIntent(None, "default", "build-images", assume_yes=True),
                    script_dir=ROOT,
                    config_dir=cfg_dir,
                    state_dir=state_dir,
                    sandbox_root=sb_dir,
                    home=tpath,
                    out_write=out_ok.append,
                    env={"SSH_AUTH_SOCK": str(agent_sock)},
                    deps=session.RemoteSessionDeps(
                        ssh_keygen_bin=str(fake_kg),
                        ssh_add_bin=str(fake_add),
                        ip_resolver=lambda _h: "10.20.30.40",
                        bundle_builder=lambda _s: fake_bundle,
                        preflight_runner=lambda _ssh, _b: next(pf_seq),
                    ),
                )
            self.assertEqual(rc_ok, 0)
            m_inst.assert_called_once()
            self.assertTrue(any("Remote sandbox images ready" in ln for ln in out_ok))

    def test_oc_sandbox_cli_closed_flag_matrix_and_help_warning(self) -> None:
        script = str(ROOT / "oc-sandbox")
        help_res = subprocess.run(["/usr/bin/bash", "-p", script, "-h"], capture_output=True, text=True, check=True)
        self.assertIn("[Not yet usable:", help_res.stdout)
        self.assertIn("--build-images", help_res.stdout)

        bad_cases = [
            (["--build-images"], "--build-images requires --remote"),
            (["--rebuild"], "--rebuild requires --remote and --build-images"),
            (["--remote", "--rebuild"], "--rebuild requires --remote and --build-images"),
            (["--remote", "-y"], "--remote only supports -y with --build-images"),
            (["--remote", "--preflight", "-y"], "--remote only supports -y with --build-images"),
            (["--remote", "--build-images", "--preflight"], "at most one of"),
            (["--remote", "--build-images", "-l"], "at most one of"),
            (["--remote", "--build-images", "-i", "dev"], "-i cannot be combined with --build-images"),
            (["--remote", "--build-images", "--provider", "openai"], "--provider cannot be combined with --build-images"),
            (["--remote", "--build-images", "--push-workspace", "app"], "--push-workspace only applies when launching"),
            (["--remote", "--build-images", "-C", "app"], "-C only applies when launching"),
        ]
        for args, want in bad_cases:
            with self.subTest(args=args):
                res = subprocess.run(["/usr/bin/bash", "-p", script, *args], capture_output=True, text=True)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn(want, res.stderr)

    def test_preflight_raw_ledger_classification_and_session_edge_branches(self) -> None:
        built = bundle.build_remote_bundle(ROOT)
        h_agent = built.build_context_hashes["agent"]
        h_relay = built.build_context_hashes["relay"]
        id_a, id_r = "a" * 64, "b" * 64

        base_payload = {
            "ok": True,
            "runtime_root": "/run/user/1000",
            "podman_version": "5.4",
            "selinux_enforcing": True,
            "disk_free_bytes": 10 * 1024**3,
            "ledger_entries": {
                f"agent:{h_agent}": {"image_id": id_a, "built_at_epoch": 1000},
                f"relay:{h_relay}": {"image_id": id_r, "built_at_epoch": 2000},
            },
            "inspected_ids": {id_a: id_a, id_r: id_r},
            "remote_now_epoch": 1500,
            "is_rpm_ostree": False,
        }
        _, _, _, img_ids, img_status = preflight._validate_preflight_payload(
            base_payload,
            build_context_hashes=built.build_context_hashes,
            min_free_bytes=1,
            is_ostree=False,
        )
        self.assertEqual(img_ids, {"agent": id_a})
        self.assertEqual(img_status, {"agent": "ok", "relay": "clock_skew"})

        for bad_patch in (
            {"inspected_ids": "bad"},
            {"inspected_ids": {1: "x"}},  # type: ignore[dict-item]
            {"remote_now_epoch": -1},
            {"ledger_entries": "not-dict"},
        ):
            with self.assertRaises(preflight.PreflightError) as cm:
                preflight._validate_preflight_payload(
                    {**base_payload, **bad_patch},
                    build_context_hashes=built.build_context_hashes,
                    min_free_bytes=1,
                    is_ostree=False,
                )
            self.assertEqual(cm.exception.code, "ledger_corrupt")

        # Cover all _image_build_error_next_step branches + _remote_cli_flag + _effective_image_status.
        self.assertEqual(session._remote_cli_flag("prod"), "--remote=prod")
        for code, want in (
            ("image_build_in_progress", "wait for the active"),
            ("disk_low", "free at least 4 GiB"),
            ("ledger_corrupt", "image-ledger.json"),
            ("git_missing", "install git"),
            ("build_aborted", "temporary build files"),
            ("other", "to retry"),
        ):
            self.assertIn(want, session._image_build_error_next_step(code, host="h", remote_flag="--remote"))

        pf_no_status = preflight.PreflightResult("/run/user/1000", "5.4", True, 10**10, {"agent": id_a})
        self.assertEqual(session._effective_image_status(pf_no_status), {"agent": "ok", "relay": "missing"})

        # Cover _parse_build_stream_line error/edge branches & _stream_remote_build_images failures.
        with tempfile.TemporaryDirectory(prefix="oc-se-") as tmp:
            tpath = Path(tmp)
            kh = tpath / "kh"
            kh.write_text("", encoding="utf-8")
            profile = RemoteProfile(
                profile_key="default",
                config_path=tpath / "remote-ssh.env",
                user="dev",
                host="10.20.30.40",
                port=2222,
                known_hosts_path=kh,
                podman_bin="/usr/bin/podman",
                agent_mode="env",
                keeper_bin=None,
                keeper_config=None,
            )
            fake_bundle = bundle.RemoteBundle("a" * 64, b"tar", "m", {"agent": h_agent, "relay": h_relay})
            out_lines: list[str] = []
            st: dict[str, object] = {"built_ids": {}, "err_code": "", "err_msg": ""}
            session._parse_build_stream_line(b"   ", remote_flag="--remote", out_write=out_lines.append, state=st)
            session._parse_build_stream_line(
                json.dumps({"event": "progress", "status": "bare"}).encode(),
                remote_flag="--remote",
                out_write=out_lines.append,
                state=st,
            )
            session._parse_build_stream_line(
                json.dumps({"event": "result", "ok": True, "image_ids": "bad"}).encode(),
                remote_flag="--remote",
                out_write=out_lines.append,
                state=st,
            )
            session._parse_build_stream_line(
                json.dumps({"event": "error", "code": "disk_low", "message": "full"}).encode(),
                remote_flag="--remote",
                out_write=out_lines.append,
                state=st,
            )
            self.assertEqual(st["err_code"], "disk_low")
            with self.assertRaises(session.RemoteSessionError):
                session._parse_build_stream_line(b"{bad", remote_flag="--remote", out_write=out_lines.append, state=st)
            with self.assertRaises(session.RemoteSessionError):
                session._parse_build_stream_line(b"[]", remote_flag="--remote", out_write=out_lines.append, state=st)

            # Non-attended confirmation refused.
            with self.assertRaises(session.RemoteSessionError) as cm_na:
                session._confirm_remote_image_build(
                    profile=profile,
                    remote_flag="--remote",
                    roles_with_reasons=[("agent", "missing")],
                    assume_yes=False,
                    for_launch=False,
                    terminal=None,
                    out_write=out_lines.append,
                )
            self.assertEqual(cm_na.exception.code, "missing_remote_images")

            # Stream disconnect, stop signal, worker error, invalid IDs, post-build preflight mismatch.
            fake_ssh = mock.MagicMock()
            fake_ssh.run_control_stream.side_effect = ssh.SshTransportError("lost")
            with self.assertRaises(session.RemoteSessionError) as cm_d:
                session._stream_remote_build_images(
                    ssh=fake_ssh, bundle=fake_bundle, profile=profile, remote_flag="--remote", rebuild=False, out_write=out_lines.append
                )
            self.assertEqual(cm_d.exception.code, "image_build_disconnected")

            fake_ssh.run_control_stream.side_effect = KeyboardInterrupt("signal 2")
            with self.assertRaises(KeyboardInterrupt):
                session._stream_remote_build_images(
                    ssh=fake_ssh, bundle=fake_bundle, profile=profile, remote_flag="--remote", rebuild=False, out_write=out_lines.append
                )

            fake_ssh.run_control_stream.side_effect = None
            fake_ssh.run_control_stream.return_value = ssh.SshRunResult(1, b"", b"boom")
            with self.assertRaises(session.RemoteSessionError) as cm_e:
                session._stream_remote_build_images(
                    ssh=fake_ssh, bundle=fake_bundle, profile=profile, remote_flag="--remote", rebuild=False, out_write=out_lines.append
                )
            self.assertEqual(cm_e.exception.code, "image_build_failed")

            fake_ssh.run_control_stream.return_value = ssh.SshRunResult(0, b"", b"")
            with self.assertRaises(session.RemoteSessionError) as cm_noid:
                session._stream_remote_build_images(
                    ssh=fake_ssh, bundle=fake_bundle, profile=profile, remote_flag="--remote", rebuild=False, out_write=out_lines.append
                )
            self.assertEqual(cm_noid.exception.code, "image_build_failed")

            # Post-build preflight mismatch raises image_build_unverified.
            pf_miss = preflight.PreflightResult("/run/user/1000", "5.4", True, 10**10, {}, {"agent": "missing", "relay": "missing"})
            pf_wrong = preflight.PreflightResult("/run/user/1000", "5.4", True, 10**10, {"agent": "f" * 64, "relay": id_r}, {"agent": "ok", "relay": "ok"})
            with (
                mock.patch.object(session, "_install_bundle_if_needed"),
                mock.patch.object(session, "_stream_remote_build_images", return_value={"agent": id_a, "relay": id_r}),
            ):
                with self.assertRaises(session.RemoteSessionError) as cm_unv:
                    session._run_remote_build_images_flow(
                        intent=session.RemoteLaunchIntent(None, "default", "build-images", assume_yes=True),
                        profile=profile,
                        ssh=fake_ssh,
                        bundle=fake_bundle,
                        pf=pf_miss,
                        preflight_runner=lambda _s, _b: pf_wrong,
                        terminal=None,
                        out_write=out_lines.append,
                        for_launch=False,
                    )
                self.assertEqual(cm_unv.exception.code, "image_build_unverified")

                # Interactive first-launch build confirmation ('y') returns updated pf!
                class _YesTerm:
                    def attended(self) -> bool:
                        return True

                    def confirm(self, _p: str) -> bool:
                        return True

                pf_good = preflight.PreflightResult("/run/user/1000", "5.4", True, 10**10, {"agent": id_a, "relay": id_r}, {"agent": "ok", "relay": "ok"})
                res_pf = session._run_remote_build_images_flow(
                    intent=session.RemoteLaunchIntent(None, "dev", "launch"),
                    profile=profile,
                    ssh=fake_ssh,
                    bundle=fake_bundle,
                    pf=pf_miss,
                    preflight_runner=lambda _s, _b: pf_good,
                    terminal=_YesTerm(),
                    out_write=out_lines.append,
                    for_launch=True,
                )
                self.assertEqual(res_pf.image_ids, {"agent": id_a, "relay": id_r})

                # Also exercise _execute_remote_launch taking the missing-image interactive-build branch.
                st_dir_l = tpath / "state_launch"
                sb_dir_l = tpath / "sb_launch"
                st_dir_l.mkdir(mode=0o700)
                sb_dir_l.mkdir(mode=0o700)
                with (
                    mock.patch.object(session, "_run_remote_build_images_flow", return_value=pf_good) as m_flow,
                    self.assertRaises(session.RemoteSessionError) as cm_stop,
                ):
                    session._execute_remote_launch(
                        intent=session.RemoteLaunchIntent(None, "default", "launch"),
                        instance="default",
                        conn=session._RemoteConnection(
                            profile=profile,
                            resolved_ip="10.20.30.40",
                            agent=mock.MagicMock(),
                            ssh=fake_ssh,
                            bundle=fake_bundle,
                        ),
                        paths=session._RemoteWorkstationPaths(
                            script_dir=ROOT,
                            config_dir=tpath,
                            state_dir=st_dir_l,
                            sandbox_root=sb_dir_l,
                            home=tpath,
                        ),
                        out_write=out_lines.append,
                        planned=session._PlannedRemoteLaunch(
                            active_adapters={},
                            plan=mock.MagicMock(),
                            slot_ports={},
                            slot_tokens={},
                            opencode_cfg=mock.MagicMock(),
                            claude_routes=None,
                            derived_cwd="",
                            verify_snapshot=mock.Mock(
                                side_effect=[None, session.RemoteSessionError("stop_here", "stop", "none")]
                            ),
                        ),
                        deps=session.RemoteSessionDeps(
                            ssh_bin="/usr/bin/ssh",
                            preflight_runner=lambda _s, _b: pf_miss,
                            attach_spawner=mock.MagicMock(),
                        ),
                        sig_guard=mock.MagicMock(),
                        terminal=_YesTerm(),
                    )
                self.assertEqual(cm_stop.exception.code, "stop_here")
                m_flow.assert_called_once()

    def test_ssh_stream_and_image_builder_deep_edge_coverage(self) -> None:
        # 1. SSH helper edge branches.
        with mock.patch("os.read", side_effect=BlockingIOError):
            self.assertIsNone(ssh._read_nonblocking_chunk(0))
        buf = bytearray(b"x" * 20)
        with self.assertRaises(ssh.SshTransportError):
            ssh._emit_stream_lines(buf, on_line=lambda _b: None, max_line_bytes=10, max_lines=5, line_count=0)
        with self.assertRaises(ssh.SshTransportError):
            ssh._stream_wait_seconds(10.0, total_deadline=5.0, last_activity=10.0, idle_timeout_s=10.0)
        fake_stream = mock.MagicMock(fileno=mock.Mock(return_value=99))
        with mock.patch("os.write", side_effect=BlockingIOError):
            self.assertEqual(ssh._write_bootstrap_keep_open(fake_stream, memoryview(b"abc"), 0), (0, False))
        with mock.patch("os.write", side_effect=BrokenPipeError):
            self.assertEqual(ssh._write_bootstrap_keep_open(fake_stream, memoryview(b"abc"), 0), (3, True))

        with tempfile.TemporaryDirectory(prefix="oc-sshe-") as tmp:
            tpath = Path(tmp)
            kh = tpath / "kh"
            kh.write_text("", encoding="utf-8")
            profile = RemoteProfile(
                profile_key="default",
                config_path=tpath / "remote-ssh.env",
                user="dev",
                host="10.20.30.40",
                port=2222,
                known_hosts_path=kh,
                podman_bin="/usr/bin/podman",
                agent_mode="env",
                keeper_bin=None,
                keeper_config=None,
            )
            client = ssh.HardenedSshClient(profile, "10.20.30.40", ssh.ManagedAgent(tpath / "a.sock", "env", None), home=tpath)

            # Trailing line without newline + stderr cap + wait TimeoutExpired.
            def _open_no_nl():
                return subprocess.Popen(
                    [sys.executable, "-u", "-c", "import sys; sys.stdout.buffer.write(b'tail'); sys.stdout.buffer.flush()"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
                )

            got_lines: list[bytes] = []
            with mock.patch.object(client, "open_control_process", side_effect=_open_no_nl):
                r_nl = client.run_control_stream(bootstrap_bytes=b"", on_line=got_lines.append)
            self.assertEqual(r_nl.returncode, 0)
            self.assertEqual(got_lines, [b"tail"])

            def _open_big_err():
                return subprocess.Popen(
                    [sys.executable, "-u", "-c", "import sys; sys.stderr.buffer.write(b'E'*100); sys.stderr.buffer.flush()"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
                )

            with mock.patch.object(client, "open_control_process", side_effect=_open_big_err):
                with self.assertRaises(ssh.SshTransportError):
                    client.run_control_stream(bootstrap_bytes=b"b\n", on_line=lambda _b: None, max_stderr=16)

            def _open_wait_timeout():
                p = subprocess.Popen(
                    [sys.executable, "-u", "-c", "import sys; sys.stdout.buffer.close(); sys.stderr.buffer.close()"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
                )
                return p

            with (
                mock.patch.object(client, "open_control_process", side_effect=_open_wait_timeout),
                mock.patch.object(subprocess.Popen, "wait", side_effect=[subprocess.TimeoutExpired("ssh", 2.0), 0]),
            ):
                with self.assertRaises(ssh.SshTransportError):
                    client.run_control_stream(bootstrap_bytes=b"b\n", on_line=lambda _b: None)

            # Unexpected OSError inside _stream_control_bounded is normalized to SshTransportError.
            with (
                mock.patch.object(client, "open_control_process", side_effect=_open_wait_timeout),
                mock.patch.object(ssh, "_stream_control_bounded", side_effect=OSError("EIO")),
            ):
                with self.assertRaises(ssh.SshTransportError):
                    client.run_control_stream(bootstrap_bytes=b"b\n", on_line=lambda _b: None)

        # 2. Image builder deep edge branches.
        with tempfile.TemporaryDirectory(prefix="oc-ibe-") as tmp:
            tpath = Path(tmp)
            home = tpath / "home"
            home.mkdir(mode=0o700)
            # Default _ensure_state_root(None, home_dir=home) creates .local/share/oc-sandbox-remote.
            sr, sfd = image_builder._ensure_state_root(None, home_dir=home)
            os.close(sfd)
            self.assertEqual(sr, home / ".local" / "share" / "oc-sandbox-remote")
            # Re-running hits FileExistsError branches cleanly.
            sr2, sfd2 = image_builder._ensure_state_root(None, home_dir=home)
            os.close(sfd2)
            self.assertEqual(sr2, sr)
            # Unsafe state root mkdir error & non-dir open error.
            with self.assertRaises(image_builder.ImageBuildError):
                image_builder._ensure_state_root(tpath / "no-parent" / "sub")
            bad_file = tpath / "afile"
            bad_file.write_text("x", encoding="utf-8")
            with self.assertRaises(image_builder.ImageBuildError):
                image_builder._open_verified_dir_fd(bad_file)
            bad_mode_dir = tpath / "wide"
            bad_mode_dir.mkdir(mode=0o755)
            with self.assertRaises(image_builder.ImageBuildError):
                image_builder._open_verified_dir_fd(bad_mode_dir, strict_0700=True)
            with mock.patch("os.mkdir", side_effect=OSError("nope")):
                with self.assertRaises(image_builder.ImageBuildError):
                    image_builder._ensure_state_root(None, home_dir=home)

            # _safe_rmtree_fd on missing and on file/symlink.
            root_fd = os.open(sr, os.O_RDONLY | os.O_DIRECTORY)
            try:
                image_builder._safe_rmtree_fd(root_fd, "does-not-exist")
                (sr / "leaf").write_text("x", encoding="utf-8")
                image_builder._safe_rmtree_fd(root_fd, "leaf")
                self.assertFalse((sr / "leaf").exists())

                # _acquire_build_lock errors: open error, bad mode, inode mismatch.
                with mock.patch("os.open", side_effect=OSError("perm")):
                    with self.assertRaises(image_builder.ImageBuildError):
                        with image_builder._acquire_build_lock(root_fd):
                            pass
                lock_p = sr / "image-build.lock"
                lock_p.write_bytes(b"")
                os.chmod(lock_p, 0o644)
                with self.assertRaises(image_builder.ImageBuildError):
                    with image_builder._acquire_build_lock(root_fd):
                        pass
                os.chmod(lock_p, 0o600)
                real_lstat = os.lstat
                with mock.patch("os.lstat", side_effect=lambda *a, **kw: mock.MagicMock(st_dev=0, st_ino=0)):
                    with self.assertRaises(image_builder.ImageBuildError):
                        with image_builder._acquire_build_lock(root_fd):
                            pass
                _ = real_lstat

                # _verify_omz_cache failure modes (missing, bad receipt mode, huge receipt, bad JSON, wrong receipt, bad hash, tampered file).
                self.assertFalse(image_builder._verify_omz_cache(root_fd, "want"))
                omz = sr / "oh-my-zsh-pinned"
                omz.mkdir(mode=0o700)
                self.assertFalse(image_builder._verify_omz_cache(root_fd, "want"))
                rec = omz / ".oc-omz-receipt.json"
                rec.write_text("{}", encoding="utf-8")
                os.chmod(rec, 0o644)
                self.assertFalse(image_builder._verify_omz_cache(root_fd, "want"))
                os.chmod(rec, 0o600)
                rec.write_text("x" * 9000, encoding="utf-8")
                self.assertFalse(image_builder._verify_omz_cache(root_fd, "want"))
                rec.write_text("{bad", encoding="utf-8")
                self.assertFalse(image_builder._verify_omz_cache(root_fd, "want"))
                rec.write_text(json.dumps({"receipt": "wrong", "tree_sha256": "a" * 64}), encoding="utf-8")
                self.assertFalse(image_builder._verify_omz_cache(root_fd, "want"))
                rec.write_text(json.dumps({"receipt": "want", "tree_sha256": "short"}), encoding="utf-8")
                self.assertFalse(image_builder._verify_omz_cache(root_fd, "want"))
                (omz / "badlink").symlink_to("/etc/passwd")
                rec.write_text(json.dumps({"receipt": "want", "tree_sha256": "a" * 64}), encoding="utf-8")
                self.assertFalse(image_builder._verify_omz_cache(root_fd, "want"))
                (omz / "badlink").unlink()
                self.assertFalse(image_builder._verify_omz_cache(root_fd, "want"))

                # _swap_omz_directory rollback on second rename error.
                st_dir = sr / ".omz-stage-1234567890ab"
                st_dir.mkdir(mode=0o700)
                real_rename = os.rename
                calls = {"n": 0}

                def _fail_second_rename(*a, **kw):
                    calls["n"] += 1
                    if calls["n"] == 2:
                        raise OSError("disk full")
                    return real_rename(*a, **kw)

                with mock.patch("os.rename", side_effect=_fail_second_rename):
                    with self.assertRaises(OSError):
                        image_builder._swap_omz_directory(root_fd, st_dir.name)
                self.assertTrue(omz.exists())
                st_dir.rmdir()
            finally:
                os.close(root_fd)

            # _nearest_existing_dir fallback + _proc_exited_unreaped ChildProcessError + _kill_process_group_and_reap non-leader fallback.
            self.assertEqual(image_builder._nearest_existing_dir("/nonexistent_xyz_999/a/b"), "/")
            with mock.patch("os.waitid", side_effect=ChildProcessError):
                self.assertTrue(image_builder._proc_exited_unreaped(999999))
            fake_p = mock.MagicMock(pid=1, poll=mock.Mock(return_value=None), wait=mock.Mock(side_effect=[subprocess.TimeoutExpired("x", 0.1), 0]))
            image_builder._kill_process_group_and_reap(fake_p, grace_s=0.05)
            fake_p.terminate.assert_called_once()
            fake_p.kill.assert_called_once()
            fake_p_fast = mock.MagicMock(pid=1, poll=mock.Mock(return_value=None), wait=mock.Mock(return_value=0))
            image_builder._kill_process_group_and_reap(fake_p_fast, grace_s=0.05)
            fake_p_fast.terminate.assert_called_once()
            fake_p_fast.kill.assert_not_called()

            # Watchdog non-fd stream + abort before run_process + heartbeat firing.
            with image_builder._BuildWatchdog(in_stream=io.BytesIO(b""), kill_grace_s=0.05) as wd_eof:
                time.sleep(0.05)
                self.assertTrue(wd_eof.aborted)
                with self.assertRaises(image_builder.ImageBuildError):
                    wd_eof.run_process([sys.executable, "-c", "pass"], env={"PATH": "/usr/bin"})

            beats: list[int] = []
            with image_builder._BuildWatchdog(in_stream=None, kill_grace_s=0.05) as wd_hb:
                rc_hb, _, _ = wd_hb.run_process(
                    [sys.executable, "-c", "import time; time.sleep(0.15)"],
                    env={"PATH": "/usr/bin"},
                    on_heartbeat=lambda: beats.append(1),
                    heartbeat_s=0.04,
                )
            self.assertEqual(rc_hb, 0)
            self.assertGreaterEqual(len(beats), 1)

            # _check_disk_space errors + _clone_pinned_git_repo error modes + _build_one_role failure modes.
            bad_info_pm = _write_exec(tpath / "pm-badinfo", "import sys; sys.exit(1)\n")
            bad_json_pm = _write_exec(tpath / "pm-badjson", "print('not-json')\n")
            with image_builder._BuildWatchdog(in_stream=None, kill_grace_s=0.05) as wd_d:
                with self.assertRaises(image_builder.ImageBuildError) as c1:
                    image_builder._check_disk_space(str(bad_info_pm), home_dir=home, min_free_bytes=1, watchdog=wd_d)
                self.assertEqual(c1.exception.code, "podman_missing")
                with self.assertRaises(image_builder.ImageBuildError) as c2:
                    image_builder._check_disk_space(str(bad_json_pm), home_dir=home, min_free_bytes=1, watchdog=wd_d)
                self.assertEqual(c2.exception.code, "podman_missing")
                iid_parent = tpath / "iid-parent"
                iid_parent.mkdir(mode=0o700)
                iid_bdir = iid_parent / ".build-112233445566"
                iid_bdir.mkdir(mode=0o700)
                ip_fd = os.open(iid_parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    with self.assertRaises(image_builder.ImageBuildError) as c3:
                        image_builder._parse_iid_file(ip_fd, iid_bdir.name, "missing-role")
                    self.assertEqual(c3.exception.code, "image_build_failed")
                    # Oversized (both fstat and post-fstat growth) and symlinked iidfile rejected fail-closed.
                    (iid_bdir / "big.iid").write_bytes(b"a" * (image_builder._MAX_IID_BYTES + 10))
                    with self.assertRaises(image_builder.ImageBuildError) as c3b:
                        image_builder._parse_iid_file(ip_fd, iid_bdir.name, "big")
                    self.assertEqual(c3b.exception.code, "image_build_failed")
                    real_fstat_i = os.fstat
                    small_st = mock.MagicMock(st_mode=stat.S_IFREG | 0o600, st_uid=os.geteuid(), st_nlink=1, st_size=10)
                    with mock.patch("os.fstat", side_effect=lambda fd: small_st if stat.S_ISREG(real_fstat_i(fd).st_mode) else real_fstat_i(fd)):
                        with self.assertRaises(image_builder.ImageBuildError) as c3g:
                            image_builder._parse_iid_file(ip_fd, iid_bdir.name, "big")
                    self.assertEqual(c3g.exception.code, "image_build_failed")
                    (iid_bdir / "sym.iid").symlink_to("/etc/passwd")
                    with self.assertRaises(image_builder.ImageBuildError) as c3s:
                        image_builder._parse_iid_file(ip_fd, iid_bdir.name, "sym")
                    self.assertEqual(c3s.exception.code, "image_build_failed")
                finally:
                    os.close(ip_fd)

            # Git failure modes via helper.
            builder_tests = RemoteImageBuilderTests()
            git_log = tpath / "glog.json"
            for gmode, want_code in (
                ("fail_fetch", "git_fetch_failed"),
                ("bad_fetch_head", "git_pin_mismatch"),
                ("bad_head", "git_pin_mismatch"),
            ):
                fg = builder_tests._make_fake_git(tpath / f"git-{gmode}", git_log, mode=gmode)
                with image_builder._BuildWatchdog(in_stream=None, kill_grace_s=0.05) as wd_g:
                    with self.assertRaises(image_builder.ImageBuildError) as cg:
                        image_builder._clone_pinned_git_repo(
                            str(fg),
                            url="https://github.com/ohmyzsh/ohmyzsh",
                            commit="a" * 40,
                            dest=tpath / f"dst-{gmode}",
                            empty_home=home,
                            watchdog=wd_g,
                            on_heartbeat=lambda: None,
                            heartbeat_s=1.0,
                        )
                    self.assertEqual(cg.exception.code, want_code)

            # Podman build failure modes: fail_build, bad_iid, inspect_mismatch.
            plog = tpath / "plog.json"
            for pbeh in ("fail_build", "bad_iid", "inspect_mismatch"):
                fp = builder_tests._make_fake_podman(tpath / f"pm-{pbeh}", plog, behavior=pbeh)
                out_p = io.BytesIO()
                r_p, w_p = os.pipe()
                try:
                    with os.fdopen(r_p, "rb", buffering=0) as in_p:
                        rc_p = image_builder.run_build_images(
                            {},
                            bundle_files=builder_tests._bundle_files(),
                            in_stream=in_p,
                            out_stream=out_p,
                            state_root=tpath / f"sr-{pbeh}",
                            home_dir=home,
                            config_override=image_builder.BuildConfig(podman_bin=str(fp), min_free_bytes=1),
                        )
                finally:
                    os.close(w_p)
                self.assertEqual(rc_p, 1)
                self.assertEqual(json.loads(out_p.getvalue().decode().splitlines()[-1])["code"], "image_build_failed")

            # Remaining 100% branch/line coverage cases for ssh.py and image_builder.py.
            limits_c = ssh._ControlStreamLimits(
                on_line=lambda _b: None,
                max_line_bytes=100,
                max_lines=10,
                max_stderr=100,
            )
            with mock.patch.object(ssh, "_read_nonblocking_chunk", return_value=None):
                self.assertEqual(
                    ssh._drain_control_read(
                        10,
                        out_fd=10,
                        read_fds=[10],
                        line_buf=bytearray(),
                        err_buf=bytearray(),
                        limits=limits_c,
                        line_count=0,
                    ),
                    (0, False),
                )
            fake_p_step = mock.MagicMock(stdin=mock.MagicMock())
            w_fds = [99]
            with (
                mock.patch("select.select", return_value=([], [99], [])),
                mock.patch.object(ssh, "_write_bootstrap_keep_open", return_value=(0, False)),
            ):
                off_s, lc_s, la_s = ssh._pump_control_step(
                    fake_p_step,
                    view=memoryview(b"abc"),
                    offset=0,
                    write_fds=w_fds,
                    read_fds=[10],
                    out_fd=10,
                    line_buf=bytearray(),
                    err_buf=bytearray(),
                    limits=limits_c,
                    line_count=0,
                    last_activity=1.0,
                    wait_s=0.1,
                )
            self.assertEqual((off_s, lc_s, la_s, w_fds), (0, 0, 1.0, [99]))

            kh2 = tpath / "kh2"
            kh2.write_text("", encoding="utf-8")
            prof2 = RemoteProfile(
                profile_key="default",
                config_path=tpath / "r.env",
                user="dev",
                host="10.20.30.40",
                port=2222,
                known_hosts_path=kh2,
                podman_bin="/usr/bin/podman",
                agent_mode="env",
                keeper_bin=None,
                keeper_config=None,
            )
            cl2 = ssh.HardenedSshClient(prof2, "10.20.30.40", ssh.ManagedAgent(tpath / "a.sock", "env", None), home=tpath)

            def _open_small_err():
                return subprocess.Popen(
                    [sys.executable, "-u", "-c", "import sys; sys.stderr.buffer.write(b'warn\\n'); sys.stderr.buffer.flush()"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
                )

            with mock.patch.object(cl2, "open_control_process", side_effect=_open_small_err):
                r_se = cl2.run_control_stream(bootstrap_bytes=b"", on_line=lambda _b: None, max_stderr=100)
            self.assertEqual(r_se.stderr, b"warn\n")

            # _podman_env passes /run/user/<uid> on only if it is a 0700 folder of this user.
            uid = os.getuid()
            for mode, owner, expected in (
                (stat.S_IFDIR | 0o700, uid, f"/run/user/{uid}"),
                (stat.S_IFDIR | 0o755, uid, None),
                (stat.S_IFDIR | 0o700, uid + 1, None),
                (stat.S_IFREG | 0o700, uid, None),
            ):
                entry = mock.MagicMock(st_mode=mode, st_uid=owner)
                with self.subTest(mode=oct(mode), own=owner == uid), mock.patch("os.lstat", return_value=entry):
                    self.assertEqual(image_builder._podman_env(home).get("XDG_RUNTIME_DIR"), expected)

            # Watchdog stdin read error branches, non-empty byte loop, stopped-before-EOF, _drain_stream cap, _wait_with_heartbeats post-exit abort.
            class _ErrStream:
                def read(self, _n: int) -> bytes:
                    raise OSError("boom")

            wd_err = image_builder._BuildWatchdog(in_stream=_ErrStream(), kill_grace_s=0.05)
            self.assertEqual(wd_err._read_stdin_byte(-1), b"")
            with mock.patch("select.select", side_effect=OSError("badfd")):
                self.assertEqual(wd_err._read_stdin_byte(99), b"")
            with (
                mock.patch("select.select", return_value=([99], [], [])),
                mock.patch("os.read", side_effect=OSError("eio")),
            ):
                self.assertEqual(wd_err._read_stdin_byte(99), b"")

            wd_bytes = image_builder._BuildWatchdog(in_stream=io.BytesIO(b"x"), kill_grace_s=0.05)
            wd_bytes._stdin_loop()
            self.assertTrue(wd_bytes.aborted)

            wd_stop = image_builder._BuildWatchdog(in_stream=None, kill_grace_s=0.05)

            class _StopOnRead:
                def read(self, _n: int) -> bytes:
                    wd_stop._stopped.set()
                    return b""

            wd_stop._in_stream = _StopOnRead()
            wd_stop._stdin_loop()
            self.assertFalse(wd_stop.aborted)

            chunks = iter([b"abcd", b"efgh", b""])
            cap_buf = bytearray()
            image_builder._BuildWatchdog._drain_stream(mock.MagicMock(read=lambda _n: next(chunks)), cap_buf, 3)
            self.assertEqual(cap_buf, bytearray(b"abc"))

            tail_chunks = iter([b"abcd", b"efgh", b""])
            tail_buf = bytearray()
            image_builder._BuildWatchdog._drain_stream(
                mock.MagicMock(read=lambda _n: next(tail_chunks)), tail_buf, 5, keep_tail=True
            )
            self.assertEqual(tail_buf, bytearray(b"defgh"))

            wd_ab = image_builder._BuildWatchdog(in_stream=None, kill_grace_s=0.05)
            done_proc = mock.MagicMock(stdout=None, stderr=None, returncode=0)

            def _poll_and_abort():
                wd_ab.trigger_abort()
                return 0

            done_proc.poll = mock.Mock(side_effect=_poll_and_abort)
            with self.assertRaises(image_builder.ImageBuildError) as cm_ab:
                wd_ab._wait_with_heartbeats(done_proc, on_heartbeat=None, heartbeat_s=1.0)
            self.assertEqual(cm_ab.exception.code, "build_aborted")

            # _nearest_existing_dir parent == cur break.
            with mock.patch("os.path.exists", return_value=False):
                self.assertEqual(image_builder._nearest_existing_dir("/no_such"), "/")

            # _read_verified_file_bytes hardlink close, _verify_omz_cache post-fstat growth, _swap_omz_directory fail without existing,
            # _ensure_oh_my_zsh_pinned cache hit & failure cleanup, _copy_regular_entry fstat failure.
            ed = tpath / "edge_dir"
            ed.mkdir(mode=0o700)
            efd = os.open(ed, os.O_RDONLY | os.O_DIRECTORY)
            try:
                f1 = ed / "f1"
                f1.write_text("hi", encoding="utf-8")
                os.link(f1, ed / "f2")
                with self.assertRaises(image_builder.ImageBuildError):
                    image_builder._read_verified_file_bytes(efd, "f1", rel="f1", euid=os.geteuid())

                omz_e = ed / "oh-my-zsh-pinned"
                omz_e.mkdir(mode=0o700)
                rec_e = omz_e / ".oc-omz-receipt.json"
                rec_e.write_bytes(b"a" * (image_builder._MAX_OMZ_RECEIPT_BYTES + 20))
                os.chmod(rec_e, 0o600)
                fake_st = mock.MagicMock(st_mode=stat.S_IFREG | 0o600, st_uid=os.geteuid(), st_nlink=1, st_size=10)
                real_fstat = os.fstat

                def _fstat_grow(fd):
                    st_r = real_fstat(fd)
                    return fake_st if stat.S_ISREG(st_r.st_mode) else st_r

                with mock.patch("os.fstat", side_effect=_fstat_grow):
                    self.assertFalse(image_builder._verify_omz_cache(efd, "want"))
                rec_e.unlink()
                omz_e.rmdir()

                st_d = ed / ".omz-stage-abcdef123456"
                st_d.mkdir(mode=0o700)
                with mock.patch("os.rename", side_effect=OSError("fail")):
                    with self.assertRaises(OSError):
                        image_builder._swap_omz_directory(efd, st_d.name)
                st_d.rmdir()

                cfg_dummy = image_builder.BuildConfig(podman_bin="/usr/bin/true", git_bin="/usr/bin/true")
                with mock.patch.object(image_builder, "_verify_omz_cache", return_value=True):
                    image_builder._ensure_oh_my_zsh_pinned(
                        ed, efd, expected_receipt="r", cfg=cfg_dummy, watchdog=wd_stop, emit=lambda _m: None
                    )
                with (
                    mock.patch.object(image_builder, "_verify_omz_cache", return_value=False),
                    mock.patch.object(image_builder, "_clone_pinned_git_repo", side_effect=image_builder.ImageBuildError("git_fetch_failed", "boom")),
                ):
                    with self.assertRaises(image_builder.ImageBuildError):
                        image_builder._ensure_oh_my_zsh_pinned(
                            ed, efd, expected_receipt="r", cfg=cfg_dummy, watchdog=wd_stop, emit=lambda _m: None
                        )

                with mock.patch("os.fstat", side_effect=OSError("badfstat")):
                    with self.assertRaises(OSError):
                        image_builder._copy_regular_entry(efd, efd, "f1")
            finally:
                os.close(efd)

            # _extract_build_context ignores non-build entries.
            ctx_m = image_builder._extract_build_context(
                {"oc_remote/worker.py": b"x", "build/Containerfile.agent": b"a", "build/Containerfile.relay": b"r"}
            )
            self.assertEqual(set(ctx_m), {"Containerfile.agent", "Containerfile.relay"})

            # _inspect_image_id rc != 0 returns "".
            pm_fail = _write_exec(tpath / "pm-fail-insp", "import sys; sys.exit(1)\n")
            with image_builder._BuildWatchdog(in_stream=None, kill_grace_s=0.05) as wd_i:
                self.assertEqual(image_builder._inspect_image_id(str(pm_fail), "a" * 64, home_dir=home, watchdog=wd_i), "")

                # _inspect_existing_roles deduplicates identical image_ids across roles.
                shared_id = "e" * 64
                pm_ok_i = _write_exec(tpath / "pm-ok-insp", f"print('sha256:{shared_id}')\n")
                insp_d = image_builder._inspect_existing_roles(
                    {"agent:h1": {"image_id": shared_id}, "relay:h2": {"image_id": shared_id}},
                    ctx_hashes={"agent": "h1", "relay": "h2"},
                    podman_bin=str(pm_ok_i),
                    home_dir=home,
                    watchdog=wd_i,
                )
                self.assertEqual(insp_d, {shared_id: shared_id})

                # _build_one_role wraps PreflightError from ledger.record_and_prune_role.
                fp_ok = builder_tests._make_fake_podman(tpath / "pm-ok-lerr", plog, behavior="ok")
                sr_lerr, rfd_lerr = image_builder._ensure_state_root(tpath / "sr-lerr")
                try:
                    bad_ledger = mock.MagicMock()
                    bad_ledger.record_and_prune_role.side_effect = preflight.PreflightError("ledger_corrupt", "bad")
                    with self.assertRaises(image_builder.ImageBuildError) as cm_le:
                        image_builder._build_one_role(
                            role="relay",
                            ctx_hash="a" * 64,
                            state_root=sr_lerr,
                            root_fd=rfd_lerr,
                            home_dir=home,
                            build_ctx={"Containerfile.relay": b"FROM scratch\n"},
                            cfg=image_builder.BuildConfig(podman_bin=str(fp_ok), min_free_bytes=1),
                            ledger=bad_ledger,
                            watchdog=wd_i,
                            emit=lambda _m: None,
                            now_fn=lambda: 1000.0,
                        )
                    self.assertEqual(cm_le.exception.code, "ledger_corrupt")
                finally:
                    os.close(rfd_lerr)

            # run_build_images with config_override=None exercises _config_from_payload end-to-end,
            # and strict payload schema rejects non-bool rebuild & unknown wire keys.
            with self.assertRaises(image_builder.ImageBuildError) as cm_bad_reb:
                image_builder._config_from_payload({"rebuild": "false"}, podman_bin="/usr/bin/true")
            self.assertEqual(cm_bad_reb.exception.code, "invalid_payload")
            with self.assertRaises(image_builder.ImageBuildError) as cm_bad_key:
                image_builder._config_from_payload({"git_bin": "/tmp/evil"}, podman_bin="/usr/bin/true")
            self.assertEqual(cm_bad_key.exception.code, "invalid_payload")

            fp_cfg = builder_tests._make_fake_podman(tpath / "pm-cfg", plog, behavior="ok")
            fg_cfg = builder_tests._make_fake_git(tpath / "git-cfg", git_log, mode="ok")
            out_cfg = io.BytesIO()
            r_c, w_c = os.pipe()
            try:
                with (
                    mock.patch.object(image_builder, "DEFAULT_GIT_BIN", str(fg_cfg)),
                    mock.patch.object(image_builder, "DEFAULT_MIN_FREE_BYTES", 1),
                    os.fdopen(r_c, "rb", buffering=0) as in_c,
                ):
                    rc_cfg = image_builder.run_build_images(
                        {"rebuild": False},
                        bundle_files=builder_tests._bundle_files(),
                        in_stream=in_c,
                        out_stream=out_cfg,
                        state_root=tpath / "sr-cfg",
                        home_dir=home,
                        podman_bin=str(fp_cfg),
                    )
            finally:
                os.close(w_c)
            self.assertEqual(rc_cfg, 0)


if __name__ == "__main__":
    unittest.main()
