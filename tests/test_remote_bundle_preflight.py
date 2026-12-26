"""Offline tests for single-source templates, remote bundle, and remote preflight."""

import ast
import base64
from dataclasses import dataclass
import gzip
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from oc_remote import bundle, preflight, templates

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
    ):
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
                patch.object(preflight, "MAX_LEDGER_BYTES", 4),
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

            with patch.object(preflight, "MAX_LEDGER_BYTES", 4):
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
        self.assertIn(
            "AllowStreamLocalForwarding yes",
            preflight.format_remediation("streamlocal_forwarding_failed"),
        )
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
            def run_exec(self, *, stdin_bytes, timeout_s=30.0, max_stdout=1_048_576, max_stderr=65_536):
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
        self.assertIn("AllowStreamLocalForwarding", cm.exception.remediation)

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
            def run_exec(self, *, stdin_bytes, timeout_s=30.0, max_stdout=1_048_576, max_stderr=65_536):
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
                "    print(sys.argv[-1])\n",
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
            ) -> subprocess.CompletedProcess[bytes]:
                cfg_json = json.dumps(
                    {
                        "podman_bin": str(podman_path),
                        "min_free_bytes": 1,
                        "build_context_hashes": dict(built.build_context_hashes),
                    },
                    separators=(",", ":"),
                )
                src = preflight._REMOTE_PREFLIGHT_SCRIPT.format(
                    cfg_json=cfg_json,
                    max_rt_len=preflight.MAX_RUNTIME_ROOT_LEN,
                    max_age=preflight.MAX_IMAGE_AGE_SECONDS,
                    max_ledger=preflight.MAX_LEDGER_BYTES,
                )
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
                    f"exec(compile({src!r}, '<remote-preflight>', 'exec'))\n"
                )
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
            self.assertEqual(out["image_ids"], {"agent": agent_img})
            seen_env = json.loads(env_log.read_text(encoding="utf-8"))
            for forbidden in ("CONTAINER_HOST", "CONTAINERS_CONF", "CONTAINERS_STORAGE_CONF", "LD_PRELOAD"):
                self.assertNotIn(forbidden, seen_env)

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


if __name__ == "__main__":
    unittest.main()
