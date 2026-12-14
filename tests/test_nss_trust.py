"""Offline unit tests for tools/nss_trust.py (100% statement and branch coverage)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import host_tools as ht
from tools import nss_trust as nt


PEM_A = "-----BEGIN CERTIFICATE-----\nQUFBQUFB\n-----END CERTIFICATE-----\n"
PEM_B = "-----BEGIN CERTIFICATE-----\nQkJCQkJC\n-----END CERTIFICATE-----\n"
FP_A = hashlib.sha256(PEM_A.encode("ascii")).hexdigest()
FP_B = hashlib.sha256(PEM_B.encode("ascii")).hexdigest()
NICK_A = f"oc-sandbox-CA-{FP_A[:12]}"


def _fp_out(pem: bytes) -> bytes:
    digest = hashlib.sha256(pem).hexdigest().upper()
    pairs = ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))
    return f"sha256 Fingerprint={pairs}\n".encode("ascii")


def _db_dir_from_sql_spec(sql_spec: str) -> Path:
    assert sql_spec.startswith("sql:")
    return Path(sql_spec[4:])


class FakeRunner:
    """In-process fake HostToolsRunner backing scratch NSS DB JSON stores via /proc/<pid>/fd/<fd>."""

    def __init__(self, base_env: dict[str, str], sandbox_home: Path) -> None:
        self.base_env = dict(base_env)
        self.sandbox_home = sandbox_home
        self.calls: list[tuple[str, tuple[str, ...]]] = []
        self.hooks: dict[str, object] = {}

    def _store_path(self, sql_spec: str) -> Path:
        return _db_dir_from_sql_spec(sql_spec) / "cert9.db"

    def _load_db(self, sql_spec: str) -> dict[str, dict[str, object]]:
        raw = self._store_path(sql_spec).read_text(encoding="utf-8")
        return json.loads(raw) if raw.strip() else {}

    def _save_db(self, sql_spec: str, data: dict[str, dict[str, object]]) -> None:
        self._store_path(sql_spec).write_text(json.dumps(data), encoding="utf-8")

    def exec_tool(
        self,
        tool: str,
        args: list[str] | tuple[str, ...],
        *,
        extra_env=None,
        stdin_bytes: bytes | None = None,
        timeout: int = 30,
    ) -> subprocess.CompletedProcess[bytes]:
        self.calls.append((tool, tuple(args)))
        hook = self.hooks.get("exec")
        if callable(hook):
            override = hook(tool, tuple(args), stdin_bytes)
            if override is not None:
                return override
        if tool == "openssl":
            assert stdin_bytes is not None
            return subprocess.CompletedProcess(args, 0, _fp_out(stdin_bytes), b"")
        return self._run_certutil(tuple(args))

    def _run_certutil(self, args: tuple[str, ...]) -> subprocess.CompletedProcess[bytes]:
        op = args[0]
        sql_spec = args[args.index("-d") + 1]
        data = self._load_db(sql_spec)
        if op == "-L" and "-n" in args:
            nick = args[args.index("-n") + 1]
            entry = data.get(nick)
            if not entry:
                return subprocess.CompletedProcess(args, 255, b"", b"certutil: Could not find cert: " + nick.encode())
            pems = entry["pems"]
            assert isinstance(pems, list)
            return subprocess.CompletedProcess(args, 0, "".join(pems).encode("ascii"), b"")
        if op == "-L":
            lines = ["Certificate Nickname                                         Trust Attributes", ""]
            for nick, entry in data.items():
                lines.append(f"{nick}                                         {entry['trust']}")
            return subprocess.CompletedProcess(args, 0, ("\n".join(lines) + "\n").encode("ascii"), b"")
        if op == "-A":
            nick = args[args.index("-n") + 1]
            trust = args[args.index("-t") + 1]
            pem_path = args[args.index("-i") + 1]
            pem = Path(pem_path).read_text(encoding="utf-8")
            data[nick] = {"trust": trust, "pems": [pem]}
            self._save_db(sql_spec, data)
            return subprocess.CompletedProcess(args, 0, b"", b"")
        if op == "-D":
            nick = args[args.index("-n") + 1]
            data.pop(nick, None)
            self._save_db(sql_spec, data)
            return subprocess.CompletedProcess(args, 0, b"", b"")
        return subprocess.CompletedProcess(args, 1, b"", b"unknown op")


class NssTrustTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="oc-nss-trust-")
        self.root = Path(self._tmp.name)
        self.root.chmod(0o700)
        self.home = self.root / "home"
        self.home.mkdir(mode=0o700)
        self.sandbox = self.home / "opencode-sandbox"
        self.sandbox.mkdir(mode=0o700)
        self.xdg_data = self.home / ".local" / "share"
        self.ca_state = self.root / "state" / "ca"
        self.ca_pem = self.root / "ca.pem"
        self.ca_pem.write_text(PEM_A, encoding="utf-8")
        self.ca_pem.chmod(0o600)
        self.base_env = {"HOME": str(self.home), "PATH": "/usr/bin:/bin"}
        self.runner = FakeRunner(self.base_env, self.sandbox)

    def tearDown(self) -> None:
        for cur, _, files in os.walk(self.root):
            os.chmod(cur, 0o700)
            for name in files:
                p = Path(cur) / name
                if not p.is_symlink():
                    p.chmod(0o600)
        self._tmp.cleanup()

    def _make_db(self, path: Path, initial: dict[str, dict[str, object]] | None = None, *, with_companions: bool = True) -> Path:
        path.mkdir(parents=True, mode=0o700, exist_ok=True)
        (path / "cert9.db").write_text(json.dumps(initial or {}), encoding="utf-8")
        if with_companions:
            (path / "key4.db").write_text("", encoding="utf-8")
            (path / "pkcs11.txt").write_text("library=\n", encoding="utf-8")
        return path

    def _read_records(self) -> list[dict[str, str]]:
        return json.loads((self.ca_state / nt.RECORD_FILENAME).read_text(encoding="utf-8"))["entries"]

    def test_pem_extraction_and_allowlist_and_discovery(self) -> None:
        self.assertEqual(nt.extract_strict_pem_blocks(PEM_A, require_single=True), [PEM_A.encode("ascii")])
        self.assertEqual(len(nt.extract_strict_pem_blocks(PEM_A + "\n" + PEM_B)), 2)
        for bad_pem, single in (
            ("garbage\n" + PEM_A, False),
            ("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n", False),
            ("-----BEGIN CERTIFICATE-----\nAAAA\n", False),
            ("   \n", False),
            (PEM_A + PEM_B, True),
        ):
            with self.assertRaises(nt.NssQueryError):
                nt.extract_strict_pem_blocks(bad_pem, require_single=single)

        # Open pinned CA PEM refusals (dir, oversized, bad UTF-8).
        sb = ht.sandbox_roots(self.sandbox, self.base_env)
        with self.assertRaises(ht.UnsafePathError):
            with nt.open_pinned_ca_pem(self.home, sb):
                pass
        big_pem = self.root / "big.pem"
        big_pem.write_bytes(b"x" * (ht.MAX_FILE_BYTES + 2))
        with self.assertRaises(ht.UnsafePathError):
            with nt.open_pinned_ca_pem(big_pem, sb):
                pass
        fake_small = mock.Mock(st_mode=stat.S_IFREG | 0o600, st_uid=os.geteuid(), st_size=10)
        with mock.patch("os.fstat", return_value=fake_small):
            with self.assertRaises(ht.UnsafePathError):
                with nt.open_pinned_ca_pem(big_pem, sb):
                    pass
        fake_foreign_pem = mock.Mock(st_mode=stat.S_IFREG | 0o600, st_uid=os.geteuid() + 1, st_size=10)
        with mock.patch("os.fstat", return_value=fake_foreign_pem):
            with self.assertRaises(ht.UnsafePathError):
                with nt.open_pinned_ca_pem(self.ca_pem, sb):
                    pass
        bad_utf8 = self.root / "badutf8.pem"
        bad_utf8.write_bytes(b"\xff\xfe")
        with self.assertRaises(nt.NssQueryError):
            with nt.open_pinned_ca_pem(bad_utf8, sb):
                pass

        # Sealed snapshot decouples proc_path from in-place mutation of ca_pem and blocks writes.
        mutable_ca = self.root / "mutable-ca.pem"
        mutable_ca.write_text(PEM_A, encoding="utf-8")
        mutable_ca.chmod(0o600)
        with nt.open_pinned_ca_pem(mutable_ca, sb) as pinned_ca:
            mutable_ca.write_text(PEM_B, encoding="utf-8")
            self.assertEqual(Path(pinned_ca.proc_path).read_bytes(), PEM_A.encode("ascii"))
            self.assertEqual(pinned_ca.data, PEM_A.encode("ascii"))
            with self.assertRaises(PermissionError):
                os.open(pinned_ca.proc_path, os.O_WRONLY)

        # Kernel failing to apply required seals fails closed with HostStateError.
        real_fcntl = nt.fcntl.fcntl

        def fake_missing_seals(fd: int, cmd: int, *args: int) -> int:
            if cmd == nt.fcntl.F_GET_SEALS:
                return 0
            return real_fcntl(fd, cmd, *args)

        with mock.patch("tools.nss_trust.fcntl.fcntl", side_effect=fake_missing_seals):
            with self.assertRaisesRegex(nt.HostStateError, "failed to seal"):
                with nt.open_pinned_ca_pem(self.ca_pem, sb):
                    pass

        # Discovery finds allowlisted Flatpak + non-Flatpak DBs, ignores Zoom, deduplicates, skips symlinks/bad entries.
        db_pki = self._make_db(self.home / ".pki/nssdb")
        db_xdg = self._make_db(self.xdg_data / "pki/nssdb")
        db_chrome = self._make_db(self.home / ".var/app/com.google.Chrome/data/pki/nssdb")
        db_zoom = self._make_db(self.home / ".var/app/us.zoom.Zoom/data/pki/nssdb")
        ff_root = self.home / ".var/app/org.mozilla.firefox/config/mozilla/firefox"
        db_ff = self._make_db(ff_root / "abc.default-release")
        (ff_root / "link.profile").symlink_to(db_ff)
        (ff_root / "bad\nname").mkdir(mode=0o700)
        (self.home / ".mozilla/firefox").parent.mkdir(parents=True, exist_ok=True)
        (self.home / ".mozilla/firefox").symlink_to(self.sandbox)  # unsafe firefox root skipped cleanly
        (self.home / ".config/mozilla").mkdir(parents=True, mode=0o700)
        (self.home / ".config/mozilla/firefox").write_text("not-a-dir", encoding="utf-8")

        # Exercise lstat OSError inside _scan_firefox_root.
        real_lstat = os.lstat

        def flaky_lstat(p, *a, **kw):
            if p == "gone.profile":
                raise OSError("vanished")
            return real_lstat(p, *a, **kw)

        (ff_root / "gone.profile").mkdir(mode=0o700)
        # Candidate with unsafe symlinked cert9.db must be skipped cleanly by discover_nss_dbs.
        bad_edge = self.home / ".var/app/com.microsoft.Edge/data/pki/nssdb"
        bad_edge.mkdir(parents=True, mode=0o700)
        (bad_edge / "cert9.db").symlink_to(self.ca_pem)
        with mock.patch("os.lstat", side_effect=flaky_lstat):
            found = nt.discover_nss_dbs(self.home, self.sandbox, xdg_data_home=self.xdg_data, base_env=self.base_env)
        paths = [p for p, _ in found]
        self.assertIn(db_pki.resolve(), paths)
        self.assertIn(db_xdg.resolve(), paths)
        self.assertIn(db_chrome.resolve(), paths)
        self.assertIn(db_ff.resolve(), paths)
        self.assertNotIn(db_zoom.resolve(), paths)
        self.assertNotIn(bad_edge.resolve(), paths)
        # Also test discover_nss_dbs with xdg_data_home=None and unreadable ff_root.
        (self.home / ".config/mozilla/firefox").unlink()
        unreadable_ff = self.home / ".config/mozilla/firefox"
        unreadable_ff.mkdir(mode=0o000)
        found_default = nt.discover_nss_dbs(self.home, self.sandbox, base_env=self.base_env)
        self.assertIn(db_pki.resolve(), [p for p, _ in found_default])
        unreadable_ff.chmod(0o700)

    def test_db_file_checks_and_query_error_paths(self) -> None:
        sb = ht.sandbox_roots(self.sandbox, self.base_env)
        ctx = nt.TrustContext(self.runner, sb, self.home.resolve(), self.xdg_data.resolve(), None)

        # Non-allowlisted missing & existing DBs refused.
        zoom = self._make_db(self.home / ".var/app/us.zoom.Zoom/data/pki/nssdb")
        with self.assertRaisesRegex(nt.UnsafeDbError, "non-allowlisted"):
            with nt.open_pinned_nss_db(zoom, ctx, allow_absent=True):
                pass
        with self.assertRaisesRegex(nt.UnsafeDbError, "non-allowlisted"):
            with nt.open_pinned_nss_db(self.home / ".var/app/us.zoom.Zoom/data/pki/nssdb/missing", ctx, allow_absent=True):
                pass

        # cert9.db missing, symlinked cert9.db, symlinked pkcs11.txt, foreign owner dir/file.
        db_dir = self.home / ".pki/nssdb"
        db_dir.mkdir(parents=True, mode=0o700)
        with nt.open_pinned_nss_db(db_dir, ctx, allow_absent=True) as pinned:
            self.assertEqual(pinned.status, "absent")
        with self.assertRaisesRegex(nt.UnsafeDbError, "cert9.db missing"):
            with nt.open_pinned_nss_db(db_dir, ctx, allow_absent=False):
                pass
        # Race where dir vanishes between trusted_walk and os.open.
        real_open = os.open

        def vanish_open(path, flags, *a, **kw):
            if path == "nssdb" and "dir_fd" in kw:
                raise FileNotFoundError
            return real_open(path, flags, *a, **kw)

        with mock.patch("os.open", side_effect=vanish_open):
            with nt.open_pinned_nss_db(db_dir, ctx, allow_absent=True) as p_abs:
                self.assertEqual(p_abs.status, "absent")
            with self.assertRaises(FileNotFoundError):
                with nt.open_pinned_nss_db(db_dir, ctx, allow_absent=False):
                    pass

        # Symlinked companion pkcs11.txt refused.
        self._make_db(db_dir, with_companions=False)
        (db_dir / "pkcs11.txt").symlink_to(self.ca_pem)
        with self.assertRaisesRegex(nt.UnsafeDbError, "pkcs11.txt"):
            with nt.open_pinned_nss_db(db_dir, ctx, allow_absent=False):
                pass
        (db_dir / "pkcs11.txt").unlink()

        # Foreign owner on dir_fd and cert9.db refused.
        fake_dir_foreign = mock.Mock(st_mode=stat.S_IFDIR | 0o700, st_uid=os.geteuid() + 1, st_dev=1, st_ino=1)
        with mock.patch("os.fstat", return_value=fake_dir_foreign):
            with self.assertRaisesRegex(nt.UnsafeDbError, "not owned"):
                with nt.open_pinned_nss_db(db_dir, ctx, allow_absent=False):
                    pass
        dfd = os.open(db_dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fake_cert_foreign = mock.Mock(st_mode=stat.S_IFREG | 0o600, st_uid=os.geteuid() + 1)
            with mock.patch("os.fstat", return_value=fake_cert_foreign):
                with self.assertRaisesRegex(nt.UnsafeDbError, "cert9.db"):
                    nt.verify_db_files_in_dir_fd(dfd, allow_absent=False)
        finally:
            os.close(dfd)

        # verify_pinned_db_unchanged detects fstat dev:ino mismatch.
        with nt.open_pinned_nss_db(db_dir, ctx, allow_absent=False) as pinned:
            tampered = nt.PinnedDb("present", pinned.path, pinned.dir_fd, pinned.sql_spec, (0, 0), True)
            with self.assertRaisesRegex(nt.UnsafeDbError, "pinned directory identity changed"):
                nt.verify_pinned_db_unchanged(tampered, db_dir, ctx)

        # fp_of_pem_bytes, nick_fps, has_ca_trust_flag failure paths.
        bad_runner = FakeRunner(self.base_env, self.sandbox)
        bad_runner.hooks["exec"] = lambda tool, args, stdin: subprocess.CompletedProcess(args, 1, b"", b"boom")
        with self.assertRaises(nt.NssQueryError):
            nt.fp_of_pem_bytes(bad_runner, PEM_A.encode())
        with self.assertRaises(nt.NssQueryError):
            nt.nick_fps(bad_runner, "sql:/tmp", NICK_A)
        with self.assertRaises(nt.NssQueryError):
            nt.has_ca_trust_flag(bad_runner, "sql:/tmp", NICK_A)

        bad_runner.hooks["exec"] = lambda tool, args, stdin: subprocess.CompletedProcess(args, 0, b"no-equals", b"")
        with self.assertRaisesRegex(nt.NssQueryError, "malformed"):
            nt.fp_of_pem_bytes(bad_runner, PEM_A.encode())
        bad_runner.hooks["exec"] = lambda tool, args, stdin: subprocess.CompletedProcess(args, 0, b"sha256=xyz", b"")
        with self.assertRaisesRegex(nt.NssQueryError, "invalid SHA-256"):
            nt.fp_of_pem_bytes(bad_runner, PEM_A.encode())

    def test_record_validation_and_atomic_write_errors(self) -> None:
        sb = ht.sandbox_roots(self.sandbox, self.base_env)
        ca_dir = ht.validate_private_dir(self.ca_state, sb, create=True)
        rec_file = ca_dir / nt.RECORD_FILENAME
        self.assertEqual(nt.load_and_validate_records(ca_dir, sb), [])

        # Symlink record refused without mutating.
        other = self.root / "other.json"
        other.write_text("{}", encoding="utf-8")
        rec_file.symlink_to(other)
        with self.assertRaises(nt.HostStateError):
            nt.load_and_validate_records(ca_dir, sb)
        rec_file.unlink()

        valid_entry = {"db": str(self.home / ".pki/nssdb"), "nickname": NICK_A, "fingerprint": FP_A, "state": "installed"}
        bad_payloads = [
            b"{bad json",
            b'{"version": 1, "version": 1, "entries": []}',
            json.dumps({"version": 1}).encode(),
            json.dumps({"version": 2, "entries": []}).encode(),
            json.dumps({"version": 1, "entries": "not-list"}).encode(),
            json.dumps({"version": 1, "entries": ["bad"]}).encode(),
            json.dumps({"version": 1, "entries": [{**valid_entry, "db": 123}]}).encode(),
            json.dumps({"version": 1, "entries": [{**valid_entry, "db": "relative"}]}).encode(),
            json.dumps({"version": 1, "entries": [{**valid_entry, "db": "//etc/pki/nssdb"}]}).encode(),
            json.dumps({"version": 1, "entries": [{**valid_entry, "db": str(self.sandbox / "db")}]}).encode(),
            json.dumps({"version": 1, "entries": [{**valid_entry, "nickname": "bad\nnick"}]}).encode(),
            json.dumps({"version": 1, "entries": [{**valid_entry, "fingerprint": "xyz"}]}).encode(),
            json.dumps({"version": 1, "entries": [{**valid_entry, "state": "weird"}]}).encode(),
            json.dumps({"version": 1, "entries": [valid_entry, valid_entry]}).encode(),
        ]
        for payload in bad_payloads:
            rec_file.write_bytes(payload)
            rec_file.chmod(0o600)
            with self.assertRaises(nt.HostStateError):
                nt.load_and_validate_records(ca_dir, sb)
            self.assertEqual(rec_file.read_bytes(), payload)

        # atomic_write_records cleanup on os.replace failure (including unlink failure) and post-replace dir fsync failure.
        with mock.patch("os.replace", side_effect=OSError("disk full")):
            with self.assertRaises(nt.HostStateError):
                nt.atomic_write_records(ca_dir, [valid_entry])
        with mock.patch("os.replace", side_effect=OSError("disk full")), \
             mock.patch("os.unlink", side_effect=OSError("unlink fail")):
            with self.assertRaises(nt.HostStateError):
                nt.atomic_write_records(ca_dir, [valid_entry])
        real_fsync = os.fsync
        fsync_calls = {"n": 0}

        def fail_second_fsync(fd: int) -> None:
            fsync_calls["n"] += 1
            if fsync_calls["n"] == 2:
                raise OSError("dir fsync fail")
            real_fsync(fd)

        with mock.patch("os.fsync", side_effect=fail_second_fsync):
            with self.assertRaises(nt.HostStateError):
                nt.atomic_write_records(ca_dir, [valid_entry])

    def test_install_uninstall_collision_preexisting_swap_and_dedup(self) -> None:
        db1 = self._make_db(self.home / ".pki/nssdb")
        db2 = self._make_db(self.xdg_data / "pki/nssdb", {NICK_A: {"trust": "C,,", "pems": [PEM_B]}})
        db3 = self._make_db(self.home / ".var/app/com.google.Chrome/data/pki/nssdb")
        db4 = self._make_db(self.home / ".var/app/com.google.ChromeDev/data/pki/nssdb", {NICK_A: {"trust": "C,,", "pems": [PEM_A]}})
        db5 = self._make_db(self.home / ".var/app/org.chromium.Chromium/data/pki/nssdb", {NICK_A: {"trust": ",,", "pems": [PEM_A]}})
        db_ro = self._make_db(self.home / ".var/app/com.microsoft.Edge/data/pki/nssdb")
        (db_ro / "cert9.db").chmod(0o400)
        db_missing = self.home / ".var/app/io.github.ungoogled_software.ungoogled_chromium/data/pki/nssdb"
        db_zoom = self._make_db(self.home / ".var/app/us.zoom.Zoom/data/pki/nssdb")

        res = nt.install_ca(
            self.runner,
            self.ca_pem,
            self.ca_state,
            [db1, db2, db3, db4, db5, db_ro, db_missing, db_zoom],
            home=self.home,
            xdg_data_home=self.xdg_data,
        )
        outcomes = {Path(r.db).name if "Zoom" in r.db else r.db: r.outcome for r in res}
        self.assertEqual(outcomes[str(db1.resolve())], "installed")
        self.assertEqual(outcomes[str(db2.resolve())], "collision")
        self.assertEqual(outcomes[str(db3.resolve())], "installed")
        self.assertEqual(outcomes[str(db4.resolve())], "already_present")
        self.assertEqual(outcomes[str(db5.resolve())], "trust_mismatch")
        self.assertEqual(outcomes[str(db_ro.resolve())], "skipped_unwritable")
        self.assertEqual(outcomes[str(db_missing.resolve())], "skipped_missing")
        self.assertEqual(outcomes["nssdb"], "failed_target")

        # db4 (pre-existing identical) must NOT be claimed; only db1 & db3 recorded.
        recs = self._read_records()
        self.assertEqual({r["db"] for r in recs}, {str(db1.resolve()), str(db3.resolve())})

        # Idempotent re-install on db1 keeps single record.
        res2 = nt.install_ca(self.runner, self.ca_pem, self.ca_state, [db1], home=self.home)
        self.assertEqual([r.outcome for r in res2], ["already_present"])
        self.assertEqual(len(self._read_records()), 2)

        # Manual cert deletion in db1 then re-install deduplicates cleanly (G-P2-2).
        (db1 / "cert9.db").write_text("{}", encoding="utf-8")
        res3 = nt.install_ca(self.runner, self.ca_pem, self.ca_state, [db1], home=self.home)
        self.assertEqual([r.outcome for r in res3], ["installed"])
        self.assertEqual(len(self._read_records()), 2)

        # Conflicting fingerprint record for same (db, nick) refused.
        tampered_recs = [{**r, "fingerprint": FP_B} if r["db"] == str(db1.resolve()) else r for r in self._read_records()]
        nt.atomic_write_records(self.ca_state, tampered_recs)
        res_conf = nt.install_ca(self.runner, self.ca_pem, self.ca_state, [db1], home=self.home)
        self.assertEqual([r.outcome for r in res_conf], ["record_conflict"])
        # Restore valid records and swap foreign cert into db3.
        nt.atomic_write_records(self.ca_state, recs)
        (db3 / "cert9.db").write_text(json.dumps({NICK_A: {"trust": "C,,", "pems": [PEM_B]}}), encoding="utf-8")

        un = nt.uninstall_all(self.runner, self.ca_state, home=self.home, xdg_data_home=self.xdg_data)
        by_db = {r.db: r.outcome for r in un}
        self.assertEqual(by_db[str(db1.resolve())], "removed")
        self.assertEqual(by_db[str(db3.resolve())], "left_untouched")
        self.assertEqual(self._read_records(), [])
        # Pre-existing identical db4 and foreign db2/db3 are untouched.
        self.assertIn(NICK_A, json.loads((db4 / "cert9.db").read_text()))
        self.assertIn(NICK_A, json.loads((db3 / "cert9.db").read_text()))
        self.assertIn(NICK_A, json.loads((db2 / "cert9.db").read_text()))

        # uninstall_all when ca_state does not exist returns [].
        self.assertEqual(
            nt.uninstall_all(self.runner, self.root / "absent-ca-state", home=self.home),
            [],
        )

    def test_pending_recovery_rollback_promotion_and_pre_and_residual_moves(self) -> None:
        db = self._make_db(self.home / ".pki/nssdb")
        ca_dir = ht.validate_private_dir(self.ca_state, ht.sandbox_roots(self.sandbox, self.base_env), create=True)

        # 1) Recovery: existing "pending" + valid cert -> recovered_installed.
        (db / "cert9.db").write_text(json.dumps({NICK_A: {"trust": "C,,", "pems": [PEM_A]}}), encoding="utf-8")
        nt.atomic_write_records(ca_dir, [{"db": str(db.resolve()), "nickname": NICK_A, "fingerprint": FP_A, "state": "pending"}])
        r = nt.install_ca(self.runner, self.ca_pem, self.ca_state, [db], home=self.home)
        self.assertEqual([x.outcome for x in r], ["recovered_installed"])
        self.assertEqual(self._read_records()[0]["state"], "installed")

        # 2) Recovery: existing "pending" + wrong trust flags -> verified rollback -> failed_rolled_back.
        (db / "cert9.db").write_text(json.dumps({NICK_A: {"trust": ",,", "pems": [PEM_A]}}), encoding="utf-8")
        nt.atomic_write_records(ca_dir, [{"db": str(db.resolve()), "nickname": NICK_A, "fingerprint": FP_A, "state": "pending"}])
        r = nt.install_ca(self.runner, self.ca_pem, self.ca_state, [db], home=self.home)
        self.assertEqual([x.outcome for x in r], ["failed_rolled_back"])
        self.assertEqual(self._read_records(), [])

        # 3) Recovery: existing "pending" + wrong trust flags where path drifted before rollback -> failed_pending_recovery.
        (db / "cert9.db").write_text(json.dumps({NICK_A: {"trust": ",,", "pems": [PEM_A]}}), encoding="utf-8")
        nt.atomic_write_records(ca_dir, [{"db": str(db.resolve()), "nickname": NICK_A, "fingerprint": FP_A, "state": "pending"}])
        with mock.patch("tools.nss_trust.verify_pinned_db_unchanged", side_effect=nt.UnsafeDbError("drifted")):
            r = nt.install_ca(self.runner, self.ca_pem, self.ca_state, [db], home=self.home)
        self.assertEqual([x.outcome for x in r], ["failed_pending_recovery"])
        self.assertEqual(self._read_records()[0]["state"], "pending")

        # 4) Recovery: existing "pending" + wrong trust flags where rollback fails -> failed_pending_recovery.
        with mock.patch("tools.nss_trust.verified_rollback", return_value=False):
            r = nt.install_ca(self.runner, self.ca_pem, self.ca_state, [db], home=self.home)
        self.assertEqual([x.outcome for x in r], ["failed_pending_recovery"])
        (db / "cert9.db").write_text("{}", encoding="utf-8")
        nt.atomic_write_records(ca_dir, [])

        # 5) Move BEFORE certutil -A (intact dir_fd -> failed_pre_mutation_moved, zero -A calls).
        moved_away = self.home / ".pki/nssdb-moved"
        orig_commit = nt._commit_record_state

        def move_after_pending(cdir, recs, d, n, fp, state):
            out = orig_commit(cdir, recs, d, n, fp, state)
            if state == "pending":
                db.rename(moved_away)
                self._make_db(db)  # replacement dir with new inode
            return out

        self.runner.calls.clear()
        with mock.patch("tools.nss_trust._commit_record_state", side_effect=move_after_pending):
            r = nt.install_ca(self.runner, self.ca_pem, self.ca_state, [db], home=self.home)
        self.assertEqual([x.outcome for x in r], ["failed_pre_mutation_moved"])
        self.assertEqual(self._read_records(), [])
        self.assertFalse(any(t == "certutil" and "-A" in a for t, a in self.runner.calls))
        # Restore original db path cleanly.
        for f in db.iterdir():
            f.unlink()
        db.rmdir()
        moved_away.rename(db)

        # 6) Tampered dir_fd files BEFORE certutil -A -> failed_pending_recovery (zero -A, retains "pending").
        def tamper_after_pending(cdir, recs, d, n, fp, state):
            out = orig_commit(cdir, recs, d, n, fp, state)
            if state == "pending":
                (db / "pkcs11.txt").unlink()
                (db / "pkcs11.txt").symlink_to(self.ca_pem)
            return out

        self.runner.calls.clear()
        with mock.patch("tools.nss_trust._commit_record_state", side_effect=tamper_after_pending):
            r = nt.install_ca(self.runner, self.ca_pem, self.ca_state, [db], home=self.home)
        self.assertEqual([x.outcome for x in r], ["failed_pending_recovery"])
        self.assertEqual(self._read_records()[0]["state"], "pending")
        self.assertFalse(any(t == "certutil" and "-A" in a for t, a in self.runner.calls))
        (db / "pkcs11.txt").unlink()
        (db / "pkcs11.txt").write_text("library=\n", encoding="utf-8")
        nt.atomic_write_records(ca_dir, [])

        # 7) Residual-interval move DURING certutil -A -> post-mutation check triggers verified_rollback -> failed_rolled_back.
        moved_during_a = self.home / ".pki/nssdb-moved-a"

        def hook_move_during_add(tool, args, stdin):
            if tool == "certutil" and args[0] == "-A" and not moved_during_a.exists():
                res = self.runner._run_certutil(args)
                db.rename(moved_during_a)
                self._make_db(db)
                return res
            return None

        self.runner.hooks["exec"] = hook_move_during_add
        r = nt.install_ca(self.runner, self.ca_pem, self.ca_state, [db], home=self.home)
        self.runner.hooks.clear()
        self.assertEqual([x.outcome for x in r], ["failed_rolled_back"])
        self.assertEqual(self._read_records(), [])
        self.assertEqual(json.loads((moved_during_a / "cert9.db").read_text()), {})
        self.assertEqual(json.loads((db / "cert9.db").read_text()), {})
        for f in db.iterdir():
            f.unlink()
        db.rmdir()
        moved_during_a.rename(db)

        # 8) Mutation failures: -A rc!=0, wrong fp post-add, missing C,, trust post-add, exception during add, rollback failure.
        self.runner.hooks["exec"] = lambda t, a, s: subprocess.CompletedProcess(a, 1, b"", b"add err") if (t == "certutil" and a[0] == "-A") else None
        r = nt.install_ca(self.runner, self.ca_pem, self.ca_state, [db], home=self.home)
        self.assertEqual([x.outcome for x in r], ["failed_rolled_back"])
        self.runner.hooks.clear()

        with mock.patch("tools.nss_trust.nick_fps", side_effect=[[], [FP_B], [FP_B]]):
            r = nt.install_ca(self.runner, self.ca_pem, self.ca_state, [db], home=self.home)
        self.assertEqual([x.outcome for x in r], ["failed_pending_recovery"])
        (db / "cert9.db").write_text("{}", encoding="utf-8")
        nt.atomic_write_records(ca_dir, [])

        with mock.patch("tools.nss_trust.has_ca_trust_flag", return_value=False):
            r = nt.install_ca(self.runner, self.ca_pem, self.ca_state, [db], home=self.home)
        self.assertEqual([x.outcome for x in r], ["failed_rolled_back"])

        def fail_timeout_on_add(t, a, s):
            if t == "certutil" and a[0] == "-A":
                raise subprocess.TimeoutExpired("certutil", 30)
            return None

        self.runner.hooks["exec"] = fail_timeout_on_add
        r = nt.install_ca(self.runner, self.ca_pem, self.ca_state, [db], home=self.home)
        self.runner.hooks.clear()
        self.assertEqual([x.outcome for x in r], ["failed_rolled_back"])

        # 9) Promotion failure (pending -> installed raises HostStateError): rolls back and propagates while keeping pending.
        def fail_on_installed(cdir, recs, d, n, fp, state):
            if state == "installed":
                raise nt.HostStateError("disk full on promote")
            return orig_commit(cdir, recs, d, n, fp, state)

        with mock.patch("tools.nss_trust._commit_record_state", side_effect=fail_on_installed):
            with self.assertRaises(nt.HostStateError):
                nt.install_ca(self.runner, self.ca_pem, self.ca_state, [db], home=self.home)
        self.assertEqual(self._read_records()[0]["state"], "pending")
        self.assertEqual(json.loads((db / "cert9.db").read_text()), {})

        # 9b) Promotion failure AFTER os.replace (post-replacement dir fsync fails): on-disk record already reads
        # "installed" while verified_rollback removes the cert; both uninstall_all and subsequent install_ca recover.
        nt.atomic_write_records(ca_dir, [])
        real_fsync = os.fsync

        def run_post_replace_dir_fsync_fail() -> None:
            calls = {"n": 0}

            def fail_fourth_fsync(fd: int) -> None:
                calls["n"] += 1
                if calls["n"] == 4:  # 1,2 = pending file+dir; 3 = installed file; 4 = installed dir after os.replace
                    raise OSError("post-replace dir fsync failed")
                real_fsync(fd)

            with mock.patch("os.fsync", side_effect=fail_fourth_fsync):
                with self.assertRaises(nt.HostStateError):
                    nt.install_ca(self.runner, self.ca_pem, self.ca_state, [db], home=self.home)

        run_post_replace_dir_fsync_fail()
        self.assertEqual(self._read_records()[0]["state"], "installed")
        self.assertEqual(json.loads((db / "cert9.db").read_text()), {})
        un_rec = nt.uninstall_all(self.runner, self.ca_state, home=self.home)
        self.assertEqual([x.outcome for x in un_rec], ["already_gone"])
        self.assertEqual(self._read_records(), [])

        # Repeat post-replacement failure and verify re-running install_ca recovers cleanly without duplicate records.
        run_post_replace_dir_fsync_fail()
        self.assertEqual(self._read_records()[0]["state"], "installed")
        self.assertEqual(json.loads((db / "cert9.db").read_text()), {})
        re_rec = nt.install_ca(self.runner, self.ca_pem, self.ca_state, [db], home=self.home)
        self.assertEqual([x.outcome for x in re_rec], ["installed"])
        self.assertEqual(len(self._read_records()), 1)
        self.assertEqual(self._read_records()[0]["state"], "installed")
        self.assertIn(NICK_A, json.loads((db / "cert9.db").read_text()))
        nt.atomic_write_records(ca_dir, [])
        (db / "cert9.db").write_text("{}", encoding="utf-8")

        # 9c) Promotion failure AFTER os.replace when verified_rollback ALSO fails (cert remains in DB with on-disk
        # "installed" record): verify refusal/record retention when trust or DB cannot be verified, already_present
        # only when verified matching cert+C,, trust, and clean uninstall_all removal once DB is healthy.
        self.runner.hooks["exec"] = (
            lambda t, a, s: subprocess.CompletedProcess(a, 1, b"", b"rollback -D fail")
            if (t == "certutil" and a[0] == "-D")
            else None
        )
        run_post_replace_dir_fsync_fail()
        self.runner.hooks.clear()
        self.assertEqual(self._read_records()[0]["state"], "installed")
        self.assertIn(NICK_A, json.loads((db / "cert9.db").read_text()))

        # Missing C,, trust refuses with trust_mismatch and preserves record.
        (db / "cert9.db").write_text(json.dumps({NICK_A: {"trust": ",,", "pems": [PEM_A]}}), encoding="utf-8")
        r_tm = nt.install_ca(self.runner, self.ca_pem, self.ca_state, [db], home=self.home)
        self.assertEqual([x.outcome for x in r_tm], ["trust_mismatch"])
        self.assertEqual(len(self._read_records()), 1)

        # Unverifiable DB query refuses install (failed_target) and retains record on uninstall (failed_remove).
        self.runner.hooks["exec"] = lambda t, a, s: (
            subprocess.CompletedProcess(a, 1, b"", b"db err") if t == "certutil" else None
        )
        r_ft = nt.install_ca(self.runner, self.ca_pem, self.ca_state, [db], home=self.home)
        self.assertEqual([x.outcome for x in r_ft], ["failed_target"])
        u_fr = nt.uninstall_all(self.runner, self.ca_state, home=self.home)
        self.assertEqual([x.outcome for x in u_fr], ["failed_remove"])
        self.assertEqual(len(self._read_records()), 1)
        self.runner.hooks.clear()

        # Once cert+C,, trust verifies cleanly, install_ca reports already_present and uninstall_all removes cleanly.
        (db / "cert9.db").write_text(json.dumps({NICK_A: {"trust": "C,,", "pems": [PEM_A]}}), encoding="utf-8")
        r_ap = nt.install_ca(self.runner, self.ca_pem, self.ca_state, [db], home=self.home)
        self.assertEqual([x.outcome for x in r_ap], ["already_present"])
        self.assertEqual(len(self._read_records()), 1)
        u_ok = nt.uninstall_all(self.runner, self.ca_state, home=self.home)
        self.assertEqual([x.outcome for x in u_ok], ["removed"])
        self.assertEqual(self._read_records(), [])
        self.assertEqual(json.loads((db / "cert9.db").read_text()), {})

        # 10) verified_rollback failure branches (-D rc!=0, tamper exception).
        ctx = nt.TrustContext(self.runner, ht.sandbox_roots(self.sandbox, self.base_env), self.home.resolve(), None, None)
        (db / "cert9.db").write_text(json.dumps({NICK_A: {"trust": "C,,", "pems": [PEM_A]}}), encoding="utf-8")
        with nt.open_pinned_nss_db(db, ctx, allow_absent=False) as pinned:
            self.runner.hooks["exec"] = lambda t, a, s: subprocess.CompletedProcess(a, 1, b"", b"del fail") if (t == "certutil" and a[0] == "-D") else None
            self.assertFalse(nt.verified_rollback(ctx, pinned, NICK_A, FP_A))
            self.runner.hooks.clear()
            (db / "pkcs11.txt").unlink()
            (db / "pkcs11.txt").symlink_to(self.ca_pem)
            self.assertFalse(nt.verified_rollback(ctx, pinned, NICK_A, FP_A))
            (db / "pkcs11.txt").unlink()
            (db / "pkcs11.txt").write_text("library=\n", encoding="utf-8")

    def test_uninstall_edge_cases_and_pre_and_residual_moves(self) -> None:
        db = self._make_db(self.home / ".pki/nssdb")
        r = nt.install_ca(self.runner, self.ca_pem, self.ca_state, [db], home=self.home)
        self.assertEqual([x.outcome for x in r], ["installed"])

        # 1) Move BEFORE certutil -D -> zero -D calls, entry retained in kept, failed_remove.
        moved_before_d = self.home / ".pki/nssdb-moved-d"
        orig_nick_fps = nt.nick_fps

        def move_after_query(runner, sql_spec, nick, *, extra_env=None):
            out = orig_nick_fps(runner, sql_spec, nick, extra_env=extra_env)
            if db.exists() and not moved_before_d.exists():
                db.rename(moved_before_d)
                self._make_db(db)
            return out

        self.runner.calls.clear()
        with mock.patch("tools.nss_trust.nick_fps", side_effect=move_after_query):
            un = nt.uninstall_all(self.runner, self.ca_state, home=self.home)
        self.assertEqual([x.outcome for x in un], ["failed_remove"])
        self.assertEqual(len(self._read_records()), 1)
        self.assertFalse(any(t == "certutil" and "-D" in a for t, a in self.runner.calls))
        for f in db.iterdir():
            f.unlink()
        db.rmdir()
        moved_before_d.rename(db)

        # 2) Residual-interval move DURING certutil -D -> -D only touches original pinned inode, replacement untouched, retained in kept.
        moved_during_d = self.home / ".pki/nssdb-during-d"

        def hook_move_during_del(tool, args, stdin):
            if tool == "certutil" and args[0] == "-D" and not moved_during_d.exists():
                res = self.runner._run_certutil(args)
                db.rename(moved_during_d)
                self._make_db(db, {NICK_A: {"trust": "C,,", "pems": [PEM_B]}})  # replacement has foreign cert
                return res
            return None

        self.runner.hooks["exec"] = hook_move_during_del
        un = nt.uninstall_all(self.runner, self.ca_state, home=self.home)
        self.runner.hooks.clear()
        self.assertEqual([x.outcome for x in un], ["failed_remove"])
        self.assertEqual(len(self._read_records()), 1)
        self.assertEqual(json.loads((moved_during_d / "cert9.db").read_text()), {})
        self.assertIn(NICK_A, json.loads((db / "cert9.db").read_text()))  # replacement untouched!
        for f in db.iterdir():
            f.unlink()
        db.rmdir()
        moved_during_d.rename(db)

        # 3) Re-populate cert, test -D rc!=0 and cert-still-present-after-D -> both retain record.
        (db / "cert9.db").write_text(json.dumps({NICK_A: {"trust": "C,,", "pems": [PEM_A]}}), encoding="utf-8")
        self.runner.hooks["exec"] = lambda t, a, s: subprocess.CompletedProcess(a, 1, b"", b"err") if (t == "certutil" and a[0] == "-D") else None
        un = nt.uninstall_all(self.runner, self.ca_state, home=self.home)
        self.runner.hooks.clear()
        self.assertEqual([x.outcome for x in un], ["failed_remove"])
        self.assertEqual(len(self._read_records()), 1)

        self.runner.hooks["exec"] = lambda t, a, s: subprocess.CompletedProcess(a, 0, b"", b"") if (t == "certutil" and a[0] == "-D") else None
        un = nt.uninstall_all(self.runner, self.ca_state, home=self.home)
        self.runner.hooks.clear()
        self.assertEqual([x.outcome for x in un], ["failed_remove"])
        self.assertEqual(len(self._read_records()), 1)

        # 4) Cert already absent from existing DB -> already_gone; DB directory absent -> already_gone.
        (db / "cert9.db").write_text("{}", encoding="utf-8")
        un = nt.uninstall_all(self.runner, self.ca_state, home=self.home)
        self.assertEqual([x.outcome for x in un], ["already_gone"])
        self.assertEqual(self._read_records(), [])

        nt.atomic_write_records(
            self.ca_state,
            [{"db": str((self.home / ".var/app/com.google.Chrome/data/pki/nssdb").resolve()), "nickname": NICK_A, "fingerprint": FP_A, "state": "pending"}],
        )
        un = nt.uninstall_all(self.runner, self.ca_state, home=self.home)
        self.assertEqual([x.outcome for x in un], ["already_gone"])
        self.assertEqual(self._read_records(), [])

    def test_concurrent_install_and_uninstall_serialize_under_flock(self) -> None:
        db = self._make_db(self.home / ".pki/nssdb")
        ca_dir = ht.validate_private_dir(self.ca_state, ht.sandbox_roots(self.sandbox, self.base_env), create=True)
        nt.atomic_write_records(ca_dir, [])
        entered = threading.Event()
        release = threading.Event()
        orig_write = nt.atomic_write_records

        def paused_write(cdir, recs):
            if not recs and not entered.is_set():
                entered.set()
                release.wait(timeout=5)
            return orig_write(cdir, recs)

        errors: list[Exception] = []

        def run_uninstall() -> None:
            try:
                nt.uninstall_all(self.runner, self.ca_state, home=self.home)
            except Exception as exc:
                errors.append(exc)

        with mock.patch("tools.nss_trust.atomic_write_records", side_effect=paused_write):
            t_un = threading.Thread(target=run_uninstall)
            t_un.start()
            self.assertTrue(entered.wait(timeout=5))
            t_in = threading.Thread(
                target=lambda: nt.install_ca(self.runner, self.ca_pem, self.ca_state, [db], home=self.home)
            )
            t_in.start()
            time.sleep(0.15)
            release.set()
            t_un.join(timeout=5)
            t_in.join(timeout=5)
        self.assertEqual(errors, [])
        self.assertEqual(len(self._read_records()), 1)
        self.assertIn(NICK_A, json.loads((db / "cert9.db").read_text()))


if __name__ == "__main__":
    unittest.main()
