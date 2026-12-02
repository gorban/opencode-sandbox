"""Adversarial tests for copy_back.py.

Run: python3 -I -B -m unittest discover -s docs/prds/spikes/m/ui-contract/harness -p test_copy_back.py

Each case builds a hostile output tree, as a writer container could, in a
scratch directory, then calls copy_back() on it with a scratch repository
directory, and checks both the verdict and that nothing outside the expected
outputs changed. The command line targets the checkout the script sits in, so
command-line tests run a copy of the script placed in a scratch checkout and
never the real one: a regression run against older code, which lacks the
guards under test, cannot touch the real fixtures.
"""

import contextlib
import fcntl
import io
import shutil
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("copy_back.py")
sys.path.insert(0, str(SCRIPT.parent))
try:
    import copy_back  # noqa: E402
finally:
    sys.path.pop(0)


def current_umask():
    restrictive = os.umask(0o077)
    os.umask(restrictive)
    return restrictive


def snapshot(root):
    """Map every path below ROOT to (kind, bytes or link target), without following links."""
    seen = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            path = Path(dirpath, name)
            rel = path.relative_to(root).as_posix()
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                seen[rel] = ("link", os.readlink(path))
            elif stat.S_ISREG(info.st_mode):
                seen[rel] = ("file", path.read_bytes())
            else:
                seen[rel] = ("dir" if stat.S_ISDIR(info.st_mode) else "other", None)
    return seen


class CopyBackTest(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        base = Path(self.scratch.name)
        self.out, self.repo, self.outside = base / "out", base / "repo", base / "outside"
        for directory in (self.out / "crew", self.repo / "crew", self.repo / "conformance", self.outside):
            directory.mkdir(parents=True)
        (self.outside / "a.json").write_text('{"stolen": 1}\n')
        (self.outside / "DIGEST").write_text("stolen\n")
        self.manifest(self.out, ["crew/a.json"])
        (self.out / "crew" / "a.json").write_text('{"ok": 1}\n')
        self.manifest(self.repo, ["crew/a.json", "crew/old.json"])
        (self.repo / "crew" / "a.json").write_text('{"ok": 0}\n')
        (self.repo / "crew" / "old.json").write_text("{}\n")
        (self.repo / "conformance" / "c.json").write_text('{"hand": 1}\n')

    def tearDown(self):
        for dirpath, dirnames, _ in os.walk(self.scratch.name):
            for name in dirnames:
                path = os.path.join(dirpath, name)
                if not os.path.islink(path):
                    os.chmod(path, 0o700)
        self.scratch.cleanup()

    @staticmethod
    def manifest(root, files):
        (root / "manifest.json").write_text(json.dumps({"files": {rel: {} for rel in files}}) + "\n")

    def copy(self, mode="fixtures"):
        """Run copy_back() on the scratch directories; a refusal fails the calling test."""
        copy_back.copy_back(mode == "fixtures", str(self.out), str(self.repo))

    def assert_refused(self, message, mode="fixtures"):
        repo_before, outside_before = snapshot(self.repo), snapshot(self.outside)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as refusal:
            self.copy(mode)
        self.assertNotEqual(refusal.exception.code, 0, stderr.getvalue())
        self.assertIn(message, stderr.getvalue())
        self.assertEqual(snapshot(self.repo), repo_before)
        self.assertEqual(snapshot(self.outside), outside_before)

    def scratch_checkout(self):
        """Copy copy_back.py into a scratch checkout, so its derived targets are scratch too."""
        root = Path(self.scratch.name) / "checkout"
        harness = root / "docs" / "prds" / "spikes" / "m" / "ui-contract" / "harness"
        harness.mkdir(parents=True)
        shutil.copy2(SCRIPT, harness / "copy_back.py")
        fixtures = root / "apps" / "dashboard" / "src" / "lib" / "fixtures"
        shutil.copytree(self.repo, fixtures)
        return harness / "copy_back.py", fixtures

    @staticmethod
    def run_cli(script, cwd, *args):
        return subprocess.run(
            [sys.executable, "-I", "-B", str(script), *args], cwd=cwd,
            capture_output=True, text=True, timeout=60, check=False)

    def make_stage(self):
        stage = Path(self.scratch.name) / "stage.test"
        stage.mkdir()
        shutil.copytree(self.out, stage / "out")
        (stage / ".lock").touch()
        return stage

    def test_the_command_line_refuses_any_other_usage(self):
        script, fixtures = self.scratch_checkout()
        before = snapshot(fixtures)
        for args in ([], ["bogus"], ["fixtures", str(self.out)], ["schema", "extra"]):
            with self.subTest(args=args):
                result = self.run_cli(script, self.out, *args)
                self.assertEqual(result.returncode, 1)
                self.assertIn("usage: copy_back.py", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(snapshot(fixtures), before)

    def test_the_command_line_targets_its_own_checkout(self):
        script, fixtures = self.scratch_checkout()
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-c",
             "import sys; sys.path.insert(0, sys.argv[1]); import copy_back; "
             "print(copy_back.FIXTURES_DIR); print(copy_back.SCHEMA_DIR)", str(script.parent)],
            capture_output=True, text=True, timeout=60, check=True)
        schema = fixtures.parent / "contract" / "schema"
        self.assertEqual(result.stdout.splitlines(), [str(fixtures), str(schema)])

    def test_the_command_line_copies_from_a_live_stage(self):
        script, fixtures = self.scratch_checkout()
        stage = self.make_stage()
        with open(stage / ".lock", "rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            result = self.run_cli(script, stage / "out", "fixtures")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((fixtures / "crew" / "a.json").read_text(), '{"ok": 1}\n')
        self.assertFalse((fixtures / "crew" / "old.json").exists())

    def test_the_command_line_refuses_a_dead_or_fake_stage(self):
        script, fixtures = self.scratch_checkout()
        before = snapshot(fixtures)
        stage = self.make_stage()
        tool = stage / "out" / "tool.sh"
        tool.write_text("#!/bin/sh\n")
        tool.chmod(0o755)
        cases = {
            "unlocked stage": (stage / "out", "not held by a running run.sh"),
            "no stage parent": (self.out, "stage's out/ directory"),
            "repository": (self.repo, "stage's out/ directory"),
            "below out": (stage / "out" / "crew", "stage's out/ directory"),
        }
        for label, (cwd, message) in cases.items():
            with self.subTest(case=label):
                result = self.run_cli(script, cwd, "fixtures")
                self.assertEqual(result.returncode, 1)
                self.assertIn(message, result.stderr)
        (stage / ".lock").unlink()
        (stage / ".lock").symlink_to(self.outside / "a.json")
        result = self.run_cli(script, stage / "out", "fixtures")
        self.assertEqual(result.returncode, 1)
        self.assertIn("stage's out/ directory", result.stderr)
        self.assertEqual(stat.S_IMODE(tool.stat().st_mode), 0o755)
        self.assertEqual(snapshot(fixtures), before)

    def test_refuses_a_linked_target_directory_or_ancestor(self):
        """The target directory and every directory above it up to the root must be real directories."""
        root = Path(self.scratch.name) / "root"
        target = root / "apps" / "lib" / "fixtures"
        shutil.copytree(self.repo, target)
        self.copy_with_root(root, target)  # a real chain is accepted
        (self.out / "crew" / "a.json").write_text('{"ok": 2}\n')
        for label, link in (("target", target), ("parent", target.parent), ("grandparent", target.parent.parent)):
            with self.subTest(link=label):
                real = link.with_name(link.name + ".real")
                link.rename(real)
                link.symlink_to(real.name)
                try:
                    before = snapshot(real)
                    stderr = io.StringIO()
                    with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
                        self.copy_with_root(root, target)
                    self.assertIn("link or not a directory", stderr.getvalue())
                    self.assertEqual(snapshot(real), before)
                finally:
                    link.unlink()
                    real.rename(link)
        linked_root = Path(self.scratch.name) / "root-link"
        linked_root.symlink_to(root)
        with contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit):
            self.copy_with_root(linked_root, linked_root / "apps" / "lib" / "fixtures")
        self.assertIn(str(linked_root), stderr.getvalue())
        self.assertEqual((target / "crew" / "a.json").read_text(), '{"ok": 1}\n')

    def copy_with_root(self, root, target):
        copy_back.copy_back(True, str(self.out), str(target), str(root))

    def test_the_command_line_refuses_a_linked_ancestor_of_the_fixtures(self):
        script, fixtures = self.scratch_checkout()
        dashboard = fixtures.parents[3]
        real = dashboard.with_name("dashboard.real")
        dashboard.rename(real)
        dashboard.symlink_to(real.name)
        before = snapshot(real)
        stage = self.make_stage()
        with open(stage / ".lock", "rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            result = self.run_cli(script, stage / "out", "fixtures")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("link or not a directory", result.stderr)
        self.assertEqual(snapshot(real), before)

    def test_copies_listed_files_and_deletes_unlisted_ones(self):
        self.copy()
        self.assertEqual((self.repo / "crew" / "a.json").read_text(), '{"ok": 1}\n')
        self.assertFalse((self.repo / "crew" / "old.json").exists())
        self.assertEqual((self.repo / "conformance" / "c.json").read_text(), '{"hand": 1}\n')
        self.assertEqual(json.loads((self.repo / "manifest.json").read_text()), {"files": {"crew/a.json": {}}})
        self.assertEqual(stat.S_IMODE((self.repo / "crew" / "a.json").stat().st_mode), 0o666 & ~current_umask())

    def test_new_directories_follow_the_umask(self):
        (self.out / "events").mkdir()
        (self.out / "events" / "e.json").write_text("{}\n")
        self.manifest(self.out, ["crew/a.json", "events/e.json"])
        self.copy()
        self.assertEqual(stat.S_IMODE((self.repo / "events").stat().st_mode), 0o777 & ~current_umask())

    def test_refuses_a_symlinked_directory(self):
        (self.out / "crew" / "a.json").unlink()
        (self.out / "crew").rmdir()
        (self.out / "crew").symlink_to(self.outside)
        self.assert_refused("non-regular entry")

    def test_refuses_a_symlink_hidden_below_an_unreadable_directory(self):
        hidden = self.out / "crew" / "hidden"
        hidden.mkdir()
        (hidden / "link").symlink_to(self.outside)
        hidden.chmod(0o111)
        self.assert_refused("non-regular entry")

    def test_refuses_a_symlinked_file(self):
        (self.out / "crew" / "a.json").unlink()
        (self.out / "crew" / "a.json").symlink_to(self.outside / "a.json")
        self.assert_refused("non-regular entry")

    def test_refuses_an_unlisted_fifo_without_hanging(self):
        os.mkfifo(self.out / "crew" / "pipe")
        self.assert_refused("non-regular entry")

    def test_refuses_a_hard_link(self):
        os.link(self.out / "crew" / "a.json", self.out / "crew" / "b.json")
        self.assert_refused("more than one link")

    def test_refuses_an_oversize_and_a_sparse_file(self):
        with open(self.out / "crew" / "a.json", "r+b") as handle:
            handle.truncate(1 << 40)
        self.assert_refused("larger than")

    def test_refuses_output_beyond_the_total_cap(self):
        names = [f"crew/s{i}.json" for i in range(20)]
        for rel in names:
            with open(self.out / rel, "wb") as handle:
                handle.truncate(4_000_000)
        self.manifest(self.out, names)
        self.assert_refused("in total")

    def test_refuses_too_many_entries(self):
        many = self.out / "crew" / "many"
        many.mkdir()
        for i in range(4100):
            (many / f"f{i}.json").touch()
        self.assert_refused("more than 4096 entries")

    def test_refuses_bad_and_reserved_names(self):
        for rel, message in (
            ("../escape.json", "bad fixture path"),
            ("crew/a\nb.json", "bad fixture path"),
            ("crew/.hidden.json", "bad fixture path"),
            ("crew/evil.mjs", "bad fixture path"),
            ("package.json", "tool configuration"),
            ("crew/tsconfig.json", "tool configuration"),
            ("crew/tsconfig.app.json", "tool configuration"),
            ("conformance/c.json", "refused fixture path"),
            ("generate/x.json", "refused fixture path"),
            ("other/biome.json", "tool configuration"),
            ("other/x.json", "refused fixture path"),
            ("notes.json", "refused fixture path"),
        ):
            with self.subTest(rel=rel):
                self.manifest(self.out, [rel])
                self.assert_refused(message)

    def test_refuses_a_missing_listed_file_cleanly(self):
        self.manifest(self.out, ["crew/a.json", "crew/missing.json"])
        self.assert_refused("output file is missing")

    def test_refuses_a_manifest_that_is_not_json(self):
        (self.out / "manifest.json").write_text("{not json\n")
        self.assert_refused("not valid JSON")

    def test_refuses_a_deeply_nested_manifest_cleanly(self):
        (self.out / "manifest.json").write_text("[" * 200_000 + "]" * 200_000)
        self.assert_refused("nested too deeply")

    def test_refuses_a_listed_name_below_a_regular_file_cleanly(self):
        (self.out / "crew" / "keep.json").write_text("{}\n")
        self.manifest(self.out, ["crew/keep.json/b.json"])
        self.assert_refused("output file is missing")

    def test_checks_every_repository_target_before_writing(self):
        (self.out / "crew" / "b.json").write_text("{}\n")
        self.manifest(self.out, ["crew/a.json", "crew/b.json"])
        (self.repo / "crew" / "b.json").symlink_to(self.outside / "a.json")
        self.assert_refused("not a regular file")

    def test_an_existing_temporary_name_is_refused_and_left_alone(self):
        target = self.repo / "crew" / "a.json"
        squatter = self.repo / "crew" / "a.json.0000000000000000.copy-back.tmp"
        squatter.write_text("someone else's\n")
        original = copy_back.secrets.token_hex
        copy_back.secrets.token_hex = lambda n: "0" * (2 * n)
        try:
            with self.assertRaises(FileExistsError):
                copy_back.write_if_changed(str(target), b"new\n")
        finally:
            copy_back.secrets.token_hex = original
        self.assertEqual(squatter.read_text(), "someone else's\n")
        self.assertEqual(target.read_text(), '{"ok": 0}\n')

    def test_schema_mode_copies_only_the_index_and_digest(self):
        for name in ("index.json", "DIGEST", "common.schema.json"):
            (self.out / name).write_text(f"{name}\n")
        self.copy("schema")
        self.assertEqual((self.repo / "DIGEST").read_text(), "DIGEST\n")
        self.assertEqual((self.repo / "index.json").read_text(), "index.json\n")
        self.assertFalse((self.repo / "common.schema.json").exists())

    def test_schema_mode_refuses_a_symlinked_digest(self):
        (self.out / "index.json").write_text("{}\n")
        (self.out / "DIGEST").symlink_to(self.outside / "DIGEST")
        self.assert_refused("non-regular entry", mode="schema")


class GeneratedModesTest(unittest.TestCase):
    """The validators and types modes: one closed name each in contract/generated/, and the same custody rules."""

    NAMES = ("validators-requests.ts", "validators-responses.ts", "validators-events.ts", "types.ts", "manifest.json")

    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        base = Path(self.scratch.name)
        self.out, self.repo, self.outside = base / "out", base / "generated", base / "outside"
        for directory in (self.out, self.repo, self.outside):
            directory.mkdir()
        # The writer's output holds every generated name, and names no mode lists (evil.ts, ucs2length.ts, validators.ts of an old layout).
        for name in (*self.NAMES, "ucs2length.ts", "evil.ts", "validators.ts"):
            (self.out / name).write_text(f"new {name}\n")
        for name in (*self.NAMES, "ucs2length.ts"):
            (self.repo / name).write_text(f"old {name}\n")
        (self.outside / "x.ts").write_text("stolen\n")

    def tearDown(self):
        for dirpath, dirnames, _ in os.walk(self.scratch.name):
            for name in dirnames:
                path = os.path.join(dirpath, name)
                if not os.path.islink(path):
                    os.chmod(path, 0o700)
        self.scratch.cleanup()

    def copy(self, mode):
        copy_back.copy_back(False, str(self.out), str(self.repo), names=copy_back.GENERATED_FILES[mode])

    def assert_refused(self, message, run):
        repo_before, outside_before = snapshot(self.repo), snapshot(self.outside)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as refusal:
            run()
        self.assertNotEqual(refusal.exception.code, 0, stderr.getvalue())
        self.assertIn(message, stderr.getvalue())
        self.assertEqual(snapshot(self.repo), repo_before)
        self.assertEqual(snapshot(self.outside), outside_before)

    def test_the_closed_names_are_the_writer_files_and_the_manifest(self):
        self.assertEqual(copy_back.GENERATED_FILES, {
            "validators": ("validators-requests.ts", "validators-responses.ts", "validators-events.ts", "manifest.json"),
            "types": ("types.ts", "manifest.json"),
        })

    def test_each_mode_copies_only_its_own_names(self):
        self.copy("validators")
        for name in ("validators-requests.ts", "validators-responses.ts", "validators-events.ts", "manifest.json"):
            self.assertEqual((self.repo / name).read_text(), f"new {name}\n")
        self.assertEqual((self.repo / "types.ts").read_text(), "old types.ts\n")
        self.copy("types")
        self.assertEqual((self.repo / "types.ts").read_text(), "new types.ts\n")
        # a name no mode lists is never written, and one that was not there is never created
        self.assertEqual((self.repo / "ucs2length.ts").read_text(), "old ucs2length.ts\n")
        self.assertFalse((self.repo / "evil.ts").exists())
        self.assertFalse((self.repo / "validators.ts").exists())

    def test_refuses_a_name_that_is_not_listed(self):
        for names in (("ucs2length.ts",), ("evil.ts",), ("../validators.ts",), ("validators.ts",), ("validators-requests.ts", "evil.ts"), ("sub/types.ts",), ("validators.json",), ("Manifest.json",)):
            with self.subTest(names=names):
                self.assert_refused(
                    "refused generated name",
                    lambda names=names: copy_back.copy_back(False, str(self.out), str(self.repo), names=names))

    def test_refuses_a_missing_output_file_cleanly(self):
        (self.out / "validators-responses.ts").unlink()
        self.assert_refused("output file is missing", lambda: self.copy("validators"))

    def test_refuses_a_symlinked_output_file_even_an_unlisted_one(self):
        (self.out / "validators-events.ts").unlink()
        (self.out / "validators-events.ts").symlink_to(self.outside / "x.ts")
        self.assert_refused("non-regular entry", lambda: self.copy("validators"))
        (self.out / "validators-events.ts").unlink()
        (self.out / "validators-events.ts").write_text("new validators-events.ts\n")
        (self.out / "evil.ts").unlink()
        (self.out / "evil.ts").symlink_to(self.outside / "x.ts")
        self.assert_refused("non-regular entry", lambda: self.copy("validators"))

    def test_refuses_a_directory_a_hard_link_and_an_oversize_file(self):
        (self.out / "types.ts").unlink()
        (self.out / "types.ts").mkdir()
        self.assert_refused("not a regular file", lambda: self.copy("types"))
        (self.out / "types.ts").rmdir()
        os.link(self.outside / "x.ts", self.out / "types.ts")
        self.assert_refused("more than one link", lambda: self.copy("types"))
        (self.out / "types.ts").unlink()
        with open(self.out / "types.ts", "wb") as big:
            big.truncate(copy_back.MAX_FILE_BYTES + 1)
        self.assert_refused("larger than", lambda: self.copy("types"))

    def test_refuses_a_target_that_is_a_link_or_not_a_regular_file(self):
        (self.repo / "validators-events.ts").unlink()
        (self.repo / "validators-events.ts").symlink_to(self.outside / "x.ts")
        self.assert_refused("repository target is not a regular file", lambda: self.copy("validators"))
        (self.repo / "validators-events.ts").unlink()
        (self.repo / "validators-events.ts").mkdir()
        self.assert_refused("repository target is not a regular file", lambda: self.copy("validators"))
        self.assertEqual((self.outside / "x.ts").read_text(), "stolen\n")

    def test_refuses_a_target_directory_or_ancestor_that_is_a_link(self):
        root = Path(self.scratch.name) / "root"
        target = root / "apps" / "contract" / "generated"
        shutil.copytree(self.repo, target)
        copy_back.copy_back(False, str(self.out), str(target), str(root), copy_back.GENERATED_FILES["validators"])
        self.assertEqual((target / "validators-events.ts").read_text(), "new validators-events.ts\n")
        for label, link in (("target", target), ("parent", target.parent)):
            with self.subTest(link=label):
                real = link.with_name(link.name + ".real")
                link.rename(real)
                link.symlink_to(real.name)
                try:
                    before = snapshot(real)
                    stderr = io.StringIO()
                    with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
                        copy_back.copy_back(False, str(self.out), str(target), str(root), copy_back.GENERATED_FILES["types"])
                    self.assertIn("link or not a directory", stderr.getvalue())
                    self.assertEqual(snapshot(real), before)
                finally:
                    link.unlink()
                    real.rename(link)

    def scratch_checkout(self):
        """Copy copy_back.py into a scratch checkout, so its derived targets are scratch too."""
        root = Path(self.scratch.name) / "checkout"
        harness = root / "docs" / "prds" / "spikes" / "m" / "ui-contract" / "harness"
        harness.mkdir(parents=True)
        shutil.copy2(SCRIPT, harness / "copy_back.py")
        generated = root / "apps" / "dashboard" / "src" / "lib" / "contract" / "generated"
        shutil.copytree(self.repo, generated)
        return harness / "copy_back.py", generated

    def test_the_command_line_targets_its_own_generated_directory(self):
        script, generated = self.scratch_checkout()
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-c",
             "import sys; sys.path.insert(0, sys.argv[1]); import copy_back; print(copy_back.GENERATED_DIR)", str(script.parent)],
            capture_output=True, text=True, timeout=60, check=True)
        self.assertEqual(result.stdout.splitlines(), [str(generated)])

    def test_the_command_line_copies_its_one_name_from_a_live_stage(self):
        script, generated = self.scratch_checkout()
        stage = Path(self.scratch.name) / "stage.test"
        stage.mkdir()
        shutil.copytree(self.out, stage / "out")
        (stage / ".lock").touch()
        for mode, name in (("validators", "validators-responses.ts"), ("types", "types.ts")):
            with self.subTest(mode=mode), open(stage / ".lock", "rb") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                result = subprocess.run(
                    [sys.executable, "-I", "-B", str(script), mode], cwd=stage / "out",
                    capture_output=True, text=True, timeout=60, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((generated / name).read_text(), f"new {name}\n")
        self.assertEqual((generated / "ucs2length.ts").read_text(), "old ucs2length.ts\n")
        self.assertEqual((generated / "manifest.json").read_text(), "new manifest.json\n")
        self.assertFalse((generated / "evil.ts").exists())
        self.assertFalse((generated / "validators.ts").exists())

    def test_the_command_line_refuses_a_file_name_or_any_other_mode(self):
        script, generated = self.scratch_checkout()
        before = snapshot(generated)
        stage = Path(self.scratch.name) / "stage.test"
        stage.mkdir()
        shutil.copytree(self.out, stage / "out")
        (stage / ".lock").touch()
        for args in (["validators.ts"], ["validators-requests.ts"], ["manifest.json"], ["ucs2length"], ["ucs2length.ts"], ["generated"], ["evil"], ["validators", "types"], ["types", "extra"]):
            with self.subTest(args=args), open(stage / ".lock", "rb") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                result = subprocess.run(
                    [sys.executable, "-I", "-B", str(script), *args], cwd=stage / "out",
                    capture_output=True, text=True, timeout=60, check=False)
            self.assertEqual(result.returncode, 1)
            self.assertIn("usage: copy_back.py fixtures|schema|validators|types", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(snapshot(generated), before)


if __name__ == "__main__":
    unittest.main()
