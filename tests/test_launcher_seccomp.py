"""The launcher's derived seccomp profile and the hardening options on its containers."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

LAUNCHER = Path(__file__).resolve().parents[1] / "oc-sandbox"
DENIED = {"keyctl", "add_key", "request_key"}


def embedded(name):
    source = LAUNCHER.read_text()
    match = re.search(rf"^{name}='(.*?)'$", source, re.MULTILINE | re.DOTALL)
    if match is None:
        raise AssertionError(f"{name} not found in the launcher")
    return match.group(1)


def run_python(program, *args, stdin=None):
    return subprocess.run(
        [sys.executable, "-I", "-c", program, *args],
        input=stdin, capture_output=True, text=True, check=False,
    )


def default_profile():
    return {
        "defaultAction": "SCMP_ACT_ERRNO",
        "defaultErrnoRet": 38,
        "syscalls": [
            {"names": ["read", "keyctl", "write", "add_key"], "action": "SCMP_ACT_ALLOW"},
            {"names": ["request_key"], "action": "SCMP_ACT_ALLOW"},
            {"names": ["keyctl"], "action": "SCMP_ACT_ALLOW", "includes": {"caps": ["CAP_SYS_ADMIN"]}},
            {"names": ["personality"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1},
        ],
    }


class DerivedProfileTests(unittest.TestCase):
    def derive(self, profile):
        with tempfile.TemporaryDirectory() as scratch:
            source = Path(scratch) / "seccomp.json"
            source.write_text(json.dumps(profile))
            return run_python(embedded("SECCOMP_PY"), str(source))

    def test_keyring_calls_leave_every_allow_rule(self):
        result = self.derive(default_profile())
        self.assertEqual(result.returncode, 0, result.stderr)
        derived = json.loads(result.stdout)
        allowed = {
            name for rule in derived["syscalls"] if rule["action"] == "SCMP_ACT_ALLOW" for name in rule["names"]
        }
        self.assertFalse(allowed & DENIED)
        self.assertIn("read", allowed)
        self.assertIn("write", allowed)
        # A rule left with no names is dropped, not kept empty, and other rules are untouched.
        self.assertNotIn([], [rule["names"] for rule in derived["syscalls"]])
        self.assertIn({"names": ["personality"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1}, derived["syscalls"])
        self.assertEqual(derived["defaultAction"], "SCMP_ACT_ERRNO")

    def test_output_is_stable(self):
        first = self.derive(default_profile()).stdout
        self.assertEqual(first, self.derive(default_profile()).stdout)

    def test_unexpected_layouts_are_refused(self):
        allowing = dict(default_profile(), defaultAction="SCMP_ACT_ALLOW")
        for profile in (allowing, {"defaultAction": "SCMP_ACT_ERRNO"},
                        dict(default_profile(), syscalls=[{"names": "keyctl", "action": "SCMP_ACT_ALLOW"}]),
                        dict(default_profile(), syscalls=[{"names": [7], "action": "SCMP_ACT_ALLOW"}])):
            with self.subTest(profile=profile):
                result = self.derive(profile)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")


class ProfileCheckTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.body = b'{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[]}'
        self.digest = hashlib.sha256(self.body).hexdigest()
        self.path = self.root / "seccomp.json"
        self.path.write_bytes(self.body)
        self.path.chmod(0o644)

    def check(self, path=None, digest=None):
        return run_python(embedded("SECCOMP_CHECK_PY"), str(path or self.path), digest or self.digest)

    def test_the_written_profile_passes(self):
        self.assertEqual(self.check().returncode, 0)

    def test_changed_contents_are_refused(self):
        self.path.write_bytes(self.body + b" ")
        self.assertNotEqual(self.check().returncode, 0)

    def test_a_symlink_is_refused(self):
        link = self.root / "link.json"
        link.symlink_to(self.path)
        self.assertNotEqual(self.check(link).returncode, 0)

    def test_a_second_hard_link_is_refused(self):
        os.link(self.path, self.root / "other.json")
        self.assertNotEqual(self.check().returncode, 0)

    def test_a_group_writable_file_is_refused(self):
        self.path.chmod(0o664)
        self.assertNotEqual(self.check().returncode, 0)


class LauncherOptionTests(unittest.TestCase):
    """Each container that runs agent code, sandbox tools or the browser carries both options."""

    def setUp(self):
        self.source = LAUNCHER.read_text()

    def block(self, start):
        index = self.source.index(start)
        end = self.source.find("\n\n", index)
        return self.source[index:end if end >= 0 else len(self.source)]

    def test_agent_tree_safe_and_browser_runs_use_the_profile_and_no_core_dumps(self):
        for start in ('agent_id=$(pm create -it', "tree_run() {", "safe_run() {", "# >>>chromium-run"):
            with self.subTest(start=start):
                text = self.block(start)
                self.assertIn('--security-opt "seccomp=$SECCOMP"', text)
                self.assertIn("--ulimit core=0", text)

    def test_helpers_derive_the_profile_before_running(self):
        for start in ("tree_run() {", "safe_run() {"):
            with self.subTest(start=start):
                self.assertIn("ensure_seccomp || return 1", self.block(start))
        for line in ('ensure_seccomp || die "refusing to start the agent without the sandbox seccomp profile"\n'
                     'agent_id=$(pm create -it',
                     'ensure_seccomp || die "refusing to start Chromium without the sandbox seccomp profile"\n'
                     '# recreate the container only if'):
            with self.subTest(line=line):
                self.assertIn(line, self.source)

    def test_postgres_and_docker_in_docker_keep_no_core_dumps(self):
        for start in ('pm run -d --name "$PGC"', 'pm run -d "${pull[@]}" --name "$DINDC"'):
            with self.subTest(start=start):
                self.assertIn("--ulimit core=0", self.block(start))


if __name__ == "__main__":
    unittest.main()
