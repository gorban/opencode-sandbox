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
    # A FIFO with no writer must fail at once; the timeout turns a hang into a test failure.
    return subprocess.run(
        [sys.executable, "-I", "-c", program, *args],
        input=stdin, capture_output=True, text=True, check=False, timeout=20,
    )


def default_profile():
    return {
        "defaultAction": "SCMP_ACT_ERRNO",
        "defaultErrnoRet": 38,
        "syscalls": [
            {"names": ["read", "keyctl", "write", "add_key"], "action": "SCMP_ACT_ALLOW"},
            {"names": ["request_key"], "action": "SCMP_ACT_ALLOW"},
            {"names": ["keyctl"], "action": "SCMP_ACT_ALLOW", "includes": {"caps": ["CAP_SYS_ADMIN"]}},
            {"names": ["keyctl", "request_key"], "action": "SCMP_ACT_LOG"},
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
        *rules, refusal = derived["syscalls"]
        named = {name for rule in rules for name in rule["names"]}
        # No rule but the final refusal names a keyring call, whatever its action (ALLOW, LOG, ...).
        self.assertFalse(named & DENIED)
        self.assertEqual(refusal, {"names": sorted(DENIED), "action": "SCMP_ACT_ERRNO", "errnoRet": 38})
        allowed = {name for rule in rules if rule["action"] == "SCMP_ACT_ALLOW" for name in rule["names"]}
        self.assertIn("read", allowed)
        self.assertIn("write", allowed)
        # A rule left with no names is dropped, not kept empty, and other rules are untouched.
        self.assertNotIn([], [rule["names"] for rule in derived["syscalls"]])
        self.assertIn({"names": ["personality"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1}, derived["syscalls"])
        self.assertEqual(derived["defaultAction"], "SCMP_ACT_ERRNO")

    def test_a_fifo_default_profile_is_refused_without_waiting(self):
        with tempfile.TemporaryDirectory() as scratch:
            source = Path(scratch) / "seccomp.json"
            os.mkfifo(source)
            result = run_python(embedded("SECCOMP_PY"), str(source))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_a_fifo_default_profile_with_valid_contents_is_refused(self):
        # A writer holds the FIFO open with a whole valid profile buffered, so the read succeeds;
        # only the regular-file check refuses it.
        with tempfile.TemporaryDirectory() as scratch:
            source = Path(scratch) / "seccomp.json"
            os.mkfifo(source)
            writer = os.open(source, os.O_RDWR | os.O_NONBLOCK)
            try:
                os.write(writer, json.dumps(default_profile()).encode())
                result = run_python(embedded("SECCOMP_PY"), str(source))
            finally:
                os.close(writer)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_output_is_stable(self):
        first = self.derive(default_profile()).stdout
        self.assertEqual(first, self.derive(default_profile()).stdout)

    def test_unexpected_layouts_are_refused(self):
        allowing = dict(default_profile(), defaultAction="SCMP_ACT_ALLOW")
        for profile in (allowing, {"defaultAction": "SCMP_ACT_ERRNO"},
                        dict(default_profile(), syscalls=[{"names": "keyctl", "action": "SCMP_ACT_ALLOW"}]),
                        dict(default_profile(), syscalls=[{"names": [7], "action": "SCMP_ACT_ALLOW"}]),
                        # Podman reads keys without regard to case; Python does not, so any
                        # spelling it would not recognise is refused instead of passed through.
                        dict(default_profile(), syscalls=[{"names": ["keyctl"], "Action": "SCMP_ACT_ALLOW"}]),
                        dict(default_profile(), Syscalls=[]),
                        dict(default_profile(), listenerPath="/run/notify")):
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

    def test_a_fifo_is_refused_without_waiting(self):
        self.path.unlink()
        os.mkfifo(self.path)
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
        for start in ('agent_id=$(pm create -it', "tree_run() {", "safe_run() {", "# >>>chromium-run",
                      '  current=$(pm run --rm --network=none', "  pm run --rm --entrypoint sh --cap-drop=ALL"):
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

    def test_postgres_and_docker_in_docker_use_the_profile_and_no_core_dumps(self):
        for start in ('pm run -d --name "$PGC"', 'pm run -d "${pull[@]}" --name "$DINDC"'):
            with self.subTest(start=start):
                text = self.block(start)
                self.assertIn('--security-opt "seccomp=$SECCOMP"', text)
                self.assertIn("--ulimit core=0", text)

    def test_reuse_labels_name_the_current_profile_and_core_limit(self):
        # Derived before the label, so a reused sidecar matches only the profile it was started with.
        self.assertIn('  ensure_seccomp || return 1\n  want_cfg="v3:scram:$sig:$PG_IMAGE:$HARDENING"\n', self.source)
        self.assertIn('  ensure_seccomp || return 1\n  want="v2:$DIND_IMG:$HARDENING"\n', self.source)
        self.assertIn('HARDENING="seccomp-${digest:0:32}-core0"', self.source)

    def test_chromium_config_hash_includes_the_profile_and_core_limit(self):
        line = next(line for line in self.source.splitlines() if line.startswith("cfg=$( { sed -n '/^# >>>chromium-run"))
        self.assertIn('"$HARDENING"', line)
        guard = self.source.index('ensure_seccomp || die "refusing to start Chromium')
        self.assertLess(guard, self.source.index(line))


class DockerInDockerReuseTests(unittest.TestCase):
    """A running sidecar started under another profile or core limit is recreated, not reused."""

    def run_ensure_dind(self, label):
        source = LAUNCHER.read_text()
        match = re.search(r"^ensure_dind\(\) \{.*?^\}$", source, re.MULTILINE | re.DOTALL)
        with tempfile.TemporaryDirectory() as scratch:
            log = Path(scratch) / "pm.log"
            script = f"""set -euo pipefail
pm() {{ printf '%s\\n' "$*" >> {log}
  case "$1 ${{2:-}}" in
    "container inspect") printf '%s\\n' "$FAKE_LABEL" ;;
  esac; }}
ensure_seccomp() {{ SECCOMP=/stub.json HARDENING=seccomp-0123456789abcdef0123456789abcdef-core0; }}
cstate() {{ echo running; }}
ensure_volume() {{ :; }}
log() {{ :; }}
sleep() {{ :; }}
REBUILD=0 ILABEL=default DINDC=oc-dind DIND_IMG=img POD=oc DINDVOL=v DINDRUN=r SB=/sb DIND_MEM=1g
{match.group(0)}
ensure_dind
"""
            result = subprocess.run(["/usr/bin/bash", "-c", script], capture_output=True, text=True, check=False,
                                    env={"PATH": os.environ["PATH"], "FAKE_LABEL": label})
            return result, log.read_text() if log.exists() else ""

    def test_a_sidecar_from_another_profile_is_recreated(self):
        for label in ("v2:img", "v2:img:seccomp-ffffffffffffffffffffffffffffffff-core0"):
            with self.subTest(label=label):
                result, calls = self.run_ensure_dind(label)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("rm -f oc-dind", calls)
                self.assertIn("--label oc.dind=v2:img:seccomp-0123456789abcdef0123456789abcdef-core0", calls)

    def run_attachable(self, state, label):
        source = LAUNCHER.read_text()
        match = re.search(r"^dind_attachable\(\) \{.*?^\}$", source, re.MULTILINE | re.DOTALL)
        script = f"""set -euo pipefail
pm() {{ printf '%s\\n' "$FAKE_LABEL"; }}
ensure_seccomp() {{ SECCOMP=/stub.json HARDENING=seccomp-0123456789abcdef0123456789abcdef-core0; }}
cstate() {{ echo "$FAKE_STATE"; }}
die() {{ echo "$*" >&2; exit 2; }}
ILABEL=default DINDC=oc-dind DIND_IMG=img
{match.group(0)}
if dind_attachable; then echo attach; else echo none; fi
"""
        return subprocess.run(["/usr/bin/bash", "-c", script], capture_output=True, text=True, check=False,
                              env={"PATH": os.environ["PATH"], "FAKE_LABEL": label, "FAKE_STATE": state})

    def test_a_plain_relaunch_refuses_a_sidecar_from_another_profile(self):
        for label in ("v2:img", "v2:img:seccomp-ffffffffffffffffffffffffffffffff-core0"):
            with self.subTest(label=label):
                result = self.run_attachable("running", label)
                self.assertEqual(result.returncode, 2)
                self.assertIn("rerun with -D to recreate it", result.stderr)

    def test_a_plain_relaunch_attaches_only_a_current_sidecar(self):
        current = "v2:img:seccomp-0123456789abcdef0123456789abcdef-core0"
        self.assertEqual(self.run_attachable("running", current).stdout.strip(), "attach")
        self.assertEqual(self.run_attachable("none", current).stdout.strip(), "none")

    def test_both_launch_paths_attach_through_the_check(self):
        source = LAUNCHER.read_text()
        self.assertNotIn('if [[ $(cstate "$DINDC") != none ]]; then', source)
        self.assertEqual(source.count("if dind_attachable; then"), 2)

    def test_a_sidecar_from_the_current_profile_is_reused(self):
        result, calls = self.run_ensure_dind("v2:img:seccomp-0123456789abcdef0123456789abcdef-core0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("rm -f", calls)
        self.assertNotIn("run -d", calls)


class RunningAgentReuseTests(unittest.TestCase):
    """A running agent is reused (setup "up to date", or -x) only under the current profile and core limit."""

    CURRENT = "seccomp-0123456789abcdef0123456789abcdef-core0"

    PROFILE = "/state/seccomp-0123456789abcdef0123456789abcdef.json"
    OPTIONS = ["no-new-privileges", "label=level:s0:c1,c2", f"seccomp={PROFILE}"]
    LIMITS = [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": 0}, {"Name": "RLIMIT_NOFILE", "Soft": 1, "Hard": 2}]

    def run_check(self, label, options=None, limits=None, raw=None):
        source = LAUNCHER.read_text()
        match = re.search(r"^running_agent_current\(\) \{.*?^\}$", source, re.MULTILINE | re.DOTALL)
        output = raw if raw is not None else "\n".join(
            (label, json.dumps(self.OPTIONS if options is None else options),
             json.dumps(self.LIMITS if limits is None else limits)))
        script = f"""set -euo pipefail
pm() {{ printf '%s\\n' "$FAKE_OUTPUT"; }}
ensure_seccomp() {{ SECCOMP={self.PROFILE} HARDENING={self.CURRENT}; }}
die() {{ echo "$*" >&2; exit 2; }}
ILABEL=default AGENT=oc-agent INST=
RUNNING_AGENT_PY='{embedded("RUNNING_AGENT_PY")}'
{match.group(0)}
running_agent_current
echo reused
"""
        return subprocess.run(["/usr/bin/bash", "-c", script], capture_output=True, text=True, check=False,
                              env={"PATH": os.environ["PATH"], "FAKE_OUTPUT": output})

    def assert_refused(self, result, message="another seccomp profile or core limit; exit it"):
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn(message, result.stderr)
        self.assertNotIn("reused", result.stdout)

    def test_an_agent_from_another_profile_or_before_the_label_is_refused(self):
        # A managed provider agent is no exception: the broker creates it with the label.
        for label in ("", "<no value>", "seccomp-ffffffffffffffffffffffffffffffff-core0", f"{self.CURRENT}|openai"):
            with self.subTest(label=label):
                self.assert_refused(self.run_check(label))

    def test_the_applied_options_and_core_limit_must_match(self):
        profile = f"seccomp={self.PROFILE}"
        for options in (
            ["no-new-privileges", "label=level:s0:c1,c2"],
            ["no-new-privileges", "label=level:s0:c1,c2", "seccomp=/elsewhere/seccomp.json"],
            ["no-new-privileges", "label=level:s0:c1,c2", profile, "seccomp=unconfined"],
            ["no-new-privileges", "label=disable", profile],
            ["no-new-privileges", "label=level:s0:c1,c2", "label=level:s0:c3,c4", profile],
            ["label=level:s0:c1,c2", profile],
            None,
        ):
            with self.subTest(options=options):
                self.assert_refused(self.run_check(self.CURRENT, options=options if options is not None else None,
                                                   raw=None if options is not None else f"{self.CURRENT}\nnull\n[]"))
        for limits in ([], [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": -1}],
                       [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": 0}, {"Name": "RLIMIT_CORE", "Soft": 4, "Hard": 4}]):
            with self.subTest(limits=limits):
                self.assert_refused(self.run_check(self.CURRENT, limits=limits))

    def test_unreadable_inspect_output_is_refused(self):
        for raw in ("", self.CURRENT, f"{self.CURRENT}\n[]"):
            with self.subTest(raw=raw):
                self.assert_refused(self.run_check(self.CURRENT, raw=raw), "could not inspect the running agent")

    def test_no_label_other_than_the_hardening_label_is_read(self):
        body = re.search(r"^running_agent_current\(\) \{.*?^\}$", LAUNCHER.read_text(), re.MULTILINE | re.DOTALL)
        self.assertNotIn("oc.provider", body.group(0))

    def test_only_the_exact_stored_spelling_is_accepted(self):
        # No link is followed at check time: a leaf or parent link, another spelling of the same
        # file, a relative value and "unconfined" are all refused, wherever the launcher runs.
        with tempfile.TemporaryDirectory() as scratch:
            real = Path(scratch) / "var-home" / "state"
            real.mkdir(parents=True)
            (real / "seccomp-p.json").write_text("{}")
            (Path(scratch) / "home").symlink_to(real.parent)
            (Path(scratch) / "leaf.json").symlink_to(real / "seccomp-p.json")
            (Path(scratch) / "unconfined").symlink_to(real / "seccomp-p.json")
            profile = str(real / "seccomp-p.json")
            for applied, accepted in ((profile, True),
                                      (str(Path(scratch) / "home" / "state" / "seccomp-p.json"), False),
                                      (str(Path(scratch) / "leaf.json"), False), ("unconfined", False),
                                      ("var-home/state/seccomp-p.json", False), (profile + "/", False)):
                with self.subTest(applied=applied):
                    output = "\n".join((self.CURRENT, json.dumps(["no-new-privileges", f"seccomp={applied}"]),
                                         json.dumps(self.LIMITS)))
                    result = subprocess.run(
                        [sys.executable, "-I", "-c", embedded("RUNNING_AGENT_PY"), *output.split("\n"),
                         self.CURRENT, profile], capture_output=True, check=False, cwd=scratch)
                    self.assertEqual(result.returncode == 0, accepted, result.stderr)

    def test_an_agent_from_the_current_profile_is_reused(self):
        for options in (self.OPTIONS, ["no-new-privileges", f"seccomp={self.PROFILE}"]):
            with self.subTest(options=options):
                result = self.run_check(self.CURRENT, options=options)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), "reused")

    def test_the_agent_carries_the_label_and_both_reuse_paths_check_it(self):
        source = LAUNCHER.read_text()
        create = source[source.index("agent_id=$(pm create -it"):]
        self.assertIn('--label "oc.hardening=$HARDENING"', create[:create.index("\n")+200])
        self.assertIn('if [[ $(cstate "$AGENT") == running ]]; then\n  running_agent_current\n'
                      '  log "OpenCode is already running', source)
        exec_path = source[source.index("if (( EXEC )); then"):]
        exec_path = exec_path[:exec_path.index("\nfi\n")]
        self.assertLess(exec_path.index("running_agent_current"), exec_path.index("podman exec -it"))
        # A launch checks a running agent before it recreates or starts the pod or any sidecar.
        early = ("if (( !NOLAUNCH && !MANAGED_MODE )) && [[ $(cstate \"$AGENT\") == running ]]; "
                 "then running_agent_current; fi")
        self.assertIn(early, source)
        for later in ('log "Recreating pod', 'log "Starting Chromium"', "if (( PG )); then\n  ensure_postgres",
                      "if (( DIND )); then ensure_dind; fi"):
            with self.subTest(later=later):
                self.assertLess(source.index(early), source.index(later))
        # Defined before the -x path runs at the top level.
        self.assertLess(source.index("running_agent_current() {"), source.index("if (( EXEC )); then"))


class EnsureSeccompTests(unittest.TestCase):
    """ensure_seccomp checks the stored profile on every call and replaces a changed one."""

    def run_twice(self, between):
        source = LAUNCHER.read_text()
        start = source.index('SECCOMP="" SECCOMP_DIGEST=""')
        ensure = source[start:source.index("\n}\n", start) + 3]
        programs = "\n".join(
            "{}='{}'".format(name, embedded(name)) for name in ("SECCOMP_PY", "SECCOMP_CHECK_PY", "SECCOMP_WRITE_PY")
        )
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "state").mkdir(mode=0o700)
            (root / "default.json").write_text(json.dumps(default_profile()))
            script = f"""set -euo pipefail
STATE={root}/state
pm() {{ printf '%s\\n' {root}/default.json; }}
host_python() {{ {sys.executable} -I "$@"; }}
{programs}
{ensure}
ensure_seccomp
first=$(cat "$SECCOMP")
{between}
ensure_seccomp
[[ $(cat "$SECCOMP") == "$first" ]] && [[ -f $SECCOMP && ! -L $SECCOMP ]] && echo restored
"""
            return subprocess.run(["/usr/bin/bash", "-c", script], capture_output=True, text=True, check=False,
                                  timeout=60)

    def test_the_profile_is_named_through_the_resolved_state_directory(self):
        source = LAUNCHER.read_text()
        start = source.index('SECCOMP="" SECCOMP_DIGEST=""')
        ensure = source[start:source.index("\n}\n", start) + 3]
        programs = "\n".join(
            "{}='{}'".format(name, embedded(name)) for name in ("SECCOMP_PY", "SECCOMP_CHECK_PY", "SECCOMP_WRITE_PY")
        )
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "real-state").mkdir(mode=0o700)
            (root / "state").symlink_to(root / "real-state")
            (root / "default.json").write_text(json.dumps(default_profile()))
            script = f"""set -euo pipefail
STATE={root}/state
pm() {{ printf '%s\\n' {root}/default.json; }}
host_python() {{ {sys.executable} -I "$@"; }}
{programs}
{ensure}
ensure_seccomp
printf '%s\\n' "$SECCOMP"
"""
            result = subprocess.run(["/usr/bin/bash", "-c", script], capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(os.path.dirname(result.stdout.strip()), str((root / "real-state").resolve()))

    def test_a_changed_profile_is_replaced_before_the_next_start(self):
        for between in ('printf "{}" > "$SECCOMP"', 'rm -f "$SECCOMP"', 'rm -f "$SECCOMP"; mkfifo "$SECCOMP"',
                        'rm -f "$SECCOMP"; ln -s /dev/null "$SECCOMP"',
                        'cp "$SECCOMP" "$SECCOMP.copy"; rm -f "$SECCOMP"; ln "$SECCOMP.copy" "$SECCOMP"'):
            with self.subTest(between=between):
                result = self.run_twice(between)
                self.assertEqual(result.stdout.strip(), "restored", result.stderr)


if __name__ == "__main__":
    unittest.main()


class ManagedSessionHardeningTests(unittest.TestCase):
    """The provider broker's agent and relays carry the same profile, core limit and label."""

    def setUp(self):
        sys.path.insert(0, str(LAUNCHER.parent))
        self.addCleanup(sys.path.remove, str(LAUNCHER.parent))
        sys.path.insert(0, str(LAUNCHER.parent / "tests"))
        self.addCleanup(sys.path.remove, str(LAUNCHER.parent / "tests"))
        from oc_openai import session_broker
        from fixtures.seccomp_profile import hardening_spec
        self.broker = session_broker
        self.hardening = hardening_spec()
        self.spec = {
            "instance": "default", "pod": "oc", "agent": "oc-agent", "relay": "oc-openai-relay",
            "relay_image": "a" * 64, "agent_image": "b" * 64, "agent_mem": "4g", "level": "s0:c10,c20",
            "sandbox": "/home/user/opencode-sandbox", "cwd": "construct", "home_vol": "oc-openai-home",
            "chromium": "oc-chromium", "postgres": "", "pg_secret": "", "dind": "", "dind_run": "",
            **self.hardening,
        }

    def test_the_launch_spec_requires_a_consistent_profile(self):
        self.assertEqual(self.broker._validate_spec(self.spec)["seccomp"], self.hardening["seccomp"])
        digest = self.hardening["seccomp_digest"]
        other = "f" * 64
        directory = os.path.dirname(self.hardening["seccomp"])
        for changes in ({"seccomp": None}, {"seccomp_digest": None}, {"hardening": None},
                        {"seccomp_digest": other},
                        {"hardening": f"seccomp-{other[:32]}-core0"},
                        {"hardening": f"seccomp-{digest[:32]}-core1"},
                        {"seccomp": f"relative/seccomp-{digest[:32]}.json"},
                        {"seccomp": f"{directory}/../x/seccomp-{digest[:32]}.json"},
                        {"seccomp": f"{directory}/seccomp-{other[:32]}.json"},
                        {"seccomp": f"{directory}/profile.json"}):
            with self.subTest(changes=changes):
                spec = {**self.spec, **changes}
                spec = {key: value for key, value in spec.items() if value is not None}
                with self.assertRaises(ValueError):
                    self.broker._validate_spec(spec)

    def test_agent_and_relay_arguments_carry_the_hardening(self):
        expected = ["--security-opt", f"seccomp={self.hardening['seccomp']}", "--ulimit", "core=0",
                    "--label", f"oc.hardening={self.hardening['hardening']}"]
        agent = self.broker._build_agent_args(self.spec, Path("/config.json"))
        self.assertTrue(any(agent[i:i + 6] == expected for i in range(len(agent))))
        job = type("Job", (), {"source_dir": Path("/s"), "provider_socket": Path("/p/provider.sock"),
                               "grant": Path("/g"), "proof_file": Path("/q/relay"), "incarnation": "inc",
                               "generation": 1, "lease": type("L", (), {"deadline_ns": 1})()})()
        for slot in (None, 0):
            with self.subTest(slot=slot):
                relay = self.broker._build_relay_args(self.spec, job, slot_index=slot, port=8401, provider_label="p")
                self.assertTrue(any(relay[i:i + 6] == expected for i in range(len(relay))))

    def test_create_refuses_missing_hardening_or_a_changed_profile(self):
        args = ["create", *self.broker._hardening_args(self.spec), "image"]
        self.assertEqual(self.broker._prepared_create_args(args, self.spec), (args, None))
        with self.assertRaisesRegex(RuntimeError, "lack the sandbox hardening"):
            self.broker._prepared_create_args(["create", "image"], self.spec)
        with tempfile.TemporaryDirectory() as scratch:
            name = os.path.basename(self.spec["seccomp"])
            path = Path(scratch) / name
            for damage in ("changed", "missing", "symlink", "fifo", "group-writable", "hard-link", "directory"):
                with self.subTest(damage=damage):
                    for leftover in Path(scratch).iterdir():
                        leftover.rmdir() if leftover.is_dir() and not leftover.is_symlink() else leftover.unlink()
                    if damage == "changed":
                        path.write_bytes(b"{}")
                    elif damage == "symlink":
                        path.symlink_to(self.spec["seccomp"])
                    elif damage == "fifo":
                        os.mkfifo(path)
                    elif damage == "directory":
                        path.mkdir()
                    elif damage != "missing":
                        path.write_bytes(Path(self.spec["seccomp"]).read_bytes())
                        path.chmod(0o664 if damage == "group-writable" else 0o644)
                        if damage == "hard-link":
                            os.link(path, Path(scratch) / "second")
                    spec = {**self.spec, "seccomp": str(path)}
                    before = len(os.listdir("/proc/self/fd"))
                    with self.assertRaisesRegex(RuntimeError, "seccomp profile"):
                        self.broker._prepared_create_args(["create", *self.broker._hardening_args(spec)], spec)
                    self.assertEqual(len(os.listdir("/proc/self/fd")), before, "descriptor leaked")

    def test_the_created_agent_must_report_the_applied_hardening(self):
        good = {"HostConfig": {"SecurityOpt": ["no-new-privileges", f"label=level:{self.spec['level']}",
                                               f"seccomp={self.spec['seccomp']}"],
                               "Ulimits": [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": 0}]},
                "Config": {"Labels": {"oc.hardening": self.spec["hardening"]}}}
        from unittest.mock import patch
        with patch.object(self.broker, "inspected", return_value=good):
            self.broker._verify_agent_hardening("c" * 64, self.spec)
        bad = (
            {**good, "HostConfig": {**good["HostConfig"], "SecurityOpt": ["no-new-privileges"]}},
            {**good, "HostConfig": {**good["HostConfig"], "SecurityOpt": ["no-new-privileges", "seccomp=unconfined"]}},
            {**good, "HostConfig": {**good["HostConfig"], "SecurityOpt": [
                *good["HostConfig"]["SecurityOpt"], "seccomp=unconfined"]}},
            {**good, "HostConfig": {**good["HostConfig"], "SecurityOpt": [
                "label=disable", f"seccomp={self.spec['seccomp']}", "no-new-privileges"]}},
            {**good, "HostConfig": {**good["HostConfig"], "SecurityOpt": [
                f"label=level:{self.spec['level']}", f"seccomp={self.spec['seccomp']}"]}},
            {**good, "HostConfig": {**good["HostConfig"], "SecurityOpt": [
                *good["HostConfig"]["SecurityOpt"], "no-new-privileges"]}},
            {**good, "HostConfig": {**good["HostConfig"], "Ulimits": []}},
            {**good, "HostConfig": {**good["HostConfig"], "Ulimits": [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": -1}]}},
            {**good, "Config": {"Labels": {}}},
            {},
        )
        for details in bad:
            with self.subTest(details=details), patch.object(self.broker, "inspected", return_value=details):
                with self.assertRaisesRegex(RuntimeError, "hardening verification"):
                    self.broker._verify_agent_hardening("c" * 64, self.spec)

    def test_the_launcher_hands_the_checked_profile_to_the_broker(self):
        source = LAUNCHER.read_text()
        block = source[source.index('  ensure_seccomp || die "refusing to start the provider session'):]
        block = block[:block.index("printf '%s\\n' \"$session_spec\"")]
        self.assertIn('"provider_filter", "cli_ui_mode", "seccomp", "seccomp_digest", "hardening")', block)
        self.assertIn('"$PROVIDER" "$CLI_UI_MODE" "$SECCOMP" "$SECCOMP_DIGEST" "$HARDENING")', block)

    def test_credential_processes_disable_core_dumps(self):
        for relative in ("oc-openai-session.py", "oc_openai/session_relay.py"):
            with self.subTest(source=relative):
                source = (LAUNCHER.parent / relative).read_text()
                function = re.search(r"^def _disable_core_dumps\(\) -> None:.*?(?=^\S)", source,
                                     re.MULTILINE | re.DOTALL).group(0)
                program = function + (
                    "\n_disable_core_dumps()\nimport ctypes, resource\n"
                    "print(ctypes.CDLL(None).prctl(3, 0, 0, 0, 0), resource.getrlimit(resource.RLIMIT_CORE))\n")
                result = run_python(program)
                self.assertEqual(result.stdout.strip(), "0 (0, 0)", result.stderr)
        session = (LAUNCHER.parent / "oc-openai-session.py").read_text()
        self.assertIn("    try:\n        _disable_core_dumps()\n        parent = _admission_parent()", session)
        relay = (LAUNCHER.parent / "oc_openai/session_relay.py").read_text()
        main = relay[relay.index('if __name__ == "__main__":'):]
        self.assertLess(main.index("_disable_core_dumps()"), main.index("relay.PROOF.open"))

    def test_the_session_agent_and_relays_are_checked_after_creation(self):
        import inspect
        start = inspect.getsource(self.broker._start_session_agent)
        self.assertLess(start.index("coordinator.record_container(agent_id)"),
                        start.index("_verify_agent_hardening(agent_id, spec)"))
        details = {"HostConfig": {"ReadonlyRootfs": True, "Privileged": False, "IpcMode": "private",
                                  "PidMode": "private", "CgroupMode": "private",
                                  "SecurityOpt": ["no-new-privileges", f"seccomp={self.spec['seccomp']}"],
                                  "Ulimits": [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": 0}]},
                   "Config": {"User": "0:0"}, "EffectiveCaps": []}
        flags = self.broker._verify_relay_host_flags
        self.assertTrue(flags(details, "s0:c1,c2", require_effective_caps=True, seccomp=self.spec["seccomp"]))
        for ulimits in ([], [{"Name": "RLIMIT_CORE", "Soft": 4096, "Hard": 4096}], None):
            with self.subTest(ulimits=ulimits):
                changed = {**details, "HostConfig": {**details["HostConfig"], "Ulimits": ulimits}}
                self.assertFalse(flags(changed, "s0:c1,c2", require_effective_caps=True, seccomp=self.spec["seccomp"]))
