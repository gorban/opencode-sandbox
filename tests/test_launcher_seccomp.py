"""The launcher's derived seccomp profile and the hardening options on its containers."""

import hashlib
import json
import os
from pathlib import Path
import pty
import re
import secrets
import select
import subprocess
import sys
import tempfile
import time
import unittest

from tests.fixtures.seccomp_profile import guard_real_accounts

setUpModule = guard_real_accounts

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
                      '  current=$(pm run --rm --network=none', "  pm run --rm --entrypoint sh --cap-drop=ALL",
                      "inspect_pg_volume_state() {"):
            with self.subTest(start=start):
                text = self.block(start)
                self.assertIn('--security-opt "seccomp=$SECCOMP"', text)
                self.assertIn("--ulimit core=0", text)

    def test_only_the_three_sidecars_keep_a_log(self):
        # Every start, wherever it is written: a new one must keep no log, or be named here with a reason.
        # Podman copies what a container prints to the system journal. The sidecars keep theirs, because a
        # failed start shows their last lines.
        sidecars = {'--name "$PGC"': "Postgres", '--name "$DINDC"': "docker-in-docker", '--name "$CHROME"': "Chromium"}
        lines = [line for line in self.source.replace("\\\n", " ").splitlines() if not line.lstrip().startswith("#")]
        starts = [line for line in lines if re.search(r"\b(?:pm|pm_pod|podman)\s+(?:container\s+)?(?:run|create)\s", line)]
        self.assertGreaterEqual(len(starts), 9)
        logging = [line for line in starts if not re.search(r"\s--log-driver=none\s", line)]
        self.assertEqual([[name for option, name in sidecars.items() if option in line] for line in logging],
                         [["Postgres"], ["docker-in-docker"], ["Chromium"]], logging)

    def test_pg_volume_inspector_stays_confined_and_read_only(self):
        text = self.block("inspect_pg_volume_state() {")
        self.assertIn("--network=none", text)
        self.assertIn("--read-only", text)
        self.assertIn("--cap-drop=ALL --cap-add=DAC_READ_SEARCH", text)
        self.assertIn("--security-opt=no-new-privileges", text)
        self.assertIn('--security-opt "label=level:$inspect_level"', text)
        self.assertIn("--pull=never", text)
        self.assertIn('-v "$PGVOL":/vol:ro', text)
        self.assertNotIn("label=disable", text)
        self.assertNotIn(":Z", text)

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
        for start in ('pm_pod run -d --name "$PGC"', 'pm_pod run -d "${pull[@]}" --name "$DINDC"'):
            with self.subTest(start=start):
                text = self.block(start)
                self.assertIn('--security-opt "seccomp=$SECCOMP"', text)
                self.assertIn("--ulimit core=0", text)

    def test_reuse_labels_name_the_current_profile_and_core_limit(self):
        # Derived before inspection and before the label, so a reused sidecar matches only the current profile.
        pf_fn = self.source[self.source.index("preflight_postgres_compat() {"):self.source.index("\nensure_postgres() {")]
        pg_fn = self.source[self.source.index("ensure_postgres() {"):self.source.index("\nurlenc() {")]
        self.assertIn('  ensure_seccomp || return 1\n', pf_fn)
        self.assertLess(pf_fn.index("ensure_seccomp || return 1"), pf_fn.index("verify_pg_volume_compat"))
        self.assertIn('  ensure_seccomp || return 1\n  want_cfg="v4:scram:$sig:$PG_IMAGE:$pg_major:$pg_mount:$HARDENING"\n', pg_fn)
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
pm_pod() {{ pm "$@"; }}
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

    def run_check(self, label, options=None, limits=None, raw=None, provider=""):
        source = LAUNCHER.read_text()
        match = re.search(r"^running_agent_current\(\) \{.*?^\}$", source, re.MULTILINE | re.DOTALL)
        body = match.group(0)
        py_setup = f"RUNNING_AGENT_PY='{embedded('RUNNING_AGENT_PY')}'\n" if "RUNNING_AGENT_PY" in body else ""
        output = raw if raw is not None else "\n".join(
            (label, json.dumps(self.OPTIONS if options is None else options),
             json.dumps(self.LIMITS if limits is None else limits)))
        script = f"""set -euo pipefail
pm() {{
  if [[ -n ${{FAKE_RAW_SET:-}} ]]; then
    printf '%s\\n' "$FAKE_OUTPUT"
  elif [[ "$*" == *oc.provider* ]]; then
    printf '%s|%s\\n' "$FAKE_LABEL" "$FAKE_PROVIDER"
  else
    printf '%s\\n' "$FAKE_OUTPUT"
  fi
}}
ensure_seccomp() {{ SECCOMP={self.PROFILE} HARDENING={self.CURRENT}; }}
die() {{ echo "$*" >&2; exit 2; }}
ILABEL=default AGENT=oc-agent INST=
{py_setup}{body}
running_agent_current
echo reused
"""
        env = {"PATH": os.environ["PATH"], "FAKE_OUTPUT": output, "FAKE_LABEL": label, "FAKE_PROVIDER": provider}
        if raw is not None:
            env["FAKE_RAW_SET"] = "1"
        return subprocess.run(["/usr/bin/bash", "-c", script], capture_output=True, text=True, check=False, env=env)

    def assert_refused(self, result, message="another seccomp profile or core limit; exit it"):
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn(message, result.stderr)
        self.assertNotIn("reused", result.stdout)

    def test_an_agent_from_another_profile_or_before_the_label_is_refused(self):
        # A managed provider agent is no exception: the broker creates it with the label.
        for label, provider in (("", "openai"), ("", ""), ("<no value>", ""),
                                ("seccomp-ffffffffffffffffffffffffffffffff-core0", ""),
                                (f"{self.CURRENT}|openai", "")):
            with self.subTest(label=label, provider=provider):
                self.assert_refused(self.run_check(label, provider=provider))

    def test_the_applied_options_and_core_limit_must_match(self):
        profile = f"seccomp={self.PROFILE}"
        for options in (
            ["no-new-privileges", "label=level:s0:c1,c2"],
            ["no-new-privileges", "label=level:s0:c1,c2", "seccomp=/elsewhere/seccomp.json"],
            ["no-new-privileges", "label=level:s0:c1,c2", profile, "seccomp=unconfined"],
            ["no-new-privileges", "label=disable", profile],
            ["no-new-privileges", "label=level:s0:c1,c2", "label=level:s0:c3,c4", profile],
            ["label=level:s0:c1,c2", profile],
        ):
            with self.subTest(options=options):
                self.assert_refused(self.run_check(self.CURRENT, options=options))
        for limits in ([], [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": -1}],
                       [{"Name": "RLIMIT_CORE", "Soft": False, "Hard": 0}],
                       [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": False}],
                       [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": 0}, {"Name": "RLIMIT_CORE", "Soft": 4, "Hard": 4}]):
            with self.subTest(limits=limits):
                self.assert_refused(self.run_check(self.CURRENT, limits=limits))

    def test_unreadable_inspect_output_is_refused(self):
        for raw in ("", self.CURRENT, f"{self.CURRENT}\n[]",
                    f"{self.CURRENT}\nnull\n[]", f"{self.CURRENT}\n[]\nnull",
                    f"{self.CURRENT}\nnot-json\n[]", f"{self.CURRENT}\n{{}}\n[]"):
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
        extra_field_limits = [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": 0, "Extra": "ignored"}]
        for options, limits in ((self.OPTIONS, self.LIMITS),
                                (["no-new-privileges", f"seccomp={self.PROFILE}"], self.LIMITS),
                                (self.OPTIONS, extra_field_limits)):
            with self.subTest(options=options, limits=limits):
                result = self.run_check(self.CURRENT, options=options, limits=limits)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), "reused")

    def test_the_agent_carries_the_label_and_both_reuse_paths_check_it(self):
        source = LAUNCHER.read_text()
        create = source[source.index("agent_id=$(pm create -it"):]
        self.assertIn('--label "oc.hardening=$HARDENING"', create[:create.index("\n")+200])
        self.assertIn('if [[ $(cstate "$AGENT") == running ]]; then\n  running_agent_current\n  running_agent_log\n'
                      '  log "OpenCode is already running', source)
        exec_path = source[source.index("if (( EXEC )); then"):]
        exec_path = exec_path[:exec_path.index("\nfi\n")]
        self.assertLess(exec_path.index("running_agent_current"), exec_path.index("podman exec -it"))
        self.assertLess(exec_path.index("running_agent_log attach"), exec_path.index("podman exec -it"))
        # A launch checks a running agent before it recreates or starts the pod or any sidecar.
        early = ("if (( !NOLAUNCH && !MANAGED_MODE )) && [[ $(cstate \"$AGENT\") == running ]]; "
                 "then running_agent_current; running_agent_log; fi")
        self.assertIn(early, source)
        for later in ('log "Recreating pod', 'log "Starting Chromium"', "if (( PG )); then\n  ensure_postgres",
                      "if (( DIND )); then ensure_dind; fi"):
            with self.subTest(later=later):
                self.assertLess(source.index(early), source.index(later))
        # Defined before the -x path runs at the top level.
        for name in ("running_agent_current", "running_agent_log"):
            self.assertLess(source.index(f"{name}() {{"), source.index("if (( EXEC )); then"))

    def run_log_check(self, answer, *mode):
        source = LAUNCHER.read_text()
        body = re.search(r"^running_agent_log\(\) \{.*?^\}$", source, re.MULTILINE | re.DOTALL).group(0)
        script = f"""set -euo pipefail
pm() {{
  [[ "$*" == "container inspect --format {{{{.HostConfig.LogConfig.Type}}}} oc-work-agent" ]] || exit 9
  [[ -n $ANSWER ]] && printf '%s\\n' "$ANSWER"
}}
die() {{ echo "$*" >&2; exit 2; }}
ILABEL=work AGENT=oc-work-agent INST=work
{body}
running_agent_log {" ".join(mode)}
echo reused
"""
        env = {"PATH": os.environ["PATH"], "ANSWER": answer}
        return subprocess.run(["/usr/bin/bash", "-c", script], capture_output=True, text=True, check=False, env=env)

    def test_an_agent_that_still_keeps_a_log_is_not_called_up_to_date(self):
        for mode in ((), ("attach",)):
            with self.subTest(mode=mode, answer="none"):
                result = self.run_log_check("none", *mode)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "reused\n", ""))
            with self.subTest(mode=mode, answer="unreadable"):
                self.assert_refused(self.run_log_check("", *mode), "could not inspect the running agent in instance 'work'")
            for driver in ("journald", "k8s-file", "<no value>"):
                with self.subTest(mode=mode, answer=driver):
                    result = self.run_log_check(driver, *mode)
                    self.assertIn("copies everything it shows to this computer's log", result.stderr)
                    if mode:
                        self.assertEqual((result.returncode, result.stdout), (0, "reused\n"))
                    else:
                        self.assert_refused(result, "; exit it, then rerun")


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

    def test_the_profile_is_written_through_host_python_with_stdin(self):
        source = LAUNCHER.read_text()
        start = source.index('SECCOMP="" SECCOMP_DIGEST=""')
        ensure = source[start:source.index("\n}\n", start) + 3]
        self.assertIn('printf \'%s\' "$SECCOMP_BODY" | host_python -c "$SECCOMP_WRITE_PY" "$SECCOMP"', ensure)
        self.assertNotIn("/usr/bin/python3", ensure)
        programs = "\n".join(
            "{}='{}'".format(name, embedded(name)) for name in ("SECCOMP_PY", "SECCOMP_CHECK_PY", "SECCOMP_WRITE_PY")
        )
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "state").mkdir(mode=0o700)
            (root / "default.json").write_text(json.dumps(default_profile()))
            log = root / "host_python.log"
            script = f"""set -euo pipefail
STATE={root}/state
pm() {{ printf '%s\\n' {root}/default.json; }}
host_python() {{ printf '%s\\n' "$2" >> {log}; {sys.executable} -I "$@"; }}
{programs}
{ensure}
ensure_seccomp
[[ -s $SECCOMP ]] && echo ok
"""
            result = subprocess.run(["/usr/bin/bash", "-c", script], capture_output=True, text=True, check=False)
            self.assertEqual(result.stdout.strip(), "ok", result.stderr)
            self.assertIn("sys.stdin.buffer.read()", log.read_text())

    def test_a_changed_profile_is_replaced_before_the_next_start(self):
        for between in ('printf "{}" > "$SECCOMP"', 'rm -f "$SECCOMP"', 'rm -f "$SECCOMP"; mkfifo "$SECCOMP"',
                        'rm -f "$SECCOMP"; ln -s /dev/null "$SECCOMP"',
                        'cp "$SECCOMP" "$SECCOMP.copy"; rm -f "$SECCOMP"; ln "$SECCOMP.copy" "$SECCOMP"'):
            with self.subTest(between=between):
                result = self.run_twice(between)
                self.assertEqual(result.stdout.strip(), "restored", result.stderr)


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
        unhardened = {key: value for key, value in self.spec.items()
                      if key not in ("seccomp", "seccomp_digest", "hardening")}
        with self.assertRaises(ValueError):
            self.broker._validate_spec(unhardened)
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
        self.assertEqual(self.broker._validate_spec(self.spec)["seccomp"], self.hardening["seccomp"])

    def test_agent_and_relay_arguments_carry_the_hardening(self):
        expected = ["--security-opt", f"seccomp={self.hardening['seccomp']}", "--ulimit", "core=0",
                    "--label", f"oc.hardening={self.hardening['hardening']}"]
        with tempfile.TemporaryDirectory() as td:
            xdg_dir = self.broker._prepare_session_opencode_xdg(Path(td))
            agent = self.broker._build_agent_args(self.spec, Path("/config.json"), xdg_dir)
        self.assertTrue(any(agent[i:i + 6] == expected for i in range(len(agent))))
        job = type("Job", (), {"source_dir": Path("/s"), "provider_socket": Path("/p/provider.sock"),
                               "grant": Path("/g"), "proof_file": Path("/q/relay"), "incarnation": "inc",
                               "generation": 1, "lease": type("L", (), {"deadline_ns": 1})(),
                               "revoke": lambda self: None, "activate": lambda self: None})()
        for slot in (None, 0):
            with self.subTest(slot=slot):
                relay = self.broker._build_relay_args(self.spec, job, slot_index=slot, port=8401, provider_label="p")
                self.assertTrue(any(relay[i:i + 6] == expected for i in range(len(relay))))
        from oc_google import session_adapter as google_session_adapter, text_relay
        preflight = type("Preflight", (), {
            "spec": type("Spec", (), {"qualified_name": "google/test", "scoped_id": "google--test"})(),
        })()
        broker_stub = type("Broker", (), {
            "close": lambda self: None, "_revoked": type("E", (), {"is_set": lambda self: False})(),
        })()
        release_stub = type("Release", (), {
            "mark_relay_created": lambda self, *a, **kw: None,
            "confirm_relay_removed": lambda self, *a, **kw: None,
            "authorize_release": lambda self, *a, **kw: None,
            "deny_release": lambda self, *a, **kw: None,
            "bind_authority": lambda self, *a, **kw: None,
            "is_release_confirmed": lambda self, *a, **kw: False,
        })()
        google_slot = google_session_adapter._build_slot_handle(preflight, 0, 8401, job, broker_stub, release_stub)
        google_slot_args = google_slot.build_relay_args(self.spec)
        self.assertTrue(any(google_slot_args[i:i + 6] == expected for i in range(len(google_slot_args))))
        google_relay = self.broker._build_relay_args(self.spec, job, slot_index=0, port=8401, provider_label="google")
        text_relay._validate_builder_args(google_relay, self.spec, job, 0, 8401, "google")
        idx = next(i for i in range(len(google_relay)) if google_relay[i:i + 6] == expected)
        stripped = google_relay[:idx] + google_relay[idx + 6:]
        with self.assertRaises(text_relay.GoogleRelayConstructionError):
            text_relay._validate_builder_args(stripped, self.spec, job, 0, 8401, "google")

    def test_create_refuses_missing_hardening_or_a_changed_profile(self):
        with self.assertRaisesRegex(RuntimeError, "lack the sandbox hardening"):
            self.broker._prepared_create_args(["create", "image"], self.spec)
        args = ["create", *self.broker._hardening_args(self.spec), "image"]
        self.assertEqual(self.broker._prepared_create_args(args, self.spec), (args, None))
        with tempfile.TemporaryDirectory() as scratch:
            name = os.path.basename(self.spec["seccomp"])
            path = Path(scratch) / name
            cases = (
                ("missing", "missing or not visible"),
                ("symlink", "unreadable or unsafe"),
                ("unreadable", "unreadable or unsafe"),
                ("changed", "profile changed"),
                ("fifo", "profile changed"),
                ("group-writable", "profile changed"),
                ("hard-link", "profile changed"),
                ("directory", "profile changed"),
            )
            for damage, expected_error in cases:
                with self.subTest(damage=damage):
                    for leftover in Path(scratch).iterdir():
                        if leftover.is_dir() and not leftover.is_symlink():
                            leftover.rmdir()
                        else:
                            if not leftover.is_symlink():
                                leftover.chmod(0o600)
                            leftover.unlink()
                    if damage == "changed":
                        path.write_bytes(b"{}")
                    elif damage == "symlink":
                        path.symlink_to(self.spec["seccomp"])
                    elif damage == "fifo":
                        os.mkfifo(path)
                    elif damage == "directory":
                        path.mkdir()
                    elif damage == "unreadable":
                        path.write_bytes(Path(self.spec["seccomp"]).read_bytes())
                        path.chmod(0o000)
                    elif damage != "missing":
                        path.write_bytes(Path(self.spec["seccomp"]).read_bytes())
                        path.chmod(0o664 if damage == "group-writable" else 0o644)
                        if damage == "hard-link":
                            os.link(path, Path(scratch) / "second")
                    spec = {**self.spec, "seccomp": str(path)}
                    before = len(os.listdir("/proc/self/fd"))
                    with self.assertRaisesRegex(RuntimeError, expected_error):
                        self.broker._prepared_create_args(["create", *self.broker._hardening_args(spec)], spec)
                    self.assertEqual(len(os.listdir("/proc/self/fd")), before, "descriptor leaked")
                    if damage == "unreadable":
                        path.chmod(0o600)

    def test_the_created_agent_must_report_the_applied_hardening(self):
        good = {"HostConfig": {"SecurityOpt": ["no-new-privileges", f"label=level:{self.spec['level']}",
                                               f"seccomp={self.spec['seccomp']}"],
                               "LogConfig": {"Type": "none"},
                               "Ulimits": [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": 0}]},
                "Mounts": [{"Type": "bind", "Destination": "/etc/opencode-xdg", "RW": False}],
                "Config": {
                    "Labels": {"oc.hardening": self.spec["hardening"]},
                    "Env": [
                        "XDG_CONFIG_HOME=/etc/opencode-xdg",
                        "BASH_ENV=/etc/opencode-xdg/restore-xdg.sh",
                        "ENV=/etc/opencode-xdg/restore-xdg.sh",
                    ],
                }}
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
            {**good, "HostConfig": {**good["HostConfig"], "Ulimits": [{"Name": "RLIMIT_CORE", "Soft": False, "Hard": 0}]}},
            {**good, "HostConfig": {**good["HostConfig"], "Ulimits": [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": False}]}},
            {**good, "Config": {"Labels": {}}},
            *({**good, "HostConfig": {**good["HostConfig"], "LogConfig": log}}
              for log in ({"Type": "journald"}, {"Type": "k8s-file"}, {"Type": None}, {}, [], "none", None)),
            {**good, "HostConfig": {name: value for name, value in good["HostConfig"].items() if name != "LogConfig"}},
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
                match = re.search(r"^def _disable_core_dumps\(\) -> None:.*?(?=^\S)", source,
                                  re.MULTILINE | re.DOTALL)
                self.assertIsNotNone(match, f"{relative} does not define _disable_core_dumps")
                program = match.group(0) + (
                    "\n_disable_core_dumps()\nimport ctypes, resource\n"
                    "print(ctypes.CDLL(None).prctl(3, 0, 0, 0, 0), resource.getrlimit(resource.RLIMIT_CORE))\n")
                result = run_python(program)
                self.assertEqual(result.stdout.strip(), "0 (0, 0)", result.stderr)
        session = (LAUNCHER.parent / "oc-openai-session.py").read_text()
        self.assertIn("    try:\n        _disable_core_dumps()\n    except (OSError, ValueError):\n"
                      '        print("oc-sandbox: could not disable core dumps.", file=sys.stderr)\n'
                      "        return 1\n", session)
        relay = (LAUNCHER.parent / "oc_openai/session_relay.py").read_text()
        main = relay[relay.index('if __name__ == "__main__":'):]
        self.assertLess(main.index("_disable_core_dumps()"), main.index("relay.PROOF.open"))

    def test_supervisor_refuses_to_start_if_core_dumps_cannot_be_disabled(self):
        program = (
            "import ctypes, importlib.util, resource, sys, types\n"
            "spec = importlib.util.spec_from_file_location('oc_openai_session', sys.argv[1])\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(mod)\n"
            "calls = []\n"
            "libc = types.SimpleNamespace(prctl=lambda *a: calls.append(a) or -1)\n"
            "ctypes.CDLL = lambda *a, **kw: libc\n"
            "resource.setrlimit = lambda *a, **kw: calls.append(('rlimit', a))\n"
            "sys.argv = [sys.argv[1], '--admission', 'distrobox']\n"
            "rc = mod.main()\n"
            "assert ('rlimit', (resource.RLIMIT_CORE, (0, 0))) in calls, calls\n"
            "assert (4, 0, 0, 0, 0) in calls, calls\n"
            "sys.exit(rc)\n"
        )
        result = subprocess.run(
            [sys.executable, "-IB", "-c", program, str(LAUNCHER.parent / "oc-openai-session.py")],
            capture_output=True, text=True, check=False, timeout=20,
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("could not disable core dumps", result.stderr)

    def test_the_session_agent_and_relays_are_checked_after_creation(self):
        import ast
        import inspect
        import textwrap

        start = inspect.getsource(self.broker._start_session_agent)
        fn = ast.parse(textwrap.dedent(start)).body[0]
        record_idx = verify_idx = None
        for idx, stmt in enumerate(fn.body):
            if not (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)):
                continue
            call = stmt.value
            if (
                isinstance(call.func, ast.Attribute)
                and isinstance(call.func.value, ast.Name)
                and call.func.value.id == "coordinator"
                and call.func.attr == "record_container"
                and [getattr(arg, "id", None) for arg in call.args] == ["agent_id"]
            ):
                record_idx = idx
            elif (
                isinstance(call.func, ast.Name)
                and call.func.id == "_verify_agent_hardening"
                and [getattr(arg, "id", None) for arg in call.args] == ["agent_id", "spec"]
                and any(kw.arg == "xdg_dir" for kw in call.keywords)
            ):
                verify_idx = idx
        self.assertIsNotNone(record_idx, "missing coordinator.record_container(agent_id) call")
        self.assertIsNotNone(verify_idx, "missing _verify_agent_hardening(agent_id, spec, ...) call")
        self.assertLess(record_idx, verify_idx)

        # Behavioral guarantee: if _verify_agent_hardening fails, agent_id is already recorded for cleanup.
        import tempfile
        import threading
        from types import SimpleNamespace
        from unittest import mock
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o700)
            cfg_path = self.broker._write_session_opencode_config(root, {})
            xdg_dir = root / "opencode-xdg"
            coord = self.broker._SessionSlotCoordinator(threading.Event())
            self.addCleanup(coord.release_slot_root_pins)
            fake_id = "f" * 64
            plan = SimpleNamespace(
                admitted=[SimpleNamespace(spec=SimpleNamespace(kind="openai"))],
                ui_mode="full",
            )
            with (
                mock.patch.object(
                    self.broker,
                    "podman",
                    return_value=subprocess.CompletedProcess(("create",), 0, stdout=f"{fake_id}\n".encode("ascii"), stderr=b""),
                ),
                mock.patch.object(
                    self.broker,
                    "_verify_agent_hardening",
                    side_effect=RuntimeError("Agent container failed hardening verification"),
                ),
            ):
                with self.assertRaisesRegex(RuntimeError, "hardening verification"):
                    self.broker._start_session_agent(self.spec, plan, cfg_path, xdg_dir, coord, None)
            self.assertIn(fake_id, coord._created_containers)
        details = {"HostConfig": {"ReadonlyRootfs": True, "Privileged": False, "IpcMode": "private",
                                  "PidMode": "private", "CgroupMode": "private",
                                  "SecurityOpt": ["no-new-privileges", f"seccomp={self.spec['seccomp']}"],
                                  "Ulimits": [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": 0}]},
                   "Config": {"User": "0:0"}, "EffectiveCaps": []}
        flags = self.broker._verify_relay_host_flags
        self.assertTrue(flags(details, "s0:c1,c2", require_effective_caps=True, seccomp=self.spec["seccomp"]))
        for sec_opt in (["no-new-privileges"], ["no-new-privileges", "seccomp=unconfined"],
                        ["no-new-privileges", f"seccomp={self.spec['seccomp']}", "seccomp=unconfined"]):
            with self.subTest(sec_opt=sec_opt):
                changed = {**details, "HostConfig": {**details["HostConfig"], "SecurityOpt": sec_opt}}
                self.assertFalse(flags(changed, "s0:c1,c2", require_effective_caps=True, seccomp=self.spec["seccomp"]))
        for ulimits in ([], [{"Name": "RLIMIT_CORE", "Soft": 4096, "Hard": 4096}], None):
            with self.subTest(ulimits=ulimits):
                changed = {**details, "HostConfig": {**details["HostConfig"], "Ulimits": ulimits}}
                self.assertFalse(flags(changed, "s0:c1,c2", require_effective_caps=True, seccomp=self.spec["seccomp"]))

    def test_shared_seccomp_helper_matches_launcher_seccomp_py_byte_for_byte(self):
        from oc_providers import seccomp as shared_seccomp

        sample = json.dumps({
            "defaultAction": "SCMP_ACT_ERRNO",
            "defaultErrnoRet": 1,
            "archMap": [{"architecture": "SCMP_ARCH_X86_64", "subArchitectures": ["SCMP_ARCH_X86"]}],
            "syscalls": [
                {"names": ["read", "add_key", "write"], "action": "SCMP_ACT_ALLOW"},
                {"names": ["keyctl", "request_key"], "action": "SCMP_ACT_ALLOW"},
                {"names": ["openat"], "action": "SCMP_ACT_ALLOW", "comment": "keep"},
            ],
        }).encode("utf-8")
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "default.json"
            src.write_bytes(sample)
            src.chmod(0o644)
            launcher_script = (Path(__file__).resolve().parents[1] / "oc-sandbox").read_text(encoding="utf-8")
            marker = "SECCOMP_PY='"
            start = launcher_script.index(marker) + len(marker)
            end = launcher_script.index("'\nSECCOMP_CHECK_PY=", start)
            seccomp_py = launcher_script[start:end]
            from_launcher = subprocess.run(
                [sys.executable, "-IB", "-c", seccomp_py, str(src)],
                capture_output=True, check=True,
            ).stdout
        from_shared, shared_digest = shared_seccomp.derive_seccomp_profile(sample)
        self.assertEqual(from_shared, from_launcher)
        self.assertEqual(shared_digest, hashlib.sha256(from_launcher).hexdigest())


@unittest.skipUnless(os.environ.get("OC_AGENT_SCREEN_REAL") == "1", "requires rootless Podman and localhost/oc-agent")
class RealAgentScreenTests(unittest.TestCase):
    """What an agent shows reaches its terminal and nothing else.

    Run it with OC_AGENT_SCREEN_REAL=1, on the host or in the devbox. It creates single containers without
    a network from the options of both start paths, runs a small shell script in them instead of OpenCode,
    pulls nothing and removes what it created. OC_AGENT_SCREEN_NAME_PREFIX changes the start of the names.
    """

    PREFIX = os.environ.get("OC_AGENT_SCREEN_NAME_PREFIX", "oc-agent-screen-test-")
    IMAGE = "localhost/oc-agent:latest"
    LEFT_OUT = {"--pod", "--name", "-v", "-w"}

    def setUp(self):
        from oc_openai import session_broker
        from oc_orchestrator import runtime

        self.addCleanup(runtime.configure_host_mode, runtime.get_host_mode())
        runtime.configure_host_mode("distrobox" if Path("/run/.containerenv").exists() else "local")
        self.in_distrobox = runtime.get_host_mode() == "distrobox"
        self.host, self.broker = runtime.host, session_broker
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        profile = json.loads(next(
            path for path in (Path("/usr/share/containers/seccomp.json"), Path("/run/host/usr/share/containers/seccomp.json"))
            if path.exists()
        ).read_text(encoding="utf-8"))
        self.seccomp = self.root / "seccomp.json"
        self.seccomp.write_text(json.dumps(profile), encoding="utf-8")

    def launcher_options(self):
        source = LAUNCHER.read_text()
        start = source.index('agent_id=$(pm create -it')
        block = source[start:source.index('"$AGENT_IMG")\n', start) + len('"$AGENT_IMG")\n')]
        variables = {
            "AGENT": "a", "POD": "p", "ILABEL": "screen", "HARDENING": "h", "LEVEL": "s0:c1,c2", "SECCOMP": str(self.seccomp),
            "AGENT_MEM": "1g", "SB": "/s", "HOMEVOL": "v", "CWD": ".", "AGENT_IMG": self.IMAGE, "OUT": str(self.root / "options"),
        }
        script = "set -eu\nenvargs=()\npm() { printf '%s\\0' \"$@\" > \"$OUT\"; }\n" + block
        subprocess.run(["/usr/bin/bash", "-c", script], env=variables, check=True, timeout=20)
        return (self.root / "options").read_text().split("\0")[:-1]

    def broker_options(self):
        spec = {
            "agent": "a", "pod": "p", "instance": "screen", "level": "s0:c1,c2", "seccomp": str(self.seccomp),
            "hardening": "h", "agent_mem": "1g", "sandbox": "/s", "home_vol": "v", "cwd": ".", "pg_secret": "", "dind_run": "",
            "agent_image": self.IMAGE,
        }
        config = self.broker._write_session_opencode_config(self.root, {})
        return self.broker._build_agent_args(spec, config, self.root / "opencode-xdg")

    def create(self, options, log=None):
        """Create a container with these options, but without pod and volumes and with a script to run."""
        options = options[1:options.index(self.IMAGE)]
        kept, left = [], iter(options)
        for option in left:
            if option in self.LEFT_OUT:
                next(left)
            elif log is None or not option.startswith("--log-driver="):
                kept.append(option)
        name = self.PREFIX + secrets.token_hex(6)
        self.addCleanup(self.host, "podman", "--remote=false", "rm", "-f", "--ignore", name, timeout=30)
        return self.host(
            "podman", "--remote=false", "create", *kept, *(() if log is None else (f"--log-driver={log}",)), "--pull=never",
            "--name", name, "--network=none", "--entrypoint=/bin/sh", self.IMAGE,
            "-c", 'echo question; read -r word; echo "answer-$word"', timeout=30,
        ).stdout.decode("ascii").strip()

    def on_a_terminal(self, *args):
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        spawn = ["/usr/bin/host-spawn", "--env="] if self.in_distrobox else []
        with os.fdopen(slave, "rb", buffering=0) as terminal:
            child = subprocess.Popen(
                [*spawn, "/usr/bin/podman", "--remote=false", *args], stdin=terminal, stdout=terminal, stderr=terminal,
            )
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        return child, master

    def read_until(self, master, wanted):
        seen, deadline = b"", time.monotonic() + 30
        while wanted not in seen and select.select([master], [], [], max(0.0, deadline - time.monotonic()))[0]:
            try:
                seen += os.read(master, 65_536)
            except OSError:
                break
        self.assertIn(wanted, seen)

    def test_the_screen_works_but_leaves_nothing_in_the_journal(self):
        cases = (
            # The control: with the journal as log driver the same script is found there.
            ("control", self.launcher_options(), "journald"),
            ("without a provider", self.launcher_options(), None),
            ("with a provider", self.broker_options(), None),
        )
        for name, options, log in cases:
            with self.subTest(name):
                container = self.create(options, log)
                [details] = json.loads(self.host("podman", "--remote=false", "container", "inspect", container).stdout)
                attached, screen = self.on_a_terminal("start", "-ai", "--detach-keys=", container)
                self.read_until(screen, b"question")
                shell, second = self.on_a_terminal("exec", "-it", container, "/bin/sh", "-c", "echo from-the-shell")
                self.read_until(second, b"from-the-shell")
                self.assertEqual(shell.wait(30), 0)
                os.write(screen, b"typed\n")
                self.read_until(screen, b"answer-typed")
                self.assertEqual(attached.wait(30), 0)
                journal = self.host(
                    "journalctl", "--no-pager", "-q", "-o", "cat", f"CONTAINER_ID_FULL={container}", check=False,
                ).stdout.decode("utf-8", "replace")
                self.assertEqual("answer-typed" in journal, log is not None)
                self.assertNotIn("from-the-shell", journal)
                self.assertEqual(details["HostConfig"]["LogConfig"]["Type"], log or "none")


class PostgresImageLayoutTests(unittest.TestCase):
    """Image-driven Postgres major/PGDATA layout resolution fails closed on invalid metadata."""

    def resolve(self, config, image_ref="docker.io/library/postgres:19"):
        return run_python(embedded("PG_IMAGE_LAYOUT_PY"), image_ref, json.dumps(config))

    def test_official_postgres_17_resolves_legacy_data_layout(self):
        cfg = {
            "Env": ["PG_MAJOR=17", "PGDATA=/var/lib/postgresql/data"],
            "Volumes": {"/var/lib/postgresql/data": {}},
        }
        result = self.resolve(cfg, "docker.io/library/postgres:17")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ["legacy-data", "17", "/var/lib/postgresql/data", "-"])

    def test_official_postgres_19_resolves_versioned_root_layout(self):
        cfg = {
            "Env": ["PG_MAJOR=19", "PGDATA=/var/lib/postgresql/19/docker"],
            "Volumes": {"/var/lib/postgresql": {}},
        }
        result = self.resolve(cfg, "docker.io/library/postgres:19")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ["versioned-root", "19", "/var/lib/postgresql", "docker"])

    def test_custom_postgres_18_leaf_resolves_versioned_root_layout(self):
        cfg = {
            "Env": ["PG_MAJOR=18", "PGDATA=/var/lib/postgresql/18/custom_db.1"],
            "Volumes": {"/var/lib/postgresql": {}},
        }
        result = self.resolve(cfg, "localhost/custom-pg:latest")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ["versioned-root", "18", "/var/lib/postgresql", "custom_db.1"])

    def test_invalid_or_inconsistent_layouts_fail_closed(self):
        cases = [
            {"Env": ["PG_MAJOR=19", "PGDATA=/var/lib/postgresql/19/.."], "Volumes": {"/var/lib/postgresql": {}}},
            {"Env": ["PG_MAJOR=19", "PGDATA=/var/lib/postgresql/19/."], "Volumes": {"/var/lib/postgresql": {}}},
            {"Env": ["PG_MAJOR=19", "PGDATA=/var/lib/postgresql/19/docker/"], "Volumes": {"/var/lib/postgresql": {}}},
            {"Env": ["PG_MAJOR=19", "PGDATA=/var/lib/postgresql/19/bad leaf"], "Volumes": {"/var/lib/postgresql": {}}},
            {"Env": ["PG_MAJOR=19", "PGDATA=/var/lib/postgresql/19/bad:leaf"], "Volumes": {"/var/lib/postgresql": {}}},
            {"Env": ["PG_MAJOR=19", "PGDATA=/var/lib/postgresql/19/-bad"], "Volumes": {"/var/lib/postgresql": {}}},
            {"Env": ["PG_MAJOR=19", "PGDATA=/var/lib/postgresql/19/docker"], "Volumes": {"/var/lib/postgresql/data": {}}},
            {"Env": ["PG_MAJOR=19", "PGDATA=/var/lib/postgresql/18/docker"], "Volumes": {"/var/lib/postgresql": {}}},
            {"Env": ["PG_MAJOR=17", "PGDATA=/var/lib/postgresql/17/docker"], "Volumes": {"/var/lib/postgresql": {}}},
            {"Env": ["PG_MAJOR=0", "PGDATA=/var/lib/postgresql/data"], "Volumes": {}},
            {"Env": ["PG_MAJOR=19.0", "PGDATA=/var/lib/postgresql/19/docker"], "Volumes": {"/var/lib/postgresql": {}}},
            {"Env": ["PGDATA=/var/lib/postgresql/19/docker"], "Volumes": {"/var/lib/postgresql": {}}},
        ]
        for cfg in cases:
            with self.subTest(cfg=cfg):
                result = self.resolve(cfg)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")


class PostgresVolumeInspectorTests(unittest.TestCase):
    """On-disk PG_VERSION inspector rejects symlinks, FIFOs, oversized files, and ambiguous trees."""

    def inspect_dir(self, root):
        code = embedded("PG_VOL_INSPECT_PY").replace('os.open("/vol",', "os.open(sys.argv[1],", 1)
        self.assertIn("os.open(sys.argv[1],", code)
        return run_python(code, str(root))

    def test_empty_legacy_and_versioned_directories(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            empty = base / "empty"
            empty.mkdir()
            r = self.inspect_dir(empty)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.splitlines(), ["empty", "-", "-"])

            leg = base / "legacy17"
            leg.mkdir()
            (leg / "PG_VERSION").write_text("17\n", encoding="ascii")
            (leg / "base").mkdir()
            r = self.inspect_dir(leg)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.splitlines(), ["legacy-data", "17", "-"])

            v19 = base / "v19"
            (v19 / "19" / "docker").mkdir(parents=True)
            (v19 / "19" / "docker" / "PG_VERSION").write_text("19\n", encoding="ascii")
            r = self.inspect_dir(v19)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.splitlines(), ["versioned-root", "19", "docker"])

            # Regular .psql_history in /var/lib/postgresql (postgres user $HOME) is tolerated.
            (v19 / ".psql_history").write_text("SELECT 1;\n", encoding="ascii")
            r = self.inspect_dir(v19)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.splitlines(), ["versioned-root", "19", "docker"])

            custom = base / "v18custom"
            (custom / "18" / "app_cluster").mkdir(parents=True)
            (custom / "18" / "app_cluster" / "PG_VERSION").write_text("18\n", encoding="ascii")
            r = self.inspect_dir(custom)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.splitlines(), ["versioned-root", "18", "app_cluster"])

    def test_hostile_or_ambiguous_volume_trees_are_refused(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            outside = base / "outside"
            outside.write_text("19\n", encoding="ascii")

            sym_file = base / "sym_file"
            sym_file.mkdir()
            (sym_file / "PG_VERSION").symlink_to(outside)

            sym_major = base / "sym_major"
            sym_major.mkdir()
            real_sub = base / "real_sub"
            (real_sub / "docker").mkdir(parents=True)
            (real_sub / "docker" / "PG_VERSION").write_text("19\n", encoding="ascii")
            (sym_major / "19").symlink_to(real_sub)

            fifo_dir = base / "fifo_dir"
            fifo_dir.mkdir()
            os.mkfifo(fifo_dir / "PG_VERSION")

            oversized = base / "oversized"
            oversized.mkdir()
            (oversized / "PG_VERSION").write_text("1" * 20 + "\n", encoding="ascii")

            bad_ver = base / "bad_ver"
            bad_ver.mkdir()
            (bad_ver / "PG_VERSION").write_text("19\r\n", encoding="ascii")

            disagree = base / "disagree"
            (disagree / "19" / "docker").mkdir(parents=True)
            (disagree / "19" / "docker" / "PG_VERSION").write_text("18\n", encoding="ascii")

            multi_major = base / "multi_major"
            (multi_major / "18" / "docker").mkdir(parents=True)
            (multi_major / "18" / "docker" / "PG_VERSION").write_text("18\n", encoding="ascii")
            (multi_major / "19" / "docker").mkdir(parents=True)
            (multi_major / "19" / "docker" / "PG_VERSION").write_text("19\n", encoding="ascii")

            multi_sub = base / "multi_sub"
            (multi_sub / "19" / "a").mkdir(parents=True)
            (multi_sub / "19" / "a" / "PG_VERSION").write_text("19\n", encoding="ascii")
            (multi_sub / "19" / "b").mkdir(parents=True)
            (multi_sub / "19" / "b" / "PG_VERSION").write_text("19\n", encoding="ascii")

            mixed = base / "mixed"
            mixed.mkdir()
            (mixed / "PG_VERSION").write_text("17\n", encoding="ascii")
            (mixed / "19").mkdir()

            sym_hist = base / "sym_hist"
            (sym_hist / "19" / "docker").mkdir(parents=True)
            (sym_hist / "19" / "docker" / "PG_VERSION").write_text("19\n", encoding="ascii")
            (sym_hist / ".psql_history").symlink_to(outside)

            fifo_hist = base / "fifo_hist"
            (fifo_hist / "19" / "docker").mkdir(parents=True)
            (fifo_hist / "19" / "docker" / "PG_VERSION").write_text("19\n", encoding="ascii")
            os.mkfifo(fifo_hist / ".psql_history")

            for case in (sym_file, sym_major, fifo_dir, oversized, bad_ver, disagree, multi_major, multi_sub, mixed, sym_hist, fifo_hist):
                with self.subTest(case=case.name):
                    r = self.inspect_dir(case)
                    self.assertNotEqual(r.returncode, 0)
                    self.assertEqual(r.stdout, "")


if __name__ == "__main__":
    unittest.main()
