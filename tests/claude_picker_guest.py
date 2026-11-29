"""Run the closed Claude picker through a projected public launcher in a disposable guest."""

import argparse
from collections import Counter
import hashlib
import io
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import tarfile
import time
import unicodedata

ACCOUNT = "oc-claude-picker"
DRIVER = "tests/claude_picker_guest.py"
SUPPORT = "tests/claude_picker_fixture.py"
SLOTS = "tests/test_mixed_provider_launch.py"
PROJECTED_SUPPORT = "oc_providers/claude_picker_fixture.py"
PROJECTED_SLOTS = "oc_providers/claude_picker_slots.py"
ADMISSION = "oc_openai/session_admission.py"
BROKER = "oc_openai/session_broker.py"
PLAN_SEAM = "    adapters, lock_dir = broker._resolve_adapters_and_lock_dir(None, None, None)\n"
PLAN_OVERLAY = (
    "    from oc_providers.claude_picker_fixture import fixture_adapters\n"
    "    adapters, lock_dir = broker._resolve_adapters_and_lock_dir(fixture_adapters(digest), None, None)\n"
)
CONFIG_SEAM = "        config_path = _write_session_opencode_config(root, config_payload)\n"
CONFIG_OVERLAY = (
    "        from oc_providers.claude_picker_fixture import disable_tools\n"
    "        config_payload = disable_tools(config_payload)\n"
    "        validate_opencode_config(config_payload, plan=plan, slot_ports=slot_ports,\n"
    "                                 slot_tokens=slot_tokens, proof_hardened=True)\n"
    + CONFIG_SEAM
)
STOCK_MODEL_LABEL = "Opal v2"
PICKER_TITLE = "Select model"
CONNECT_TITLE = "Connect an integration"
COLS, LINES = 155, 46
ROW_SCOPES = ("claude/personal", "claude/work", "openai/personal")
ROWS = {scope: f"{STOCK_MODEL_LABEL} - {scope}" for scope in ROW_SCOPES}
PROVIDERS = {
    "claude/personal": "Claude Subscription (claude/personal)",
    "claude/work": "Claude Subscription (work)",
    "openai/personal": "ChatGPT Subscription (openai/personal)",
}
CASES = {
    "claude-work": ("claude/personal", "claude/work"),
    "claude-personal": ("claude/work", "claude/personal"),
    "openai-personal": ("claude/personal", "openai/personal"),
}
MAX_ARCHIVE = 32 * 1024 * 1024
MAX_SOURCE = 1024 * 1024
JOB_BYTES = b"synthetic Claude picker job data\n"
SENTINEL_BYTES = b"synthetic Claude picker credential sentinel"
ID_FORMAT = re.compile(r"[0-9a-f]{64}")
RUN_ID = re.compile(r"[0-9a-f]{32}")
BOOT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
AUDIT_SLOTS = tuple(scope.replace("/", "--") for scope in ROW_SCOPES)
PICKER_INDENT = " " * 52
PICKER_WALL = " " * 40 + "┃"
PICKER_FLOOR = " " * 40 + "╹" + "▀" * 74
PICKER_FOOTER = PICKER_INDENT + "View all integrations ctrl+a  Favorite ctrl+f"
IMAGE_ROLES = ("worker", "relay", "chromium")
PLAN_KEYS = {
    "case", "run_id", "clone_id", "boot_id", "archive_sha256", "config_digest",
    "stock_sha256", "images", "devbox_id", "baseline", "seal_sha256",
}
EMPTY_BASELINE = {"pods": [], "volumes": [], "secrets": [], "containers": []}
ARTIFACT_NAMES = (
    "case-plan.json", "confirmation.txt", "initial.txt", "connect.txt", "picker.txt", "picker-search.txt",
    *(f"search-{scope}.txt" for scope in AUDIT_SLOTS), "selected.txt", "refusal.txt", "requests.jsonl",
    *(f"{scope}.audit.json" for scope in AUDIT_SLOTS),
)


def source_member(name):
    path = Path(name)
    if path.is_absolute() or ".." in path.parts or path.as_posix() != name:
        raise ValueError("unsafe source archive path")
    if len(path.parts) == 1:
        return name in ("oc-sandbox", "README.md") or (name.startswith("oc-") and path.suffix == ".py")
    return name in (DRIVER, SUPPORT, SLOTS) or (
        path.parts[0] in ("oc_openai", "oc_providers", "oc_orchestrator") and path.suffix == ".py"
    )


def project(archive, digest):
    """Create one exact overlay on a verified source archive, failing on seam drift."""
    if not 0 < len(archive) <= MAX_ARCHIVE or hashlib.sha256(archive).hexdigest() != digest:
        raise ValueError("source archive SHA-256 did not match")
    files = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as source:
        for member in source:
            if not source_member(member.name):
                continue
            if not member.isfile() or not 0 < member.size <= MAX_SOURCE or member.name in files:
                raise ValueError("unexpected source archive member")
            with source.extractfile(member) as stream:
                data = stream.read(MAX_SOURCE + 1)
            if len(data) != member.size or len(files) >= 240:
                raise ValueError("oversized or incomplete source projection")
            files[member.name] = data
    for required in ("oc-sandbox", "oc-openai-session.py", DRIVER, SUPPORT, SLOTS):
        if required not in files:
            raise ValueError(f"source archive is missing {required}")
    for name, seam, overlay in ((ADMISSION, PLAN_SEAM, PLAN_OVERLAY), (BROKER, CONFIG_SEAM, CONFIG_OVERLAY)):
        content = files.get(name, b"").decode("utf-8")
        if content.count(seam) != 1:
            raise ValueError(f"the reviewed launcher seam changed in {name}")
        files[name] = content.replace(seam, overlay).encode("utf-8")
    if PROJECTED_SUPPORT in files or PROJECTED_SLOTS in files:
        raise ValueError("the archive already contains a projected adapter module")
    files[PROJECTED_SUPPORT] = files.pop(SUPPORT)
    files[PROJECTED_SLOTS] = files.pop(SLOTS)
    return files


def prepare_source(directory, files):
    directory.mkdir(mode=0o700)
    for name, data in files.items():
        entry = directory / name
        entry.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        entry.write_bytes(data)
        entry.chmod(0o500 if name == "oc-sandbox" else 0o400)
    for folder, _, _ in os.walk(directory, topdown=False):
        Path(folder).chmod(0o500)


class Terminal:
    def __init__(self, case, cwd, launcher, env):
        self.tmux = ("/usr/bin/tmux", "-f", "/dev/null", "-S", str(case / "tmux.sock"))
        self.env = env
        try:
            self.call("new-session", "-d", "-x", str(COLS), "-y", str(LINES), "-c", str(cwd))
            self.call("set-option", "remain-on-exit", "on")
            self.call("respawn-pane", "-k", str(launcher))
        except BaseException:
            self.close()
            raise

    def call(self, *args, check=True):
        return subprocess.run(
            [*self.tmux, *args], check=check, timeout=8, env=self.env, capture_output=True, encoding="utf-8",
        ).stdout

    def key(self, *keys):
        self.call("send-keys", *keys)

    def type(self, text):
        self.call("send-keys", "-l", "--", text)

    def wait(self, predicate, description, *, timeout=30):
        deadline = time.monotonic() + timeout
        while True:
            pane = self.call("capture-pane", "-p")
            if predicate(pane):
                return pane
            if self.dead() or time.monotonic() >= deadline:
                raise RuntimeError(f"Picker did not reach {description}:\n{pane}")
            time.sleep(.15)

    def dead(self):
        return self.call("display-message", "-p", "#{pane_dead}").strip() == "1"

    def close(self):
        self.call("kill-server", check=False)


def picker_panel(pane):
    lines = [line.rstrip(" ") for line in pane.splitlines()]
    headers = [index for index, line in enumerate(lines) if re.fullmatch(r" *Select model {2,}esc", line)]
    if not headers:
        return None
    if len(headers) != 1 or len(lines) != LINES or lines[-1] or any(
        len(line) > COLS or any(unicodedata.category(char).startswith("C") for char in line) for line in lines
    ):
        raise RuntimeError("Unmeasured or ambiguous stock Full picker frame")
    index = headers[0]
    header = lines[index]
    if not header.startswith(PICKER_INDENT + PICKER_TITLE) or len(header) != 104:
        raise RuntimeError("Unmeasured stock Full picker header")
    panel = lines[index + 1:]
    if len(panel) < 5 or panel[0] or panel[2] or not panel[1].startswith(PICKER_INDENT):
        raise RuntimeError("Unmeasured stock Full picker input")
    query = panel[1][len(PICKER_INDENT):]
    if PICKER_WALL not in panel or panel.count(PICKER_FLOOR) != 1:
        raise RuntimeError("Unmeasured stock Full picker borders")
    border, floor = panel.index(PICKER_WALL), panel.index(PICKER_FLOOR)
    if border < 3 or floor <= border or any(line and not line.startswith(PICKER_WALL) for line in panel[border:floor]):
        raise RuntimeError("Contradictory stock Full picker borders")

    rows = []
    marked = 0
    footer = False
    for line in filter(None, panel[3:border]):
        if line == PICKER_FOOTER and not footer:
            footer = True
            continue
        if footer:
            raise RuntimeError("Unexpected stock Full picker row after footer")
        if line.startswith((PICKER_INDENT[:-2] + "● ", PICKER_INDENT[:-2] + "▪ ")):
            marked += 1
        elif not line.startswith(PICKER_INDENT):
            raise RuntimeError("Unexpected stock Full picker row geometry")
        rows.append(line[len(PICKER_INDENT):])
    if marked > 1:
        raise RuntimeError("Ambiguous stock Full picker current markers")
    counts = Counter(rows)
    if any(row not in ROWS.values() for row in counts) or any(count != 1 for count in counts.values()):
        raise RuntimeError("Unknown, clipped or duplicate stock Full picker row")
    return query, counts


def shows_rows(pane, query, rows):
    panel = picker_panel(pane)
    return panel is not None and panel == (query, Counter(rows))


def composer_shows(pane, scope):
    if any(title in pane for title in (PICKER_TITLE, CONNECT_TITLE, "Select variant")):
        return False
    observed = []
    for line in pane.splitlines():
        for candidate in ROW_SCOPES:
            model = re.escape(ROWS[candidate])
            provider = re.escape(PROVIDERS[candidate])
            if re.search(r" · " + model + r" +(?:· +)?" + provider + r"(?= |[│┃]|$)", line):
                observed.append(candidate)
    return observed == [scope]


def choose_slash_command(terminal, command):
    terminal.type(command)

    def offered(pane):
        return any(
            line.strip(" │┃").startswith(command + "  ")
            and line.strip(" │┃").removeprefix(command).strip()
            for line in pane.splitlines()
        )

    terminal.wait(offered, f"stock {command} command")
    terminal.key("Enter")


def capture_picker(terminal, case, initial, target):
    if initial == target:
        raise ValueError("the case must start on a different composer from its requested row")
    initial_pane = terminal.wait(lambda pane: composer_shows(pane, initial), "initial composer", timeout=600)
    (case / "initial.txt").write_text(initial_pane, encoding="utf-8")
    choose_slash_command(terminal, "/connect")
    connect = terminal.wait(lambda pane: CONNECT_TITLE in pane and "No integrations available" in pane, "empty /connect")
    (case / "connect.txt").write_text(connect, encoding="utf-8")
    terminal.key("Escape")
    terminal.wait(lambda pane: composer_shows(pane, initial), "dismissed /connect")

    terminal.key("C-x", "m")
    panel = terminal.wait(lambda pane: shows_rows(pane, "Search", ROWS.values()), "all three exact rows")
    (case / "picker.txt").write_text(panel, encoding="utf-8")
    terminal.type(STOCK_MODEL_LABEL)
    panel = terminal.wait(lambda pane: shows_rows(pane, STOCK_MODEL_LABEL, ROWS.values()), "shared model search")
    (case / "picker-search.txt").write_text(panel, encoding="utf-8")
    terminal.key("Escape")
    terminal.wait(lambda pane: composer_shows(pane, initial), "cancelled shared search")

    for scope in (*[scope for scope in ROW_SCOPES if scope != target], target):
        terminal.key("C-x", "m")
        terminal.wait(lambda pane: shows_rows(pane, "Search", ROWS.values()), "reopened complete picker")
        terminal.type(scope)
        panel = terminal.wait(lambda pane: shows_rows(pane, scope, (ROWS[scope],)), f"exact {scope} row")
        (case / f"search-{scope.replace('/', '--')}.txt").write_text(panel, encoding="utf-8")
        if scope != target:
            terminal.key("Escape")
            terminal.wait(lambda pane: composer_shows(pane, initial), "cancelled qualified search")
    terminal.key("Enter")
    selected = terminal.wait(
        lambda pane: "Select variant" in pane or composer_shows(pane, target), "selected composer or variant menu",
    )
    if "Select variant" in selected:
        terminal.key("Escape")
        selected = terminal.wait(lambda pane: composer_shows(pane, target), "dismissed variant picker")
    (case / "selected.txt").write_text(selected, encoding="utf-8")


def read_attempts(audit_path):
    try:
        with audit_path.open("rb") as stream:
            raw = stream.read(4097)
    except FileNotFoundError:
        return []
    if raw and (len(raw) > 4096 or not raw.endswith(b"\n")):
        raise RuntimeError("invalid closed-slot request evidence")
    return sorted((json.loads(line) for line in raw.splitlines()), key=lambda item: (item["slot"], item["kind"]))


def check_attempts(audit_path, expected):
    observed = read_attempts(audit_path)
    if observed != expected:
        raise RuntimeError(f"unexpected authenticated inference attempts: {observed!r}")


def check_retired_attempts(audit_path, expected, slots=AUDIT_SLOTS):
    check_attempts(audit_path, expected)
    for slot in slots:
        path = audit_path.with_name(f"{slot}.audit.json")
        try:
            with path.open("rb") as stream:
                raw = stream.read(257)
            if len(raw) > 256 or not raw.endswith(b"\n"):
                raise ValueError("invalid marker size or framing")
            record = json.loads(raw)
        except (OSError, ValueError) as error:
            raise RuntimeError(f"missing or invalid audit completion for {slot}") from error
        count = sum(attempt["slot"] == slot for attempt in expected)
        if (
            record != {"slot": slot, "count": count, "audit_failed": False}
            or type(record["count"]) is not int or record["audit_failed"] is not False
        ):
            raise RuntimeError(f"unverified audit completion for {slot}")


def expected_attempts(target):
    return [{"slot": target.replace("/", "--"), "kind": kind} for kind in ("ordinary", "title")]


def submit_refusal(terminal, audit_path, prompt, target):
    expected = expected_attempts(target)
    terminal.type(prompt)
    terminal.key("Enter")
    pane = terminal.wait(lambda view: f"Synthetic slot {expected[0]['slot']} refused." in view,
                         "the selected slot's inference refusal")
    terminal.wait(lambda _: read_attempts(audit_path) == expected, "both selected-slot journal records")
    return pane


def quit_cleanly(terminal):
    choose_slash_command(terminal, "/exit")
    terminal.wait(lambda _: terminal.dead(), "normal launcher exit")
    status = terminal.call("display-message", "-p", "#{pane_dead_status}").strip()
    if status != "0":
        raise RuntimeError(f"the public launcher failed (exit {status!r})")


def _inspect(podman, kind, target):
    return json.loads(podman(kind, "inspect", target, "--format", "{{json .}}").stdout)


def _full_id(value):
    return isinstance(value, str) and ID_FORMAT.fullmatch(value) is not None


def _check_container(item, name, pod_id, labels, image=None):
    if (
        not _full_id(item["Id"]) or item["Name"].lstrip("/") != name or item["Pod"] != pod_id
        or item["State"]["Running"] is not True
        or any(item["Config"]["Labels"].get(key) != value for key, value in labels.items())
        or (image is not None and item["Image"].removeprefix("sha256:") != image)
    ):
        raise RuntimeError(f"Unverified fixture container placement for {name}")


def check_placement(podman, images):
    pod = _inspect(podman, "pod", "oc")
    pod_id = pod["Id"]
    labels = pod["Labels"]
    marker = labels.get("oc.launch", "")
    if (
        not _full_id(pod_id) or pod["Name"] != "oc"
        or labels.get("oc.sandbox") != "1" or labels.get("oc.instance") != "default"
        or not isinstance(marker, str) or not RUN_ID.fullmatch(marker)
    ):
        raise RuntimeError("Unverified fresh fixture pod")
    base_labels = {"oc.sandbox": "1", "oc.instance": "default"}
    worker = _inspect(podman, "container", "oc-agent")
    _check_container(worker, "oc-agent", pod_id, base_labels | {
        "oc.ui_mode": "full", "oc.provider": "multi",
    }, images["worker"])
    workers = [worker]
    for index, scope in enumerate(ROW_SCOPES):
        name = f"oc-relay-{index}"
        relay = _inspect(podman, "container", name)
        _check_container(relay, name, pod_id, base_labels | {
            "oc.role": "provider-relay", "oc.provider-slot": str(index), "oc.provider": scope,
        }, images["relay"])
        workers.append(relay)
    chrome = _inspect(podman, "container", "oc-chromium")
    _check_container(chrome, "oc-chromium", pod_id, base_labels | {
        "oc.role": "chromium", "oc.launch": marker,
    }, images["chromium"])
    infra_id = pod["InfraContainerID"]
    if not _full_id(infra_id):
        raise RuntimeError("Unverified fixture pod infra identity")
    infra = _inspect(podman, "container", infra_id)
    if infra["Id"] != infra_id or infra["Pod"] != pod_id or infra["IsInfra"] is not True:
        raise RuntimeError("Unverified fixture pod infra placement")
    expected = [(item["Id"], item["Name"].lstrip("/")) for item in (*workers, chrome, infra)]
    observed = [(item["Id"], item["Name"].lstrip("/")) for item in pod["Containers"]]
    if len({identifier for identifier, _ in expected}) != len(expected) or Counter(observed) != Counter(expected):
        raise RuntimeError("Unexpected or duplicate fixture pod members")
    return {
        "pod": pod_id,
        "launch_sha256": hashlib.sha256(marker.encode("ascii")).hexdigest(),
        "worker": worker["Id"],
        "relays": {scope: item["Id"] for scope, item in zip(AUDIT_SLOTS, workers[1:], strict=True)},
        "infra": infra_id,
        "chromium": chrome["Id"],
    }, workers


def check_isolation(podman, host_output, case, workers, sentinel_bytes, stock_sha256):
    sentinel = case / "known-credential"
    if host_output("cat", "--", str(sentinel)) != sentinel_bytes:
        raise RuntimeError("credential sentinel must exist on the physical host")
    private = Path(os.fsdecode(host_output("realpath", "-e", "--", str(case))).rstrip("\n"))
    for item in workers:
        name = item["Name"].lstrip("/")
        container = item["Id"]
        for mount in item["Mounts"]:
            if mount.get("Source"):
                source = Path(os.fsdecode(host_output("realpath", "-m", "--", mount["Source"])).rstrip("\n"))
                if private.is_relative_to(source) or source.is_relative_to(private):
                    raise RuntimeError("fixture source or credential sentinel is reachable through a mount")
        env = set(item["Config"]["Env"])
        if any(value.startswith(("ANTHROPIC_", "CLAUDE_CODE_OAUTH_TOKEN=", "OPENAI_API_KEY=")) for value in env):
            raise RuntimeError("unexpected provider credential environment")
        command = ('test ! -e "$1" && test ! -e "$HOME/.local/share/opencode/auth.json"'
                   ' && test ! -e "$HOME/.claude/.credentials.json"')
        if name == "oc-agent":
            version = podman("exec", container, "/usr/local/bin/opencode", "--version").stdout.strip()
            if version not in (b"2.3.0", b"opencode v2.3.0"):
                raise RuntimeError("the worker does not contain the pinned OpenCode version")
            measured = podman("exec", container, "sha256sum", "/usr/local/bin/opencode").stdout.split()
            if not measured or measured[0] != stock_sha256.encode("ascii"):
                raise RuntimeError("the worker binary differs from the sealed stock digest")
            if "OPENCODE_DISABLE_CLAUDE_CODE=true" not in env:
                raise RuntimeError("native Claude integration is enabled")
            command += ' && test "$(cat "$2")" = "synthetic Claude picker job data"'
        else:
            command += ' && test ! -e "$2"'
        podman("exec", container, "sh", "-c", command, "--", str(sentinel), "/sandbox/construct/job.txt")


def require_clean_engine(podman, devbox_id):
    containers = podman("ps", "-a", "--no-trunc", "--format", "{{.ID}}").stdout.decode("ascii").splitlines()
    if devbox_id is not None:
        devbox = _inspect(podman, "container", devbox_id)
        if devbox["Id"] != devbox_id or devbox["Name"].lstrip("/") != "devbox" or not devbox["State"]["Running"]:
            raise ValueError("the exact devbox baseline container is unverified")
    if containers != ([devbox_id] if devbox_id else []):
        raise ValueError("the dedicated fixture engine has unexpected containers")
    for command in (("pod", "ps", "-q"), ("volume", "ls", "-q"), ("secret", "ls", "-q")):
        if podman(*command).stdout.strip():
            raise ValueError("the dedicated fixture engine has existing pods, volumes, or secrets")


def _evidence_bytes(path, limit=32768):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("invalid case evidence file")
        raw = source.read(limit + 1)
        if len(raw) != info.st_size:
            raise ValueError("case evidence changed during readback")
    return raw


def _read_json(path):
    raw = _evidence_bytes(path)
    return json.loads(raw, object_pairs_hook=_unique_members), raw


def _unique_members(pairs):
    parsed = dict(pairs)
    if len(parsed) != len(pairs):
        raise ValueError("duplicate case record field")
    return parsed


def read_case_plan(path):
    if not path.is_absolute() or path != path.resolve(strict=True):
        raise ValueError("use the absolute, controller-staged case plan")
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        expected_type = stat.S_ISREG if part == path else stat.S_ISDIR
        if info.st_uid != 0 or info.st_mode & 0o022 or not expected_type(info.st_mode):
            raise ValueError("case plan must be staged in a root-controlled directory")
    return _read_json(path)


def validate_case_plan(plan, digest, config_digests):
    if (
        type(plan) is not dict or set(plan) != PLAN_KEYS
        or not isinstance(plan["case"], str) or plan["case"] not in CASES
    ):
        raise ValueError("invalid case plan")
    initial, target = CASES[plan["case"]]
    if (
        not _full_id(plan["clone_id"]) or not isinstance(plan["run_id"], str) or not RUN_ID.fullmatch(plan["run_id"])
        or not isinstance(plan["boot_id"], str) or not BOOT_ID.fullmatch(plan["boot_id"])
        or not _full_id(digest) or plan["archive_sha256"] != digest
        or plan["config_digest"] != config_digests[initial]
        or not _full_id(plan["stock_sha256"]) or not _full_id(plan["seal_sha256"])
        or type(plan["images"]) is not dict or set(plan["images"]) != set(IMAGE_ROLES)
        or not all(_full_id(image) for image in plan["images"].values())
    ):
        raise ValueError("case plan does not bind the exact source, launch or stock pins")
    devbox = plan["devbox_id"]
    if (devbox is not None and not _full_id(devbox)) or plan["baseline"] != (
        EMPTY_BASELINE | {"containers": [devbox] if devbox else []}
    ):
        raise ValueError("case plan does not bind a fresh fixture baseline")
    return initial, target


def verify_retirement(podman, placement, devbox):
    retired = (placement["worker"], *placement["relays"].values())
    for container in retired:
        if podman("container", "exists", "--", container, check=False).returncode != 1:
            raise RuntimeError("the exact fixture worker or relay did not retire")
    commands = {
        "containers": ("ps", "-a", "--no-trunc", "--format", "{{.ID}}"),
        "pods": ("pod", "ps", "--no-trunc", "--format", "{{.ID}}"),
        "volumes": ("volume", "ls", "-q"),
        "secrets": ("secret", "ls", "-q"),
    }
    observed = {key: sorted(podman(*args).stdout.decode("ascii").splitlines()) for key, args in commands.items()}
    remaining = [placement["infra"], placement["chromium"]]
    if devbox:
        remaining.append(devbox)
    if observed != {
        "containers": sorted(remaining), "pods": [placement["pod"]],
        "volumes": ["oc-chrome", "oc-openai-home"], "secrets": [],
    }:
        raise RuntimeError("Unexpected retained fixture engine inventory")
    pod = _inspect(podman, "pod", placement["pod"])
    pod_members = [entry["Id"] for entry in pod["Containers"]]
    if pod["Id"] != placement["pod"] or Counter(pod_members) != Counter(remaining[:2]):
        raise RuntimeError("Fixture retained unrelated pod members")
    return observed


def record_evidence(case, plan, placement, inventory):
    artifacts = {name: hashlib.sha256(_evidence_bytes(case / name)).hexdigest() for name in ARTIFACT_NAMES}
    with (case / "case-result.json").open("x", encoding="ascii") as stream:
        json.dump({"plan": plan, "placement": placement, "inventory": inventory, "artifacts": artifacts}, stream,
                  sort_keys=True)
        stream.write("\n")


def verify_matrix(roots):
    """Reconcile three copied guest bundles against independent outer receipts."""
    cases, runs, clones, boots, pods = set(), set(), set(), set(), set()
    stock = None
    for root in roots:
        result, raw = _read_json(root / "case-result.json")
        outer, _ = _read_json(root / "outer-receipt.json")
        plan = result["plan"]
        recorded_plan, plan_bytes = _read_json(root / "case-plan.json")
        seal_sha256 = hashlib.sha256(_evidence_bytes(root / "guest-seal.json")).hexdigest()
        pinned = (plan["archive_sha256"], plan["stock_sha256"], plan["images"])
        if stock is None:
            stock = pinned
        if pinned != stock or seal_sha256 != plan["seal_sha256"]:
            raise ValueError("fixture cases use different source or stock pins, or lack their own seal")
        if plan != recorded_plan or outer != {
            "case": plan["case"], "run_id": plan["run_id"], "clone_id": plan["clone_id"], "boot_id": plan["boot_id"],
            "result_sha256": hashlib.sha256(raw).hexdigest(), "seal_sha256": plan["seal_sha256"],
            "plan_sha256": hashlib.sha256(plan_bytes).hexdigest(),
            "verified_cleanup": True, "stopped_or_discarded": True,
        } or outer["verified_cleanup"] is not True or outer["stopped_or_discarded"] is not True:
            raise ValueError("crossed or incomplete fixture case evidence")
        for item, seen in ((plan["case"], cases), (plan["run_id"], runs), (plan["clone_id"], clones),
                           (plan["boot_id"], boots), (result["placement"]["pod"], pods)):
            if item in seen:
                raise ValueError("duplicate or reused fixture case baseline")
            seen.add(item)
        if type(result["artifacts"]) is not dict or set(result["artifacts"]) != set(ARTIFACT_NAMES):
            raise ValueError("missing or unexpected fixture case artifact")
        for name, digest in result["artifacts"].items():
            if hashlib.sha256(_evidence_bytes(root / name)).hexdigest() != digest:
                raise ValueError("fixture case artifact does not match its receipt")
    if cases != CASES.keys():
        raise ValueError("missing or unexpected named picker case")


def run(archive, digest, plan_path):
    account = pwd.getpwuid(os.geteuid())
    if account.pw_name != ACCOUNT or os.geteuid() == 0 or os.getuid() != os.geteuid():
        raise ValueError("run only from the dedicated unprivileged Claude picker guest account")
    home = Path(account.pw_dir).resolve(strict=True)
    os.chdir("/")  # host-spawn must start from a cwd visible on the physical host
    plan, plan_bytes = read_case_plan(plan_path)
    with archive.open("rb") as stream:
        files = project(stream.read(MAX_ARCHIVE + 1), digest)
    if Path(__file__).read_bytes() != files[DRIVER]:
        raise ValueError("running guest driver differs from the reviewed archive")

    case = home / ".oc-claude-picker"
    case.mkdir(mode=0o700)
    mirror = case / "source"
    prepare_source(mirror, files)
    sys.path.insert(0, str(mirror))
    from oc_openai.managed.runtime import check_devbox, check_host, host_output, podman
    from oc_providers.config import _open_trusted_dir, hash_providers_config_bytes
    from oc_providers.claude_picker_fixture import AUDIT_NAME, CONFIGS, CONFIG_DIGESTS, MODEL, PROMPT

    initial, target = validate_case_plan(plan, digest, CONFIG_DIGESTS)
    check_devbox()
    check_host()
    actual_boot = host_output("/usr/bin/cat", "/proc/sys/kernel/random/boot_id").decode("ascii").strip()
    if actual_boot != plan["boot_id"] or host_output("/usr/sbin/getenforce").strip() != b"Enforcing":
        raise ValueError("case plan refers to a different boot or SELinux is not enforcing")
    require_clean_engine(podman, plan["devbox_id"])
    with (case / "case-plan.json").open("xb") as stream:
        stream.write(plan_bytes)
    sandbox = home / "opencode-sandbox"
    sandbox.mkdir(mode=0o700)
    workspace = sandbox / "construct"
    workspace.mkdir(mode=0o700)
    (workspace / "job.txt").write_bytes(JOB_BYTES)
    sentinel = case / "known-credential"
    sentinel_bytes = SENTINEL_BYTES + b" " + plan["run_id"].encode("ascii") + b"\n"
    with os.fdopen(os.open(sentinel, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(sentinel_bytes)
    config_root = home / ".config/oc-sandbox"
    config_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = _open_trusted_dir(config_root, sandbox=sandbox)
    if descriptor is None:
        raise ValueError("trusted config directory unavailable")
    try:
        raw_config = CONFIGS[initial].encode("ascii")
        if hash_providers_config_bytes(raw_config) != plan["config_digest"]:
            raise ValueError("case configuration differs from its frozen digest")
        fd = os.open("providers.toml", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=descriptor)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw_config)
    finally:
        os.close(descriptor)
    env = {"HOME": str(home), "TERM": "xterm-256color", "LANG": "C.UTF-8", "PATH": "/usr/bin:/bin",
           "OC_CHROMIUM_MODE": "headless"}
    for key in ("CONTAINER_ID", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):
        if key in os.environ:
            env[key] = os.environ[key]
    terminal = Terminal(case, workspace, mirror / "oc-sandbox", env)
    try:
        initial_model = f"{initial.replace('/', '--')}/{MODEL}"
        confirmation = terminal.wait(
            lambda view: f"Initial active model: {initial_model}" in view and "Start interactive" in view,
            "case-bound foreground confirmation", timeout=240,
        )
        (case / "confirmation.txt").write_text(confirmation, encoding="utf-8")
        terminal.key("y", "Enter")
        terminal.wait(lambda view: composer_shows(view, initial), "stock Full startup", timeout=600)
        placement, workers = check_placement(podman, plan["images"])
        check_isolation(podman, host_output, case, workers, sentinel_bytes, plan["stock_sha256"])
        if podman("volume", "exists", "--", "oc-home", check=False).returncode != 1:
            raise RuntimeError("managed launch touched the legacy oc-home volume")
        audit_path = case / AUDIT_NAME
        check_attempts(audit_path, [])
        capture_picker(terminal, case, initial, target)
        check_attempts(audit_path, [])
        pane = submit_refusal(terminal, audit_path, PROMPT, target)
        (case / "refusal.txt").write_text(pane, encoding="utf-8")
        quit_cleanly(terminal)
        inventory = verify_retirement(podman, placement, plan["devbox_id"])
        check_retired_attempts(audit_path, expected_attempts(target))
        record_evidence(case, plan, placement, inventory)
    finally:
        terminal.close()
    print(f"Verified in-guest case {plan['case']} for archive {digest}.")
    print("Save its evidence and independently verify guest cleanup and stop before counting the case.")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("archive", type=Path, nargs="?")
    parser.add_argument("sha256", nargs="?")
    parser.add_argument("--case-plan", type=Path)
    parser.add_argument("--verify-matrix", type=Path, nargs=3, metavar="BUNDLE")
    args = parser.parse_args()
    if args.verify_matrix is not None:
        if args.archive is not None or args.sha256 is not None or args.case_plan is not None:
            parser.error("matrix verification takes only the three evidence bundles")
        verify_matrix(args.verify_matrix)
        print("Verified all three stopped or discarded named-picker case bundles.")
    else:
        if args.archive is None or not _full_id(args.sha256) or args.case_plan is None:
            parser.error("a reviewed source archive, SHA-256, and controller-staged case plan are required")
        run(args.archive, args.sha256, args.case_plan)


if __name__ == "__main__":
    main()
