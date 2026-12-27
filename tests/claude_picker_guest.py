"""Run the Claude picker with refused slots through a projected public launcher in a disposable guest."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import pwd
import re
import subprocess
import sys
import tarfile
import time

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
STOCK_MODEL_LABEL = "opal-v2"
PICKER_TITLE = "Select model"
CONNECT_TITLE = "Connect an integration"
CLAUDE_ROW = f"{STOCK_MODEL_LABEL} - claude/personal"
OTHER_ROW = f"{STOCK_MODEL_LABEL} - openai/personal"
CLAUDE_PROVIDER = "Claude Subscription (claude/personal)"
OTHER_PROVIDER = "ChatGPT Subscription (openai/personal)"
MAX_ARCHIVE = 32 * 1024 * 1024
MAX_SOURCE = 1024 * 1024
JOB_BYTES = b"synthetic Claude picker job data\n"
SENTINEL_BYTES = b"synthetic Claude picker credential sentinel\n"
ID_FORMAT = re.compile(r"[0-9a-f]{64}")
AUDIT_SLOTS = ("claude--personal", "openai--personal")
FALSE_SELECTION_ATTEMPTS = [
    {"slot": AUDIT_SLOTS[1], "kind": "ordinary"},
    {"slot": AUDIT_SLOTS[1], "kind": "title"},
]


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
            self.call("new-session", "-d", "-x", "155", "-y", "46", "-c", str(cwd))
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


def picker_rows(pane):
    lines = [line.strip() for line in pane.splitlines() if line.strip()]
    for index, line in enumerate(lines):
        if re.fullmatch(r"Select model\s+esc", line):
            # The next nonempty line is the query, even when it mirrors a result.
            return [option.removeprefix("● ") for option in lines[index + 2:]
                    if option.removeprefix("● ") in (CLAUDE_ROW, OTHER_ROW)]
    return []


def composer_shows(pane, provider):
    return PICKER_TITLE not in pane and any(
        f" · {STOCK_MODEL_LABEL}" in line and provider in line for line in pane.splitlines()
    )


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


def capture_picker(terminal, case):
    terminal.wait(lambda pane: composer_shows(pane, CLAUDE_PROVIDER), "default Claude composer", timeout=600)
    choose_slash_command(terminal, "/connect")
    terminal.wait(lambda pane: CONNECT_TITLE in pane and "No integrations available" in pane, "empty /connect")
    terminal.key("Escape")
    terminal.wait(lambda pane: CONNECT_TITLE not in pane and composer_shows(pane, CLAUDE_PROVIDER), "dismissed /connect")

    terminal.key("C-x", "m")
    rows = {CLAUDE_ROW, OTHER_ROW}
    panel = terminal.wait(lambda pane: set(picker_rows(pane)) == rows, "both qualified rows")
    (case / "picker.txt").write_text(panel, encoding="utf-8")
    terminal.type(STOCK_MODEL_LABEL)
    panel = terminal.wait(
        lambda pane: any(line.strip() == STOCK_MODEL_LABEL for line in pane.splitlines())
        and set(picker_rows(pane)) == rows, "the shared query and both named results",
    )
    (case / "picker-search.txt").write_text(panel, encoding="utf-8")
    terminal.key("Escape")
    terminal.wait(lambda pane: composer_shows(pane, CLAUDE_PROVIDER), "cancelled picker query")

    for label, row, provider in (
        ("claude/personal", CLAUDE_ROW, CLAUDE_PROVIDER), ("openai/personal", OTHER_ROW, OTHER_PROVIDER),
    ):
        terminal.key("C-x", "m")
        terminal.wait(lambda pane: PICKER_TITLE in pane, "reopened picker")
        terminal.type(label)
        terminal.wait(
            lambda pane: picker_rows(pane) == [row] and any(line.strip() == label for line in pane.splitlines()),
            f"exact filtered {label} row",
        )
        terminal.key("Enter")
        panel = terminal.wait(lambda pane: composer_shows(pane, provider), f"selected {label} composer")
        if "Select variant" in panel:
            terminal.key("Escape")
            panel = terminal.wait(lambda pane: "Select variant" not in pane, "dismissed variant picker")
        (case / f"selected-{label.replace('/', '--')}.txt").write_text(panel, encoding="utf-8")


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


def check_retired_attempts(audit_path, expected):
    check_attempts(audit_path, expected)
    for slot in AUDIT_SLOTS:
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


def submit_false_selection(terminal, audit_path, prompt):
    terminal.type(prompt)
    terminal.key("Enter")
    pane = terminal.wait(lambda view: "Synthetic slot openai--personal refused." in view,
                         "the alternate slot's inference refusal")
    terminal.wait(lambda _: read_attempts(audit_path) == FALSE_SELECTION_ATTEMPTS,
                  "both alternate-slot journal records")
    return pane


def quit_cleanly(terminal):
    choose_slash_command(terminal, "/exit")
    terminal.wait(lambda _: terminal.dead(), "normal launcher exit")
    status = terminal.call("display-message", "-p", "#{pane_dead_status}").strip()
    if status != "0":
        raise RuntimeError(f"the public launcher failed (exit {status!r})")


def _inspect(podman, kind, target):
    return json.loads(podman(kind, "inspect", target, "--format", "{{json .}}").stdout)


def check_isolation(podman, host_output, case):
    sentinel = case / "known-credential"
    if host_output("cat", "--", str(sentinel)) != SENTINEL_BYTES:
        raise RuntimeError("credential sentinel must exist on the physical host")
    private = Path(os.fsdecode(host_output("realpath", "-e", "--", str(case))).rstrip("\n"))
    ids = []
    for name in ("oc-agent", "oc-relay-0", "oc-relay-1"):
        item = _inspect(podman, "container", name)
        container = item["Id"]
        if not ID_FORMAT.fullmatch(container) or not item["State"]["Running"]:
            raise RuntimeError("fixture did not identify an exact running container")
        ids.append(container)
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
            if item["Config"]["Labels"].get("oc.ui_mode") != "full":
                raise RuntimeError("selected container is not the managed Full OpenCode worker")
            version = podman("exec", container, "/usr/local/bin/opencode", "--version").stdout.strip()
            if version not in (b"2.3.0", b"opencode v2.3.0"):
                raise RuntimeError("the worker does not contain the pinned OpenCode version")
            if "OPENCODE_DISABLE_CLAUDE_CODE=true" not in env:
                raise RuntimeError("native Claude integration is enabled")
            command += ' && test "$(cat "$2")" = "synthetic Claude picker job data"'
        else:
            command += ' && test ! -e "$2"'
        podman("exec", container, "sh", "-c", command, "--", str(sentinel), "/sandbox/construct/job.txt")
    return ids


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


def run(archive, digest, devbox_id=None):
    account = pwd.getpwuid(os.geteuid())
    if account.pw_name != ACCOUNT or os.geteuid() == 0 or os.getuid() != os.geteuid():
        raise ValueError("run only from the dedicated unprivileged Claude picker guest account")
    home = Path(account.pw_dir).resolve(strict=True)
    os.chdir("/")  # host-spawn must start from a cwd visible on the physical host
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
    from oc_providers.config import _open_trusted_dir
    from oc_providers.claude_picker_fixture import AUDIT_NAME, CONFIG, MODEL, PROMPT

    check_devbox()
    check_host()
    require_clean_engine(podman, devbox_id)
    sandbox = home / "opencode-sandbox"
    sandbox.mkdir(mode=0o700)
    workspace = sandbox / "construct"
    workspace.mkdir(mode=0o700)
    (workspace / "job.txt").write_bytes(JOB_BYTES)
    sentinel = case / "known-credential"
    with os.fdopen(os.open(sentinel, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(SENTINEL_BYTES)
    config_root = home / ".config/oc-sandbox"
    config_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = _open_trusted_dir(config_root, sandbox=sandbox)
    if descriptor is None:
        raise ValueError("trusted config directory unavailable")
    try:
        fd = os.open("providers.toml", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=descriptor)
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            stream.write(CONFIG)
    finally:
        os.close(descriptor)
    env = {"HOME": str(home), "TERM": "xterm-256color", "LANG": "C.UTF-8", "PATH": "/usr/bin:/bin",
           "OC_CHROMIUM_MODE": "headless"}
    for key in ("CONTAINER_ID", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):
        if key in os.environ:
            env[key] = os.environ[key]
    terminal = Terminal(case, workspace, mirror / "oc-sandbox", env)
    try:
        terminal.wait(lambda view: f"Initial active model: claude--personal/{MODEL}" in view
                      and "Start interactive" in view, "foreground Claude confirmation", timeout=240)
        terminal.key("y", "Enter")
        terminal.wait(lambda view: composer_shows(view, CLAUDE_PROVIDER), "stock Full startup", timeout=600)
        ids = check_isolation(podman, host_output, case)
        (case / "managed-ids.json").write_text(json.dumps(ids) + "\n", encoding="ascii")
        audit_path = case / AUDIT_NAME
        check_attempts(audit_path, [])
        capture_picker(terminal, case)
        check_attempts(audit_path, [])
        pane = submit_false_selection(terminal, audit_path, PROMPT)
        (case / "false-selection.txt").write_text(pane, encoding="utf-8")
        quit_cleanly(terminal)
        for container in ids:
            if podman("container", "exists", "--", container, check=False).returncode != 1:
                raise RuntimeError("the exact fixture worker or relay did not retire")
        check_retired_attempts(audit_path, FALSE_SELECTION_ATTEMPTS)
    finally:
        terminal.close()
    print(f"Verified stock Full Claude picker and false-selection refusal for archive {digest}.")
    print("Save the evidence and dispose of the dedicated guest engine before treating the run as complete.")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("archive", type=Path)
    parser.add_argument("sha256")
    parser.add_argument("--devbox-id", help="exact dedicated devbox full ID when it uses the same Podman engine")
    args = parser.parse_args()
    if args.devbox_id is not None and not ID_FORMAT.fullmatch(args.devbox_id):
        parser.error("a complete devbox container ID is required")
    if not ID_FORMAT.fullmatch(args.sha256):
        parser.error("a reviewed source archive SHA-256 is required")
    run(args.archive, args.sha256, args.devbox_id)


if __name__ == "__main__":
    main()
