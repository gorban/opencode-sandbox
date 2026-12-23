#!/usr/bin/env python3
"""Measure synthetic stock picker refresh and session restart on loopback only."""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import select
import shutil
import socket
import subprocess
import tempfile
import time


SCOPES = ("claude--personal", "google--personal", "claude--personal")
PROMPTS = ("Fixture A first turn", "Fixture B middle turn", "Fixture A final turn")
MODEL = "opal-v2"
CONFIG_FILE = "/config/opencode.json"
PROJECTION = Path("/projection")
PUBLISHED = PROJECTION / "config/opencode.json"
STAGING = PROJECTION / "staging/pending.json"
PICKER = "Select model"
WORKSPACE_MARKER = "synthetic workspace continuity\n"


def history(epoch):
    messages = []
    for prompt in PROMPTS[:epoch - 1]:
        messages.extend([["user", prompt], ["assistant", "ok"]])
    return [*messages, ["user", PROMPTS[epoch - 1]]]


def target(epoch):
    return f"/{epoch}/{SCOPES[epoch - 1]}/v1/chat/completions"


def transcript(messages):
    # Keep only exact fixture content. Any other non-system content fails the gate.
    result = []
    if not isinstance(messages, list) or len(messages) > 16:
        return result
    marker_text = {*PROMPTS, "ok"}
    for entry in messages:
        if not isinstance(entry, dict):
            result.append(["unexpected", "unexpected"])
            continue
        role, content = entry.get("role"), entry.get("content")
        if role == "system":
            continue
        result.append([role if role in ("user", "assistant") else "unexpected",
                       content if isinstance(content, str) and content in marker_text else "unexpected"])
    return result


def recorder(picker):
    class Recorder(picker.Fake):
        def arrive(self, method, request_target):
            with self.lock:
                event = {"method": method[:32], "target": request_target[:160], "epoch": self.allow}
                if len(self.events) < 16:
                    self.events.append(event)
                return self.generation, event

        def complete(self, arrival, authorization, payload):
            generation, event = arrival
            messages = transcript(payload.get("messages"))
            model = payload.get("model")
            tools = bool(payload.get("tools") or payload.get("tool_choice"))
            with self.lock:
                epoch = self.allow
                accepted = (
                    epoch is not None and generation == self.generation
                    and event["method"] == "POST" and event["target"] == target(epoch)
                    and model == MODEL and messages == history(epoch) and not tools
                    and payload.get("stream") is True and authorization == picker.FIXTURE_AUTH
                )
                event.update(model=model if model == MODEL else None, messages=messages,
                             tools=tools, accepted=accepted)
                if accepted:
                    self.allow = None
                return accepted

    return Recorder()


def publish(picker, epoch):
    scope = SCOPES[epoch - 1]
    config = picker.config(picker.PORT)
    provider = config["providers"][scope]
    provider["models"] = {MODEL: provider["models"][MODEL]}
    provider["settings"]["baseURL"] = f"http://127.0.0.1:{picker.PORT}/{epoch}/{scope}/v1"
    config["providers"] = {scope: provider}
    config["model"] = f"{scope}/{MODEL}"
    config["policies"] = [row for row in config["policies"] if row["resource"] in ("*", scope)]
    with STAGING.open("x", encoding="ascii") as pending:
        json.dump(config, pending)
    STAGING.chmod(0o400)
    STAGING.replace(PUBLISHED)


def frontend(picker, profile, mode, single_file, *args):
    command = picker.frontend(profile, mode)
    bind = command.index("/config")
    if single_file:
        command[bind:bind + 2] = [str(PUBLISHED), CONFIG_FILE]
    else:
        command[bind] = str(PUBLISHED.parent)
    command.insert(command.index("--") + 2, "--standalone")
    return [*command, *args]


def catalog_rows(picker, screen):
    # Mini keeps earlier assistant model attributions above the picker.
    return picker.rows(screen.partition(PICKER)[2])


def picker_screen(picker, terminal, mode):
    if mode == "full":
        terminal.key("C-x", "m")
    else:
        terminal.key("C-p")
        terminal.await_screen(lambda screen: "Commands" in screen, "Mini command palette")
        terminal.type("Switch model")
        terminal.await_screen(lambda screen: "Switch model" in screen, "Mini Switch model command")
        terminal.key("Enter")
    return terminal.await_screen(lambda screen: catalog_rows(picker, screen), f"{mode} picker")


def dismiss(terminal):
    terminal.key("Escape")
    terminal.await_screen(lambda screen: PICKER not in screen, "picker closed")


def stock_pid(picker, terminal):
    """Return the outer-namespace PID of the stock frontend, below tmux's pane."""
    frontier = [int(terminal.run("display-message", "-p", "#{pane_pid}"))]
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        pending = frontier.copy()
        while pending:
            pid = pending.pop(0)
            proc = Path("/proc") / str(pid)
            try:
                if (proc / "cmdline").read_bytes().split(b"\0", 1)[0] == picker.OPENCODE.encode():
                    return pid
                pending.extend(int(child) for child in
                               (proc / "task" / str(pid) / "children").read_text().split())
            except (FileNotFoundError, ProcessLookupError):
                continue
        time.sleep(0.08)
    raise RuntimeError("cannot identify stock frontend below the pane")


def session_id(picker, profile, env, single_file):
    result = subprocess.run(
        frontend(picker, profile, "full", single_file, "session", "list", "--format", "json"),
        env=env, check=True, capture_output=True, text=True, timeout=10,
    )
    sessions = json.loads(result.stdout)
    picker.require(len(sessions) == 1 and re.fullmatch(r"ses_[a-zA-Z0-9]+", sessions[0]["id"]),
                   "expected one exact persisted OpenCode session")
    return sessions[0]["id"]


def single_file_control(picker, terminal, mode, expected, check_reload):
    time.sleep(5)
    picker.require(catalog_rows(picker, terminal.screen()) == [expected], "open picker changed on file bind")
    dismiss(terminal)
    reopened = picker_screen(picker, terminal, mode)
    picker.require(catalog_rows(picker, reopened) == [expected], "reopened picker changed on file bind")
    outcome = {"stale_after_seconds": 5, "stale_after_reopen": True}
    if check_reload:
        dismiss(terminal)
        terminal.key("C-p")
        terminal.await_screen(lambda screen: "commands" in screen.lower(), "Full command palette")
        terminal.type("Reload")
        terminal.await_screen(lambda screen: "Reload configuration" in screen, "Full reload command")
        terminal.key("Enter")
        terminal.await_screen(lambda screen: "Reload configuration" not in screen, "reload command accepted")
        time.sleep(3)
        screenshot = picker_screen(picker, terminal, mode)
        picker.require(catalog_rows(picker, screenshot) == [expected], "explicit reload changed a pinned file mount")
        outcome["stale_after_full_reload"] = True
    return outcome


def assert_workspace(picker, marker, identity):
    info = marker.stat()
    picker.require((info.st_dev, info.st_ino) == identity and marker.read_text() == WORKSPACE_MARKER,
                   "fixture workspace changed unexpectedly")


def retire(picker, terminal, pidfd):
    try:
        terminal.close()
        picker.require(select.select([pidfd], [], [], 3)[0], "stock frontend survived retirement")
    finally:
        os.close(pidfd)


def run_case(picker, mode, single_file):
    label = {scope: picker.CATALOG[scope][MODEL] for scope in SCOPES}
    profile = Path(picker.OUTPUT) / f"{mode}-{int(single_file)}"
    profile.mkdir(mode=0o700)
    env = picker.environment(profile)
    marker = Path(picker.WORKSPACE) / "fixture-marker"
    info = marker.stat()
    identity = (info.st_dev, info.st_ino)
    saved_session = None
    steps = []
    transitions = []
    fake = recorder(picker)
    with fake, picker.serving(fake):
        publish(picker, 1)
        terminal = picker.Terminal(env, frontend(picker, profile, mode, single_file))
        pidfd = None
        try:
            terminal.await_screen(lambda screen: "ctrl+p" in screen.lower(), "initial composer")
            pid = stock_pid(picker, terminal)
            pidfd = os.pidfd_open(pid)
            screen = picker_screen(picker, terminal, mode)
            for epoch, scope in enumerate(SCOPES, 1):
                picker.require(catalog_rows(picker, screen) == [label[scope]], "stock picker row mismatch")
                terminal.key("Enter")
                selection = terminal.await_screen(lambda screen: PICKER not in screen, "selected picker row")
                if "Select variant" in selection:
                    terminal.key("Escape")
                    terminal.await_screen(lambda screen: "Select variant" not in screen, "composer")
                fake.mark(f"epoch-{epoch}", epoch)
                terminal.type(PROMPTS[epoch - 1])
                terminal.key("Enter")

                def complete(screen, expected_epoch=epoch):
                    answers = sum(bool(re.match(r"^\s*ok(?:\s{2,}|$)", line)) for line in screen.splitlines())
                    return answers == expected_epoch and all(prompt in screen for prompt in PROMPTS[:expected_epoch])

                terminal.await_screen(complete, f"visible settled fixture turn {epoch}")
                fake.mark("closed")
                assert_workspace(picker, marker, identity)
                steps.append({"epoch": epoch, "stock_pid": pid, "picker_row": label[scope],
                              "visible_prompts": list(PROMPTS[:epoch]), "visible_ok_count": epoch})
                if epoch == 3:
                    break
                old = picker_screen(picker, terminal, mode)
                picker.require(catalog_rows(picker, old) == [label[scope]], "unexpected pre-switch picker")
                started = time.monotonic()
                publish(picker, epoch + 1)
                next_row = label[SCOPES[epoch]]
                if not single_file:
                    screen = terminal.await_screen(
                        lambda screen, expected_row=next_row: catalog_rows(picker, screen) == [expected_row],
                        "open picker refresh", 5,
                    )
                    picker.require(stock_pid(picker, terminal) == pid and
                                   not select.select([pidfd], [], [], 0)[0], "stock process unexpectedly changed")
                    transitions.append({"from": epoch, "open_picker_refresh_s": round(time.monotonic() - started, 3)})
                    continue
                outcome = single_file_control(picker, terminal, mode, label[scope], mode == "full")
                retired_pid, retired_fd = pid, pidfd
                retired_terminal, terminal, pidfd = terminal, None, None
                retire(picker, retired_terminal, retired_fd)
                found = session_id(picker, profile, env, single_file)
                picker.require(saved_session in (None, found), "session identity changed before restart")
                saved_session = found
                terminal = picker.Terminal(env, frontend(picker, profile, mode, single_file, "--session", found))
                terminal.await_screen(complete, "restored settled fixture transcript")
                pid = stock_pid(picker, terminal)
                pidfd = os.pidfd_open(pid)
                picker.require(pid != retired_pid, "restart did not get a different stock PID")
                screen = picker_screen(picker, terminal, mode)
                transitions.append({"from": epoch, **outcome, "retired_pid": retired_pid,
                                    "replacement_pid": pid, "explicit_session_id": found})
        finally:
            if terminal is not None:
                if pidfd is None:
                    terminal.close()
                else:
                    retire(picker, terminal, pidfd)
        final_session = session_id(picker, profile, env, single_file)
        picker.require(saved_session in (None, final_session), "final session identity changed")
    expected = [{"method": "POST", "target": target(epoch), "epoch": epoch, "model": MODEL,
                 "messages": history(epoch), "tools": False, "accepted": True} for epoch in range(1, 4)]
    requests = fake.snapshot()
    picker.require(requests == expected, f"unexpected synthetic request log: {requests}")
    return {"mode": mode, "projection": "file" if single_file else "directory", "turns": steps,
            "transitions": transitions, "session_id": final_session,
            "workspace_marker": {"device": identity[0], "inode": identity[1],
                                 "bytes": WORKSPACE_MARKER, "unchanged": True},
            "requests": requests}


def isolated(picker):
    picker.require({name for _, name in socket.if_nameindex()} == {"lo"}, "loopback-only network required")
    version_root = Path(picker.OUTPUT) / "version"
    version_root.mkdir(mode=0o700)
    version_env = picker.environment(version_root)
    version = subprocess.check_output([picker.OPENCODE, "--version"], env=version_env, text=True, timeout=10).strip()
    picker.require(version == "opencode v2.3.0", f"unexpected version: {version}")
    (Path(picker.WORKSPACE) / "fixture-marker").write_text(WORKSPACE_MARKER)
    cases = [run_case(picker, mode, single_file) for single_file in (False, True) for mode in ("full", "mini")]
    print(json.dumps({
        "version": version, "sha256": picker.SHA256, "interfaces": ["lo"],
        "unrun": ["stale epoch replay", "request held across grant change"],
        "cases": cases,
    }, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path)
    args = parser.parse_args()
    earlier = Path(__file__).resolve().parents[2] / "i4/model-picker/probe.py"
    spec = importlib.util.spec_from_file_location("earlier_picker_probe", earlier)
    picker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(picker)
    account = Path(pwd.getpwuid(os.getuid()).pw_dir)
    source = args.binary or account / ".cache/oc-sandbox/fixtures/opencode-2.3.0"
    with tempfile.TemporaryDirectory(prefix="oc-stock-switch-") as scratch:
        root = Path(scratch)
        for leaf in ("program", "projection", "projection/config", "projection/staging", "output", "workspace"):
            (root / leaf).mkdir(mode=0o700)
        picker.seed(source, root / "program/opencode")
        shutil.copyfile(earlier, root / "program/probe.py")
        shutil.copyfile(Path(__file__), root / "program/switch.py")
        command = [
            "/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session",
            # BWRAP_STAGING is the fixture's private mode-0700, unshared directory.
            "--proc", "/proc", "--dev", "/dev", "--perms", "0700", "--dir", picker.BWRAP_STAGING,
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib64", "/lib64",
            "--ro-bind", str(root / "program"), "/program",
        ]
        for leaf in ("projection", "output", "workspace"):
            command.extend(["--bind", str(root / leaf), f"/{leaf}"])
        command.extend(["--chdir", "/workspace", "--", "/usr/bin/python3", "-IB", "-c",
                        "import sys; sys.path.insert(0, '/program'); import probe, switch; switch.isolated(probe)"])
        subprocess.run(command, env=picker.ENV, check=True, timeout=180)


if __name__ == "__main__":
    main()
