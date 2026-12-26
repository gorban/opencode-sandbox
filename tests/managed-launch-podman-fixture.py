#!/usr/bin/env python3
"""Stateful Podman stub for the shell managed-launch rollback regressions."""

import hashlib
import json
import os
from pathlib import Path
import signal
import sys
import time


def ident(name):
    return hashlib.sha256(name.encode("ascii")).hexdigest()


def full_label(args):
    return dict(args[index + 1].split("=", 1) for index, arg in enumerate(args) if arg == "--label")


def matching(rows, value):
    return next((item for item in rows if value in (item["Name"], item["Id"])), None)


def main(args):
    home = Path(os.environ["HOME"])
    store = home / "stub-pods"
    store.mkdir(exist_ok=True)
    pods = []
    for path in store.glob("oc*.json"):
        try:
            raw = path.read_text()
        except FileNotFoundError:
            # Another instance may be listed just before its rollback removes it.
            continue
        pods.append(json.loads(raw))
    mode = (home / "rollback-mode").read_text().strip()

    def save(pod):
        temporary = store / f".{os.getpid()}.pending"
        temporary.write_text(json.dumps(pod))
        temporary.replace(store / (pod["Name"] + ".json"))

    members = [(pod, ctr) for pod in pods for ctr in pod["Containers"]]
    if args[:2] == ["pod", "ls"]:
        if "--format" in args and "json" in args:
            print(json.dumps([{**pod, "Status": "Running"} for pod in pods]))
            return 0
        if mode not in {"inspect-failed", "empty-inventory"}:
            print(*[pod["Name"] for pod in pods], sep="\n")
        return 0
    if args[:2] == ["pod", "exists"]:
        if mode == "retained-pod" and (home / "pod-remove-attempted").exists():
            return 0
        return int(matching(pods, args[-1]) is None)
    if args[:2] == ["pod", "create"]:
        name = args[args.index("--name") + 1]
        if mode == "group-signal" and os.environ.get("STUB_SAME_INSTANCE") == "1":
            (home / "same-create-attempt").touch()
            return 38
        if mode == "group-signal" and name == "oc-parallel":
            (home / "other-create-attempt").touch()
        infra = {"Id": ident(name + "-infra"), "Name": name + "-infra", "Labels": {}}
        pod = {
            "Id": ident(name), "Name": name, "InfraContainerID": infra["Id"],
            "Labels": full_label(args), "Containers": [infra],
        }
        save(pod)
        print(pod["Id"])
        return 0
    if args[:2] == ["pod", "inspect"]:
        options = args[2:]
        fmt = options[options.index("--format") + 1]
        selector = options[0] if options[0] != "--format" else options[-1]
        pod = matching(pods, selector)
        if pod is None:
            return 1
        if fmt == "{{json .}}":
            if mode == "inspect-failed":
                return 125
            if mode == "collision" and (home / "placement-arrived").exists():
                pod["Id"] = ident("another-pod")
            pod["NumContainers"] = len(pod["Containers"])
            if mode == "foreign" and (home / "placement-arrived").exists():
                pod["Containers"].append({"Id": ident("foreign"), "Name": "foreign", "Labels": {}})
                pod["NumContainers"] += 1
            print(json.dumps(pod))
        elif fmt == "{{.Id}}":
            print(pod["Id"])
        elif fmt == "{{.InfraContainerID}}":
            print(pod["InfraContainerID"])
        elif fmt == '{{json .InfraConfig.PortBindings}}':
            print("{}")
        elif fmt.startswith("{{range .Containers}}"):
            print(*[ctr["Name"] for ctr in pod["Containers"]], sep="\n")
        elif fmt.startswith("{{index .Labels"):
            print(pod["Labels"].get(fmt.split('"')[1], ""))
        else:
            return 1
        return 0
    if args[:2] == ["pod", "rm"]:
        pod = matching(pods, args[-1])
        if pod is None or len(pod["Containers"]) != 1 or "-f" in args or "--force" in args:
            return 125
        if mode == "retained-pod":
            (home / "pod-remove-attempted").touch()
        else:
            (store / (pod["Name"] + ".json")).unlink()
        return 0
    if args[:2] == ["pod", "ps"]:
        selected = [pod for pod in pods if f'id=^{pod["Id"]}$' in args]
        print(json.dumps(selected))
        return 0
    if args[:2] in (["container", "exists"], ["container", "inspect"]):
        selector = args[-1]
        found = next(((pod, ctr) for pod, ctr in members if matching((ctr,), selector)), None)
        if found is None:
            return 1
        if args[1] == "exists":
            return 0
        pod, ctr = found
        labels = ctr["Labels"]
        fmt = args[args.index("--format") + 1]
        if fmt == "{{.Image}}":
            print("b" * 64)
        elif fmt == "{{.Pod}}":
            print(pod["Id"])
        elif fmt == "{{.State.Status}}":
            print("running")
        elif fmt == "{{.State.Pid}}":
            print("4242")
        elif fmt == "{{.NetworkSettings.SandboxKey}}":
            print("/run/user/1000/netns/stub")
        elif fmt.startswith("{{.Id}} {{.Pod}}"):
            print(ctr["Id"], pod["Id"], ctr["Name"],
                  *(labels.get(label, "") for label in ("oc.sandbox", "oc.instance", "oc.launch", "oc.role")))
        elif fmt.startswith("{{index .Config.Labels"):
            print(labels.get(fmt.split('"')[1], ""))
        else:
            return 1
        return 0
    if args[:2] == ["run", "-d"] and "--pod" in args:
        pod = matching(pods, args[args.index("--pod") + 1])
        if pod is None:
            return 125
        name = args[args.index("--name") + 1]
        ctr = {"Id": ident(name), "Name": name, "Labels": full_label(args)}
        pod["Containers"].append(ctr)
        save(pod)
        if mode == "group-signal" and ctr["Name"] == "oc-chromium":
            (home / "chromium-started").touch()
            time.sleep(30)
        print(ctr["Id"])
        return 125 if mode == "chromium-failed" else 0
    if args[:2] == ["image", "exists"] and args[-1] == "fixture":
        return 0
    if args[:2] == ["image", "inspect"] and args[-1] in ("fixture", ident("fixture")):
        fmt = args[args.index("--format") + 1]
        if fmt == "{{.Id}}":
            print(ident("fixture"))
            return 0
        if fmt == "{{json .Config}}":
            print(json.dumps({
                "Env": ["PG_MAJOR=19", "PGDATA=/var/lib/postgresql/19/docker"],
                "Volumes": {"/var/lib/postgresql": {}},
            }))
            return 0
    if args[:2] == ["volume", "exists"] and args[-1] == "oc-pg" and mode == "partial":
        return 1
    if args[0] == "rm" and "--filter" in args:
        if mode == "group-signal":
            (home / "cleanup-started").touch()
            deadline = time.monotonic() + 7
            while not (home / "cleanup-continue").exists() and time.monotonic() < deadline:
                time.sleep(.02)
        if mode == "remove-failed":
            os.kill(int((home / "launcher-pid").read_text()), signal.SIGTERM)
            return 125
        for pod, ctr in members:
            if f'id=^{ctr["Id"]}$' in args and f'label=oc.launch={ctr["Labels"].get("oc.launch")}' in args:
                if mode == "partial" and ctr["Name"] == "oc-postgres":
                    return 125
                pod["Containers"].remove(ctr)
                save(pod)
        return 0
    if args[0] == "ps" and "--filter" in args:
        print(json.dumps([ctr for _, ctr in members if f'id=^{ctr["Id"]}$' in args]))
        return 0
    return 100  # Dispatch all other commands through the existing scratch stubs.


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
