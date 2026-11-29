#!/usr/bin/env python3
"""Opt-in enforcing-rootless test for the prepared route's original TCP handoff."""

import argparse
import json
import os
from pathlib import Path
import secrets
import select
import socket
import subprocess
import sys
import tempfile
import time

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from oc_openai.managed.runtime import SHARED_TMP, host_output
from oc_providers import worker_handoff

PYTHON_IMAGE = (
    "docker.io/library/python:3.12-alpine@sha256:"
    "6d43704baacd1bfbe7c295d7f13079d5d8104ed33568873133f8fc69980419df"
)
CONTROL_PATH = "/run/oc-fixture.sock"
PORT = 8401
REQUEST = b"local synthetic request"
REPLY = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"


def podman(*args: str) -> str:
    result = subprocess.run(["podman", *args], text=True, capture_output=True, timeout=30, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"Podman {args[0]} failed (status {result.returncode})")
    return result.stdout.strip()


def inspect_container(container: str) -> dict:
    details, = json.loads(podman("inspect", "--type", "container", container))
    if details.get("Id") != container:
        raise RuntimeError("Podman inspected a different container")
    return details


def read_source() -> str:
    # The pinned minimal relay image has no checkout mount. The exact, stdlib-only
    # wire implementation plus this fixture entry point is its command argument.
    return Path(worker_handoff.__file__).read_text(encoding="utf-8")


def relay_command(binding: worker_handoff.WorkerHandoffBinding, key: bytes) -> list[str]:
    source = read_source() + f"""
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
    listener.bind(("127.0.0.1", {PORT}))
    listener.listen(1)
    listener.settimeout(45)
    print("bound", flush=True)
    client, _ = listener.accept()
    with client, socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as control:
        control.settimeout(5)
        control.connect({CONTROL_PATH!r})
        send_original_worker(control, client, {binding!r}, {key!r}, deadline=time.monotonic() + 5)
"""
    return ["python3", "-IB", "-c", source]


def worker_command() -> list[str]:
    return ["python3", "-IB", "-c", f"""
import socket
with socket.create_connection(("127.0.0.1", {PORT}), timeout=8) as connection:
    connection.sendall({REQUEST!r})
    with connection.makefile("rb") as response:
        if response.read() != {REPLY!r}:
            raise SystemExit(1)
"""]


def create_container(pod: str, label: str, mount: str | None, command: list[str]) -> str:
    options = ["-v", mount] if mount else []
    return podman(
        "create", "--pull=never", "--pod", pod, "--read-only", "--user=0:0", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--security-opt", f"label=level:{label}",
        "--ipc=private", "--pid=private", "--http-proxy=false", "--image-volume=ignore",
        *options, PYTHON_IMAGE, *command,
    )


def require_ready(container: str) -> dict:
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        if podman("logs", container) == "bound":
            return inspect_container(container)
        time.sleep(0.05)
    raise TimeoutError("The fixture relay did not confirm its local port")


def relay_credentials(details: dict, path: Path, relay_label: str, command: list[str]) -> tuple[int, int, int]:
    mount, = details["Mounts"]
    if (mount["Source"] != str(path) or mount["Destination"] != CONTROL_PATH or mount["RW"]
            or not {"nosuid", "nodev", "noexec"} <= set(mount["Options"])):
        raise RuntimeError("The relay socket mount differs from the fixture contract")
    if details["Config"]["Cmd"] != command:
        raise RuntimeError("The inspected relay command differs from the fixture command")
    pid = details["State"]["Pid"]
    process_label = Path(f"/proc/{pid}/attr/current").read_text().strip("\x00\n")
    socket_label = os.getxattr(path, "security.selinux").rstrip(b"\0").decode("ascii")
    if (process_label != details["ProcessLabel"] or not process_label.endswith(f":{relay_label}")
            or socket_label != details["MountLabel"] or not socket_label.endswith(f":{relay_label}")):
        raise RuntimeError("The effective relay process or socket label was not confirmed")
    return (pid, os.getuid(), os.getgid())


def verify_handoff(root: Path) -> None:
    binding = worker_handoff.WorkerHandoffBinding("google--fixture", "worker-fixture", "relay-fixture", PORT)
    key = secrets.token_bytes(32)
    path = root / "owner.sock"
    categories = secrets.SystemRandom().sample(range(1024), 4)
    relay_categories = sorted(categories[:2])
    worker_categories = sorted(categories[2:])
    relay_label = f"s0:c{relay_categories[0]},c{relay_categories[1]}"
    worker_label = f"s0:c{worker_categories[0]},c{worker_categories[1]}"
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
        listener.bind(str(path))
        path.chmod(0o600)
        listener.listen(1)
        listener.settimeout(15)
        pod = podman("pod", "create", "--network=none", "--share=net")
        try:
            command = relay_command(binding, key)
            relay = create_container(pod, relay_label, f"{path}:{CONTROL_PATH}:ro,Z,nosuid,nodev,noexec", command)
            worker = create_container(pod, worker_label, None, worker_command())
            worker_details = inspect_container(worker)
            if worker_details["Mounts"] or not worker_details["ProcessLabel"].endswith(f":{worker_label}"):
                raise RuntimeError("The synthetic worker's separate mount and label were not confirmed")
            podman("start", relay)
            credentials = relay_credentials(require_ready(relay), path, relay_label, command)
            with os.fdopen(os.pidfd_open(credentials[0]), "rb") as relay_process:
                podman("start", worker)
                if select.select([relay_process], [], [], 0)[0]:
                    raise RuntimeError("The verified relay process exited before handoff")
                control, _peer = listener.accept()
                with control, worker_handoff.receive_original_worker(
                    control, binding, key, relay_credentials=credentials, deadline=time.monotonic() + 8,
                ) as client:
                    client.settimeout(5)
                    with client.makefile("rb") as request:
                        if request.read(len(REQUEST)) != REQUEST:
                            raise RuntimeError("The original worker bytes did not reach the owner")
                    client.sendall(REPLY)
            if podman("wait", worker) != "0" or podman("wait", relay) != "0":
                raise RuntimeError("The worker or relay did not complete the synthetic handoff")
        finally:
            podman("pod", "rm", "--force", pod)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true", help="Run against the enforcing rootless Podman host")
    if not parser.parse_args().run:
        parser.error("use --run to run the throwaway Podman fixture")
    if podman("info", "--format", "{{.Host.Security.Rootless}} {{.Host.Security.SELinuxEnabled}}") != "true true":
        raise RuntimeError("The fixture requires rootless Podman with SELinux")
    enforce_file = Path("/sys/fs/selinux/enforce")
    enforce = (
        enforce_file.read_bytes() if enforce_file.exists()
        else host_output("cat", str(enforce_file))
    )
    if enforce.strip() != b"1":
        raise RuntimeError("The fixture requires enforcing SELinux")
    podman("image", "exists", PYTHON_IMAGE)
    with tempfile.TemporaryDirectory(prefix="oc-handoff-", dir=SHARED_TMP) as root:
        verify_handoff(Path(root))
    print("Original TCP handoff passed through the sole SELinux-labeled socket mount. Test resources removed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
