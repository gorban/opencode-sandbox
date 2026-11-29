#!/usr/bin/env python3
"""Persist and verify the host-side recovery hold for a new managed launch."""

from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys

INSTANCE = re.compile(r"[a-z0-9-]{1,24}", re.ASCII)
TOKEN = re.compile(r"[0-9a-f]{32}", re.ASCII)
FULL_ID = re.compile(r"[0-9a-f]{64}", re.ASCII)
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
RECEIPT_SUFFIX = ".launch-rollback"
PODMAN = "/usr/bin/podman"
FORMAT = "--format"
SIDECAR_IDENTITY = (
    '{{.Id}} {{.Pod}} {{.Name}} {{index .Config.Labels "oc.sandbox"}} '
    '{{index .Config.Labels "oc.instance"}} {{index .Config.Labels "oc.launch"}} '
    '{{index .Config.Labels "oc.role"}}'
)
READ_OPERATIONS = {
    "pod": ("pod", "inspect", FORMAT, "{{json .}}", "--"),
    "sidecar": ("container", "inspect", FORMAT, SIDECAR_IDENTITY, "--"),
    "sidecar-list": ("ps", "-a", "--no-trunc", FORMAT, "json", "--filter"),
}


def _directory_identity(fd, parent, component):
    info = os.fstat(fd)
    named = os.stat(component, dir_fd=parent, follow_symlinks=False)
    sticky = info.st_uid in (0, 65534) and info.st_mode & stat.S_ISVTX
    if (not os.path.samestat(info, named) or not stat.S_ISDIR(named.st_mode)
            or (info.st_uid not in (0, os.geteuid()) and not sticky)
            or (info.st_mode & 0o022 and not sticky)):
        raise ValueError("unsafe recovery directory")


@contextmanager
def receipt_directory(state, *, sync_ancestors=False):
    """Walk pinned directories from the durable filesystem root."""
    if not state.startswith("/") or os.path.normpath(state) != state or state == "/":
        raise ValueError("invalid recovery state path")
    parts = [*state[1:].split("/"), "worktrees"]
    with ExitStack() as owners:
        current = os.open("/", DIRECTORY_FLAGS)
        owners.callback(os.close, current)
        ancestry = []
        for component in parts:
            try:
                child = os.open(component, DIRECTORY_FLAGS, dir_fd=current)
            except FileNotFoundError:
                yield None
                return
            owners.callback(os.close, child)
            _directory_identity(child, current, component)
            ancestry.append((child, current, component))
            current = child
        info = os.fstat(current)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("recovery directory is not private")
        if sync_ancestors:
            # A directory left by an interrupted install still needs its parent entry synced.
            for child, parent, component in reversed(ancestry):
                os.fsync(parent)
                _directory_identity(child, parent, component)
        yield current


def _read_entry(directory, name):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        named = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or not os.path.samestat(info, named) or info.st_size > 256):
            raise ValueError("unsafe recovery receipt")
        data = source.read(257)
        if len(data) != info.st_size:
            raise ValueError("recovery receipt changed during readback")
        return data, info


def _verify_entry(directory, name, expected, original=None):
    actual, info = _read_entry(directory, name)
    if actual != expected or (original is not None and not os.path.samestat(info, original)):
        raise ValueError("recovery receipt failed exact readback")


def _write_entry(directory, name, data):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=directory)
    with os.fdopen(fd, "wb") as output:
        output.write(data)
        output.flush()
        os.fsync(fd)
        return os.fstat(fd)


def _publish(directory, name, payload, previous):
    if previous is None:
        # The canonical entry is the hold even if the first write is interrupted.
        info = _write_entry(directory, name, payload)
    else:
        _verify_entry(directory, name, previous)
        temporary = ".launch-rollback-" + secrets.token_hex(16)
        try:
            info = _write_entry(directory, temporary, payload)
            os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        finally:
            try:
                os.unlink(temporary, dir_fd=directory)
            except FileNotFoundError:
                pass
    os.fsync(directory)
    _verify_entry(directory, name, payload, info)


def _check(directory, instance):
    if directory is None:
        return 0
    if instance == "*":
        return int(any(name.endswith(RECEIPT_SUFFIX) for name in os.listdir(directory)))
    try:
        os.stat(instance + RECEIPT_SUFFIX, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return 0
    return 1


def _trusted_podman():
    # Check the physical host path without following links into another tree.
    for parent in Path(PODMAN).parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("unsafe host Podman directory")
    info = os.stat(PODMAN, follow_symlinks=False)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
            or info.st_mode & 0o022 or not os.access(PODMAN, os.X_OK)):
        raise ValueError("unsafe host Podman executable")
    return PODMAN


def _host_podman(args, stdout):
    return subprocess.run(
        ["/usr/bin/timeout", "--kill-after=1s", "8s", _trusted_podman(), "--remote=false", *args],
        stdin=subprocess.DEVNULL, stdout=stdout, check=False, env={**os.environ, "PATH": "/usr/bin:/bin"},
    )


def _read_probe(operation, value):
    selector = READ_OPERATIONS.get(operation)
    identity = FULL_ID.fullmatch(value)
    if selector is None or identity is None:
        raise ValueError("invalid cleanup probe")
    target = identity.group()
    if operation == "sidecar-list":
        target = f"id=^{target}$"
    return _host_podman([*selector, target], None).returncode


def _podman_result(command, target, token):
    if not FULL_ID.fullmatch(target):
        raise ValueError("invalid cleanup identity")
    if command == "sidecar":
        selector = ["rm", "-f", "--filter", f"id=^{target}$", "--filter", f"label=oc.launch={token}"]
    elif command == "pod":
        selector = ["pod", "rm", "--", target]
    elif command == "exists":
        selector = ["pod", "exists", "--", target]
    else:
        raise ValueError("invalid cleanup command")
    result = _host_podman(selector, subprocess.DEVNULL)
    code = result.returncode if result.returncode >= 0 else 128 - result.returncode
    print(f"COMPLETE {code}", flush=True)
    return 0


def _apply_bound_action(directory, name, intent, token, mode, args):
    if not args or not FULL_ID.fullmatch(args[0]):
        raise ValueError("invalid recovery pod identity")
    pod_id, *rest = args
    bound = intent[:-1] + f" {pod_id}\n".encode("ascii")
    if mode == "bind" and not rest:
        _publish(directory, name, bound, intent)
    elif mode == "clear" and not rest:
        _verify_entry(directory, name, bound)
        os.unlink(name, dir_fd=directory)
        os.fsync(directory)
    elif mode == "run" and len(rest) == 2:
        command, target = rest
        if command in {"pod", "exists"} and target != pod_id:
            raise ValueError("pod removal target does not match receipt")
        _verify_entry(directory, name, bound)
        return _podman_result(command, target, token)
    else:
        raise ValueError("invalid recovery action")
    return 0


def main(args):
    if args[:1] == ["probe"]:
        if len(args) != 3:
            raise ValueError("invalid cleanup probe")
        return _read_probe(args[1], args[2])
    mode, directory_path, instance, *values = args
    if mode == "check" and not values and (instance == "*" or INSTANCE.fullmatch(instance)):
        with receipt_directory(directory_path) as directory:
            return _check(directory, instance)
    if not INSTANCE.fullmatch(instance) or len(values) < 2:
        raise ValueError("invalid recovery instance")
    pod, token, *rest = values
    expected_pod = "oc" if instance == "default" else f"oc-{instance}"
    if pod != expected_pod or not TOKEN.fullmatch(token):
        raise ValueError("invalid recovery intent")
    intent = f"1 {instance} {pod} {token}\n".encode("ascii")
    name = instance + RECEIPT_SUFFIX
    with receipt_directory(directory_path, sync_ancestors=(mode == "intent")) as directory:
        if directory is None:
            raise ValueError("recovery state is missing")
        if mode == "intent" and not rest:
            _publish(directory, name, intent, None)
            return 0
        return _apply_bound_action(directory, name, intent, token, mode, rest)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError) as exc:
        print(f"could not verify launch recovery state: {exc}", file=sys.stderr)
        sys.exit(2)
