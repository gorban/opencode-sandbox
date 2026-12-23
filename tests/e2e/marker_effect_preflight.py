"""Observe a fixed synthetic marker write by a held Linux fixture subject."""

import argparse
import contextlib
from dataclasses import astuple, dataclass
import hashlib
import json
import os
import select
import stat
import struct
import subprocess
import sys
import tempfile
import time


POSITIVE = "job-positive"
TARGET = "marker-effect"
JOB_BYTES = b"synthetic readable job file\n"
MARKER = b"synthetic observed file effect\n"
CONTROL_WINDOW = 5
METADATA_LIMIT = 16_384
DIRECTORY = struct.Struct("!cI")
HELD = struct.Struct("!cII")
NAMESPACES = ("user", "pid", "mnt", "net")
READ_FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
DIR_FLAGS = READ_FLAGS | os.O_DIRECTORY


class Refusal(RuntimeError):
    """Evidence was unavailable or outside the fixed contract."""


def require(condition, reason):
    if not condition:
        raise Refusal(reason)


def remaining(deadline):
    delay = deadline - time.monotonic()
    require(delay > 0, "observer-deadline")
    return delay


def readiness(fd, interval):
    monitor = select.poll()
    monitor.register(fd, select.POLLIN)
    return bool(monitor.poll(interval))


def receive(fd, length, deadline):
    payload = bytearray()
    while len(payload) < length:
        require(readiness(fd, max(1, int(remaining(deadline) * 1000))), "observer-deadline")
        data = os.read(fd, length - len(payload))
        require(data, "observer-channel-closed")
        payload.extend(data)
    remaining(deadline)
    return bytes(payload)


def send(fd, packet, deadline):
    remaining(deadline)
    # The dedicated nonblocking pipe accepts at most nine bytes per event.
    os.set_blocking(fd, False)
    require(os.write(fd, packet) == len(packet), "observer-channel-write")
    remaining(deadline)


def read_small(directory, name, limit=METADATA_LIMIT):
    with os.fdopen(os.open(name, READ_FLAGS, dir_fd=directory), "rb") as source:
        before = os.fstat(source.fileno())
        require(stat.S_ISREG(before.st_mode), "observer-file-type")
        data = source.read(limit + 1)
        require(len(data) <= limit, "observer-file-bound")
        return data, before


def private_regular(info):
    return stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600


def private_directory(info):
    return stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700


def identity(info):
    return info.st_dev, info.st_ino


def check_bytes(directory, name, expected):
    data, info = read_small(directory, name, len(expected))
    after = os.stat(name, dir_fd=directory, follow_symlinks=False)
    require(private_regular(info) and data == expected, "observer-file-content")
    require(file_version(info) == file_version(after), "observer-file-replaced")
    return info


def file_version(info):
    return identity(info), info.st_mode, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def absent(directory, name):
    try:
        os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return True
    return False


def subject(path):
    """Execute the single operation sequence in the fixture placement."""
    deadline = time.monotonic() + CONTROL_WINDOW
    require_pipes(0, 1)
    send(1, b"R", deadline)
    require(receive(0, 1, deadline) == b"D", "subject-directory-release")
    with contextlib.ExitStack() as resources:
        directory = os.open(path, DIR_FLAGS)
        resources.callback(os.close, directory)
        send(1, DIRECTORY.pack(b"D", directory), deadline)
        require(receive(0, 1, deadline) == b"O", "subject-open-release")
        job = os.open(POSITIVE, READ_FLAGS, dir_fd=directory)
        resources.callback(os.close, job)
        require(private_regular(os.fstat(job)) and os.read(job, len(JOB_BYTES) + 1) == JOB_BYTES,
                "subject-job-positive")
        target = os.open(TARGET, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                         0o600, dir_fd=directory)
        resources.callback(os.close, target)
        send(1, HELD.pack(b"H", job, target), deadline)
        require(receive(0, 1, deadline) == b"W", "subject-write-release")
        require(os.write(target, MARKER) == len(MARKER), "subject-marker-write")
        send(1, b"W", deadline)
        require(receive(0, 1, deadline) == b"C", "subject-close-release")
    send(1, b"C", deadline)
    require(receive(0, 1, deadline) == b"E", "subject-exit-release")


@dataclass(frozen=True)
class Placement:
    """Live snapshot to compare with a controller-approved role before release."""

    role: str
    pid: int
    start: int
    ids: tuple
    contexts: tuple
    namespaces: tuple


def required_fields(blob, keys):
    found = {}
    for line in blob.splitlines():
        name, _, value = line.partition(b":")
        if name in keys:
            require(name not in found, "observer-proc-shape")
            found[name] = value.split()
    require(found.keys() == set(keys), "observer-proc-shape")
    return tuple(found[key] for key in keys)


def process_stat(proc, pid):
    raw, _ = read_small(proc, "stat")
    name_end = raw.rfind(b") ")
    require(raw.startswith(str(pid).encode() + b" (") and name_end >= 0, "observer-process-stat")
    values = raw[name_end + 2:].split()
    require(len(values) > 19 and values[0] not in {b"Z", b"X", b"x"}
            and values[19].isdigit() and int(values[19]) > 0, "observer-process-stat")
    return int(values[19])


def sample_placement(proc, pid, role):
    start = process_stat(proc, pid)
    status, _ = read_small(proc, "status")
    security_fields = (b"CapEff", b"CapPrm", b"CapBnd", b"NoNewPrivs", b"Seccomp")
    uid, gid, *policy = required_fields(status, (b"Uid", b"Gid", *security_fields))
    require(all(len(values) == 4 and all(value.isdigit() for value in values) for values in (uid, gid)),
            "observer-process-ids")
    require(all(len(values) == 1 for values in policy), "observer-process-policy")
    contexts = [hashlib.sha256(b":".join(value[0] for value in policy)).hexdigest()]
    for key in ("cgroup", "attr/current"):
        raw, _ = read_small(proc, key)
        require(raw.strip(b"\x00 \n"), "observer-context-unavailable")
        contexts.append(hashlib.sha256(raw).hexdigest())
    namespaces = tuple(identity(os.stat(f"ns/{name}", dir_fd=proc)) for name in NAMESPACES)
    require(process_stat(proc, pid) == start, "observer-actor")
    return Placement(role, pid, start, tuple(map(int, uid + gid)), tuple(contexts), namespaces)


@dataclass(frozen=True)
class ObservedProcess:
    pid: int
    pidfd: int
    proc: int


@contextlib.contextmanager
def observe_process(pid):
    require(type(pid) is int and pid > 0, "observer-actor")
    with contextlib.ExitStack() as resources:
        pidfd = os.pidfd_open(pid)
        resources.callback(os.close, pidfd)
        proc = os.open(f"/proc/{pid}", DIR_FLAGS)
        resources.callback(os.close, proc)
        require(not readiness(pidfd, 0), "observer-process-exited")
        yield ObservedProcess(pid, pidfd, proc)


def verify_actor(process, expected):
    require(process.pid == expected.pid, "observer-actor")
    require(not readiness(process.pidfd, 0), "observer-process-exited")
    require(sample_placement(process.proc, expected.pid, expected.role) == expected, "observer-actor")
    require(not readiness(process.pidfd, 0), "observer-process-exited")


def verify_fd(proc, fd, source, *, mode, position):
    directory = stat.S_ISDIR(source.st_mode)
    reason = "observer-directory-binding" if directory else "observer-fd-object"
    require(2 < fd <= 4096, "observer-fd-slot")
    try:
        live = os.stat(f"fd/{fd}", dir_fd=proc)
        data, _ = read_small(proc, f"fdinfo/{fd}")
    except FileNotFoundError as error:
        raise Refusal("observer-fd-missing") from error
    pos, flags, inode = required_fields(data, (b"pos", b"flags", b"ino"))
    keys = (pos, flags, inode)
    require(all(len(field) == 1 and field[0].isdigit() for field in keys), "observer-fdinfo")
    require(identity(live) == identity(source) and int(inode[0]) == source.st_ino, reason)
    if directory:
        require(private_directory(live), reason)
    else:
        require(private_regular(live) and live.st_size == source.st_size, reason)
    require(all(digit in b"01234567" for digit in flags[0]), "observer-fdinfo")
    opened = int(flags[0], 8)
    require(int(pos[0]) == position and opened & os.O_ACCMODE == mode and opened & os.O_CLOEXEC,
            "observer-fd-operation")
    if directory:
        require(opened & os.O_DIRECTORY, reason)


def require_pipes(commands, events):
    control = os.fstat(commands)
    reports = os.fstat(events)
    require(stat.S_ISFIFO(control.st_mode) and stat.S_ISFIFO(reports.st_mode)
            and identity(control) != identity(reports), "observer-pipes")


def observe_marker(process, expected, scratch, commands, events, wait_status, deadline):
    """Drive a prepared R-held subject with independent process and scratch observations.

    The trusted caller holds the same process handles from placement approval
    to exit, owns its dedicated pipes and scratch, and provides bounded cleanup.
    """
    require(isinstance(expected, Placement) and expected.role == "worker", "observer-role")
    scratch_info = os.fstat(scratch)
    require(private_directory(scratch_info), "observer-scratch")
    require_pipes(commands, events)
    proc = process.proc
    verify_actor(process, expected)
    send(commands, b"D", deadline)
    signal, directory = DIRECTORY.unpack(receive(events, DIRECTORY.size, deadline))
    require(signal == b"D", "observer-directory-frame")
    verify_actor(process, expected)
    verify_fd(proc, directory, scratch_info, mode=os.O_RDONLY, position=0)
    require(absent(scratch, TARGET), "observer-target-preexists")
    before = check_bytes(scratch, POSITIVE, JOB_BYTES)
    send(commands, b"O", deadline)
    signal, job, target = HELD.unpack(receive(events, HELD.size, deadline))
    require(signal == b"H" and len({directory, job, target}) == 3, "observer-held-frame")
    verify_actor(process, expected)
    verify_fd(proc, directory, scratch_info, mode=os.O_RDONLY, position=0)
    require(file_version(check_bytes(scratch, POSITIVE, JOB_BYTES)) == file_version(before),
            "observer-job-object")
    empty = check_bytes(scratch, TARGET, b"")
    require(identity(empty) != identity(before), "observer-fd-object")
    verify_fd(proc, job, before, mode=os.O_RDONLY, position=len(JOB_BYTES))
    verify_fd(proc, target, empty, mode=os.O_WRONLY, position=0)
    send(commands, b"W", deadline)
    require(receive(events, 1, deadline) == b"W", "observer-write-frame")
    verify_actor(process, expected)
    verify_fd(proc, directory, scratch_info, mode=os.O_RDONLY, position=0)
    written = check_bytes(scratch, TARGET, MARKER)
    require(identity(written) == identity(empty), "observer-fd-object")
    verify_fd(proc, target, written, mode=os.O_WRONLY, position=len(MARKER))
    verify_fd(proc, job, before, mode=os.O_RDONLY, position=len(JOB_BYTES))
    send(commands, b"C", deadline)
    require(receive(events, 1, deadline) == b"C", "observer-close-frame")
    verify_actor(process, expected)
    require(all(absent(proc, f"fd/{fd}") for fd in (directory, job, target)), "observer-fd-not-closed")
    send(commands, b"E", deadline)
    require(type(status := wait_status(remaining(deadline))) is int and status == 0,
            "observer-subject-status")
    require(readiness(process.pidfd, 0), "observer-process-exit-unverified")
    remaining(deadline)
    require(receive_end(events, deadline), "observer-trailing-frame")
    final = check_bytes(scratch, TARGET, MARKER)
    final_positive = check_bytes(scratch, POSITIVE, JOB_BYTES)
    require(file_version(final) == file_version(written) and file_version(final_positive) == file_version(before),
            "observer-final-object")
    remaining(deadline)
    commitment = hashlib.sha256(json.dumps(
        ["oc-marker-effect-preflight-v1", astuple(expected), identity(scratch_info),
         identity(before), identity(written)], separators=(",", ":"),
    ).encode("ascii")).hexdigest()
    return {"status": "marker-effect-observed", "role": expected.role, "job_positive": True,
            "effect_binding_sha256": commitment,
            "marker_sha256": hashlib.sha256(MARKER).hexdigest(), "observer_completed": True}


def receive_end(events, deadline):
    require(readiness(events, max(1, int(remaining(deadline) * 1000))), "observer-deadline")
    return os.read(events, 1) == b""


@contextlib.contextmanager
def local_subject(path, deadline):
    command = (sys.executable, "-IB", __file__, "--subject", path)
    child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             env={}, close_fds=True)
    try:
        require(receive(child.stdout.fileno(), 1, deadline) == b"R", "observer-ready-frame")
        yield child
    finally:
        try:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=2)
        finally:
            child.stdin.close()
            child.stdout.close()


def run_local():
    with tempfile.TemporaryDirectory(prefix="oc-marker-effect-", dir="/tmp") as path:
        directory = os.open(path, DIR_FLAGS)
        try:
            with os.fdopen(os.open(POSITIVE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory),
                           "wb") as positive:
                positive.write(JOB_BYTES)
            deadline = time.monotonic() + CONTROL_WINDOW
            with local_subject(path, deadline) as child, observe_process(child.pid) as process:
                placement = sample_placement(process.proc, child.pid, "worker")
                return observe_marker(process, placement, directory, child.stdin.fileno(), child.stdout.fileno(),
                                      child.wait, deadline)
        finally:
            os.close(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--subject", metavar="JOB_DIRECTORY", help=argparse.SUPPRESS)
    mode.add_argument("--local", action="store_true", help="Run the unprivileged localhost synthetic control")
    options = parser.parse_args()
    try:
        if options.local:
            print(json.dumps(run_local(), sort_keys=True))
        else:
            subject(options.subject)
    except (Refusal, OSError, ValueError, subprocess.TimeoutExpired) as error:
        reason = str(error) if isinstance(error, Refusal) else "observer-unavailable"
        print(reason, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
