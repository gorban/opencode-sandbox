#!/usr/bin/python3
"""Explicit offline Linux qualification in an isolated delegated systemd scope."""

from array import array
from contextlib import ExitStack, suppress
import ctypes
import mmap
import os
from pathlib import Path
import select
import shutil
import socket
import signal
import stat
import subprocess
import sys
import tempfile
import time
from uuid import uuid4


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from oc_claude.native_dispatch import OfflineAuthorization, identity, live, pidfd_pid, pipe_identity
from oc_claude.native_text import (
    HolderRefused, MAX_LINE, MAX_STDERR, MAX_STDOUT, native_user_frame, require, verify_init, verify_turn,
)


PROFILE = b"offline-only-credential"
CASES = {
    "ordinary": 0, "invalid": 1, "nonzero": 1, "detached": 1, "blocked": -signal.SIGKILL,
    "registration": -signal.SIGKILL, "checkpoint": -signal.SIGKILL, "checkpoint-stop": 1, "custodian-exit": 1,
}


def checked_until(test, deadline, allowed=lambda: True):
    while not test():
        require(time.monotonic() < deadline and allowed())
        time.sleep(0.01)


def bounded_receive(sock, deadline):
    require(select.select([sock], [], [], max(0, deadline - time.monotonic()))[0])
    data = sock.recv(256)
    require(data and len(data) < 256)
    return data


def freeze_fd(path, flags, mode):
    fd = os.open(path, flags | os.O_NOFOLLOW)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != mode:
        os.close(fd)
        raise HolderRefused()
    return fd


def layout(root, native):
    for item in ("pivot", "journal"):
        (root / item).mkdir(mode=0o700)
    profile = root / "profile"
    profile.write_bytes(PROFILE)
    profile.chmod(0o400)
    require(native.stat().st_nlink == 1)


class Leaf:
    def __init__(self, stack, parent, name):
        self.path = parent / name
        self.path.mkdir(mode=0o700)
        self.root = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, self.root)
        self.events = os.open("cgroup.events", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=self.root)
        stack.callback(os.close, self.events)
        self.procs = os.open("cgroup.procs", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=self.root)
        stack.callback(os.close, self.procs)
        self.kill_fd = os.open("cgroup.kill", os.O_WRONLY | os.O_NOFOLLOW, dir_fd=self.root)
        stack.callback(os.close, self.kill_fd)
        self.membership = "/" + str(self.path.relative_to("/sys/fs/cgroup"))

    def empty(self):
        return b"populated 0" in os.pread(self.events, 256, 0).splitlines()

    def pids(self):
        raw = os.pread(self.procs, 4096, 0)
        require(len(raw) < 4096)
        return {int(pid) for pid in raw.splitlines()}

    def kill(self):
        require(os.write(self.kill_fd, b"1") == 1)

    def member(self, process):
        return process.joinpath("cgroup").read_text().splitlines() == [f"0::{self.membership}"]


def proc_fields(path):
    return dict(line.split(":\t", 1) for line in path.read_text().splitlines()
                if ":\t" in line)


def put_uid_map(process):
    (process / "uid_map").write_text(f"0 {os.geteuid()} 1\n")
    (process / "setgroups").write_text("deny\n")
    (process / "gid_map").write_text(f"0 {os.getegid()} 1\n")


def mounts(process, native_identity, profile_identity):
    # Only the private tmpfs and two read-only single-file binds can be present.
    table = {}
    for row in process.joinpath("mountinfo").read_text().splitlines():
        left, right = row.split(" - ", 1)
        head, tail = left.split(), right.split()
        table[head[4]] = (set(head[5].split(",")), tail[0])
    require(set(table) == {"/", "/native", "/profile"})
    require(table["/"][1] == "tmpfs" and {"nosuid", "nodev", "noexec"} <= table["/"][0])
    require({"ro", "nosuid", "nodev"} <= table["/native"][0] and "noexec" not in table["/native"][0])
    require({"ro", "nosuid", "nodev", "noexec"} <= table["/profile"][0])
    require(identity(process.joinpath("root/native").stat()) == native_identity)
    require(identity(process.joinpath("root/profile").stat()) == profile_identity)


def process_evidence(process, leaf, fd_ids, *, checkpoint):
    require(leaf.member(process))
    status = proc_fields(process / "status")
    require(status["Uid"].split() == [str(os.geteuid())] * 4 and
            status["Gid"].split() == [str(os.getegid())] * 4)
    require(status["NSpid"].split()[-1] == "1" and status["NoNewPrivs"] == "1" and status["Seccomp"] == "2")
    require(all(int(status[f"Cap{capability}"], 16) == 0 for capability in ("Inh", "Prm", "Eff", "Bnd", "Amb")))
    require(all(process.joinpath("ns", name).stat().st_ino != Path("/proc/self/ns", name).stat().st_ino
                for name in ("mnt", "pid", "net", "user", "cgroup", "uts", "ipc")))
    require(os.readlink(process / "cwd") == "/state")
    require({int(item.name) for item in process.joinpath("fd").iterdir()} == set(fd_ids))
    for fd, (expected, access) in fd_ids.items():
        require(identity(process.joinpath("fd", str(fd)).stat()) == expected)
        info = dict(line.split(":\t", 1) for line in process.joinpath("fdinfo", str(fd)).read_text().splitlines())
        require(int(info["flags"], 8) & os.O_ACCMODE == access)
        if checkpoint and fd == 3:
            require(int(info["flags"], 8) & os.O_CLOEXEC)


def stage_ready(process):
    try:
        return os.readlink(process / "cwd") == "/state" and (process / "fd/3").exists()
    except (FileNotFoundError, PermissionError, ProcessLookupError):
        return False


def start_native(library, leaf, root, native, fds, scenario):
    clone = library.fixture_clone
    clone.argtypes = ctypes.c_int, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, \
        ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p
    clone.restype = ctypes.c_int
    result_fd = ctypes.c_int(-1)
    vector = (ctypes.c_int * len(fds))(*fds)
    require(len(set(fds)) == len(fds) and min(fds) >= 4)
    pid = clone(leaf.root, ctypes.byref(result_fd), os.fsencode(root / "pivot"),
                vector, os.fsencode(native), os.fsencode(root / "profile"), scenario.encode("ascii"))
    if pid <= 0 or result_fd.value < 0:
        raise OSError(ctypes.get_errno(), "clone3 fixture bootstrap")
    return pid, result_fd.value


def retire(pidfd, leaf, deadline):
    checked_until(lambda: not live(pidfd), deadline)
    result = os.waitid(os.P_PIDFD, pidfd, os.WEXITED)
    require(leaf.empty())
    return result.si_status if result.si_code == os.CLD_EXITED else -result.si_status


def signal_if_live(fd, signum):
    with suppress(ProcessLookupError):
        signal.pidfd_send_signal(fd, signum)


def custodian(library, leaf, root, native, pipes, controls, channel, guard, owner, scenario, deadline, stopped):
    def owner_active():
        return time.monotonic() < deadline and live(owner) and not stopped()

    with ExitStack() as owned:
        checkpoint_fds = {
            fd: (pipe_identity(descriptor, mode), mode)
            for fd, (descriptor, mode) in enumerate(zip(pipes, (os.O_RDONLY, os.O_WRONLY, os.O_WRONLY), strict=True))
        }
        gate1_read, gate1_write, gate2_read, gate2_write = controls
        checkpoint_fds[3] = (pipe_identity(gate2_read, os.O_RDONLY), os.O_RDONLY)
        binary_fd = freeze_fd(native, os.O_RDONLY, 0o500)
        owned.callback(os.close, binary_fd)
        native_identity = identity(os.fstat(binary_fd))
        profile_identity = identity((root / "profile").stat())
        require(bounded_receive(channel, deadline) == b"admitted")
        require(leaf.empty() and owner_active())
        pid, pidfd = start_native(library, leaf, root, native, [*pipes, gate1_read, gate2_read], scenario)
        owned.callback(os.close, pidfd)
        for fd in (*pipes, gate1_read, gate2_read):
            os.close(fd)
        reaped = False
        try:
            socket.send_fds(guard, [b"spawned"], [pidfd])
            require(bounded_receive(guard, deadline) == b"armed")
            if scenario == "registration":
                require(leaf.pids() == {pid} and Path(f"/proc/{pid}/exe").stat().st_ino ==
                        Path("/proc/self/exe").stat().st_ino)
                signal_if_live(owner, signal.SIGKILL)
                checked_until(lambda: not live(owner), deadline)
            require(owner_active())
            process = Path("/proc") / str(pid)
            require(live(pidfd) and leaf.member(process))
            put_uid_map(process)
            require(owner_active() and os.write(gate1_write, b"1") == 1)
            checked_until(lambda: stage_ready(process) or not live(pidfd), deadline, owner_active)
            require(live(pidfd))
            mounts(process, native_identity, profile_identity)
            process_evidence(process, leaf, checkpoint_fds, checkpoint=True)
            if scenario == "checkpoint":
                require(identity(process.joinpath("exe").stat()) != native_identity)
                signal_if_live(owner, signal.SIGKILL)
                checked_until(lambda: not live(owner), deadline)
            if scenario == "checkpoint-stop":
                signal_if_live(owner, signal.SIGTERM)
                checked_until(stopped, deadline, lambda: live(owner))
                (root / "saw-checkpoint-stop").touch(mode=0o600, exist_ok=False)
            if scenario == "custodian-exit":
                os.kill(os.getpid(), signal.SIGKILL)
            require(owner_active() and os.write(gate2_write, b"1") == 1)
            channel.send(f"ready:{pid}".encode("ascii"))
            while live(pidfd) and owner_active():
                if scenario == "detached":
                    others = leaf.pids() - {pid}
                    if len(others) == 1 and os.getsid(next(iter(others))) == next(iter(others)):
                        (root / "saw-detached").touch(mode=0o600, exist_ok=True)
                time.sleep(0.01)
            require(not live(pidfd) and owner_active())
            status = retire(pidfd, leaf, deadline)
            reaped = True
            if scenario == "nonzero":
                require(status == 17)
                (root / "saw-nonzero-exit").touch(mode=0o600, exist_ok=False)
            require(status == 0)
            channel.send(b"retired")
        finally:
            if not reaped:
                if not leaf.empty():
                    leaf.kill()
                retire(pidfd, leaf, time.monotonic() + 3)
            os.close(gate1_write)
            os.close(gate2_write)
    return 0


class Frames:
    def __init__(self, stdout, stderr, deadline, stopped):
        self.stdout = stdout
        self.stderr = stderr
        self.deadline = deadline
        self.stopped = stopped
        self.buffer = b""
        self.counts = {stdout: 0, stderr: 0}
        self.limits = {stdout: MAX_STDOUT, stderr: MAX_STDERR}

    def __iter__(self):
        while self.counts:
            if b"\n" in self.buffer:
                line, self.buffer = self.buffer.split(b"\n", 1)
                yield line + b"\n"
                continue
            require(len(self.buffer) < MAX_LINE and not self.stopped())
            ready, _, _ = select.select(self.counts, [], [], max(0, self.deadline - time.monotonic()))
            require(ready)
            for fd in ready:
                chunk = os.read(fd, 4096)
                if not chunk:
                    self.counts.pop(fd)
                else:
                    self.counts[fd] += len(chunk)
                    require(self.counts[fd] <= self.limits[fd])
                    if fd == self.stdout:
                        self.buffer += chunk
        require(not self.buffer)


def owner_turn(leaf, root, io, channel, scenario, grant_id, deadline, stopped):
    stdin, stdout, stderr = io
    with ExitStack() as owned:
        owner = os.pidfd_open(os.getpid())
        owned.callback(os.close, owner)
        fd_ids = {
            0: (pipe_identity(stdin, os.O_WRONLY), os.O_RDONLY),
            1: (pipe_identity(stdout, os.O_RDONLY), os.O_WRONLY),
            2: (pipe_identity(stderr, os.O_RDONLY), os.O_WRONLY),
        }
        authorization = owned.enter_context(OfflineAuthorization(
            root / "journal", grant_id, b"offline/claude-fixture/fixed-ok", deadline,
        ))
        require(time.monotonic() < deadline and not stopped())
        require(channel.send(b"admitted", socket.MSG_DONTWAIT) == len(b"admitted"))
        require(not stopped())
        settled = bounded_receive(channel, deadline)
        prefix, _, raw_pid = settled.partition(b":")
        require(prefix == b"ready" and raw_pid.isdigit())
        pid = int(raw_pid)
        holder = os.pidfd_open(pid)
        owned.callback(os.close, holder)
        process = Path("/proc") / str(pid)
        messages = iter(Frames(stdout, stderr, deadline, stopped))
        session = verify_init(next(messages))
        message_id = str(uuid4())
        frame = native_user_frame(message_id)

        def binding():
            process_evidence(process, leaf, fd_ids, checkpoint=False)
            require(identity((process / "exe").stat()) == identity((process / "root/native").stat()))
            return True

        if scenario == "blocked":
            # The fixture waits without reading stdin. Fill this disposable pipe
            # using inert bytes and prove it reports EAGAIN before owner death.
            while True:
                try:
                    os.write(stdin, b"\0" * 4096)
                except BlockingIOError:
                    break
            (root / "saw-blocked").touch(mode=0o600, exist_ok=False)
            os.kill(os.getpid(), signal.SIGKILL)

        authorization.send(frame, owner_fd=owner, holder_fd=holder, stdin_fd=stdin,
                           stdin_identity=fd_ids[0][0], check_binding=binding, stopped=stopped)
        os.close(stdin)
        usage = verify_turn(messages, session, message_id)
        if scenario == "nonzero":
            (root / "saw-clean-eof").touch(mode=0o600, exist_ok=False)
        require(bounded_receive(channel, deadline) == b"retired")
        require(not stopped() and not live(holder) and leaf.empty())
        authorization.settle(usage, holder_fd=holder, retirement_verified=leaf.empty, stopped=stopped)
    return 0


def child(entry):
    try:
        result = entry()
    except (HolderRefused, OSError, KeyError, StopIteration, ValueError):
        result = 1
    os._exit(result)


def code(pidfd):
    status = os.waitid(os.P_PIDFD, pidfd, os.WEXITED)
    return status.si_status if status.si_code == os.CLD_EXITED else -status.si_status


def run_case(leaf, root, library, native, scenario):
    depth = 3 if scenario == "detached" else 8
    deadline = time.monotonic() + depth
    with ExitStack() as stack:
        # This mapping belongs to the trusted fixture and is shared only until
        # the fake native exec. The owner handler can set the byte but never
        # clear it. Holder launch and broker work sample the same sticky value.
        stop = stack.enter_context(mmap.mmap(-1, 1, flags=mmap.MAP_SHARED | mmap.MAP_ANONYMOUS))
        require(stop[0] == 0)

        def stopped():
            return stop[0] != 0

        def latch_stop(_signal, _frame):
            stop[0] = 1

        stdin_read, stdin_write = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        os.set_blocking(stdin_read, True)
        stdout_read, stdout_write = os.pipe2(os.O_CLOEXEC)
        stderr_read, stderr_write = os.pipe2(os.O_CLOEXEC)
        one, two = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        guard, worker = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        for endpoint in (one, two, guard, worker):
            stack.callback(endpoint.close)
        controls = (*os.pipe2(os.O_CLOEXEC), *os.pipe2(os.O_CLOEXEC))
        grant_id = uuid4().hex
        owner_io = (stdin_write, stdout_read, stderr_read)
        holder_io = (stdin_read, stdout_write, stderr_write)
        owner = os.fork()
        if owner == 0:
            two.close()
            guard.close()
            worker.close()
            for fd in (*holder_io, *controls, leaf.kill_fd):
                os.close(fd)
            signal.signal(signal.SIGINT, latch_stop)
            signal.signal(signal.SIGTERM, latch_stop)
            child(lambda: owner_turn(leaf, root, owner_io, one, scenario, grant_id, deadline, stopped))
        owner_fd = os.pidfd_open(owner)
        stack.callback(os.close, owner_fd)
        one.close()
        for fd in owner_io:
            os.close(fd)
        watcher = os.fork()
        if watcher == 0:
            guard.close()
            child(lambda: custodian(
                library, leaf, root, native, holder_io, controls, two, worker, owner_fd, scenario, deadline, stopped,
            ))
        watcher_fd = os.pidfd_open(watcher)
        stack.callback(os.close, watcher_fd)
        two.close()
        worker.close()
        for fd in (*holder_io, *controls):
            os.close(fd)
        native_fd = None
        try:
            native_fd = guard_native(guard, leaf, deadline)
            stack.callback(os.close, native_fd)
            require(guard.send(b"armed") == 5)
            checked_until(lambda: not live(watcher_fd), deadline + 1)
            checked_until(lambda: not live(owner_fd), deadline + 1)
        finally:
            if live(owner_fd):
                signal_if_live(owner_fd, signal.SIGKILL)
            if live(watcher_fd):
                signal_if_live(watcher_fd, signal.SIGKILL)
                checked_until(lambda: not live(watcher_fd), time.monotonic() + 3)
            if not leaf.empty():
                leaf.kill()
            checked_until(leaf.empty, time.monotonic() + 3)
            if native_fd is not None:
                require(not live(native_fd))
                # The custodian reaps normally. Our subreaper collects an
                # adopted child if the custodian was itself killed.
                with suppress(ChildProcessError):
                    os.waitid(os.P_PIDFD, native_fd, os.WEXITED)
            owner_result = code(owner_fd)
            watcher_result = code(watcher_fd)
        return owner_result, watcher_result, grant_id


def guard_native(guard, leaf, deadline):
    require(select.select([guard], [], [], max(0, deadline - time.monotonic()))[0])
    payload, ancillary, flags, _ = guard.recvmsg(32, socket.CMSG_SPACE(array("i").itemsize),
                                               socket.MSG_CMSG_CLOEXEC)
    received = array("i")
    try:
        for level, kind, data in ancillary:
            require(level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS)
            received.frombytes(data)
        require(payload == b"spawned" and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC))
        require(len(received) == 1 and live(received[0]))
        pid = pidfd_pid(received[0])
        require(pid > 0 and leaf.pids() == {pid})
        return received.pop()
    finally:
        for fd in received:
            os.close(fd)


def build_binaries(root):
    library = root / "namespace.so"
    native = root / "native"
    compiler = ["/usr/bin/cc", "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic"]
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    subprocess.run([*compiler, "-shared", "-fPIC", "-o", str(library), str(ROOT / "oc_claude/native_namespace.c")],
                   env=env, check=True, timeout=30)
    subprocess.run([*compiler, "-static", "-o", str(native), str(ROOT / "tests/e2e/claude_native_child.c")],
                   env=env, check=True, timeout=30)
    native.chmod(0o500)
    return ctypes.CDLL(str(library), use_errno=True), native


def run():
    require(os.geteuid() != 0 and sys.argv == [sys.argv[0], "--run"])
    membership = Path("/proc/self/cgroup").read_text().strip().removeprefix("0::/")
    require(membership.endswith(".scope") and ".." not in Path(membership).parts)
    parent = Path("/sys/fs/cgroup") / membership
    libc = ctypes.CDLL(None, use_errno=True)
    require(libc.prctl(36, 1, 0, 0, 0) == 0)  # PR_SET_CHILD_SUBREAPER
    # Known-present synthetic ambient values must not survive native exec.
    os.environ["ANTHROPIC_API_KEY"] = "synthetic-ambient-key"
    os.environ["SSH_AUTH_SOCK"] = "/synthetic-ambient-socket"
    work = Path(tempfile.mkdtemp(prefix="oc-claude-native-", dir="/var/tmp"))
    try:
        library, native = build_binaries(work)
        require(library.fixture_seed_keyring() == 0)
        try:
            for scenario, expected in CASES.items():
                root = work / scenario
                root.mkdir(mode=0o700)
                layout(root, native)
                # An unrelated live sibling must survive every holder teardown.
                control = subprocess.Popen(["/usr/bin/sleep", "60"], env={})
                try:
                    with ExitStack() as stack:
                        leaf = Leaf(stack, parent, f"oc-claude-{uuid4().hex}")
                        try:
                            owner, watcher, grant_id = run_case(leaf, root, library, native, scenario)
                            require(owner == expected and control.poll() is None and leaf.empty())
                            require(watcher == (0 if scenario == "ordinary" else
                                                -signal.SIGKILL if scenario == "custodian-exit" else 1))
                            journal = root / "journal" / grant_id
                            require(journal.joinpath("binding").exists())
                            require((root / "saw-blocked").exists() == (scenario == "blocked"))
                            require((root / "saw-detached").exists() == (scenario == "detached"))
                            require((root / "saw-checkpoint-stop").exists() == (scenario == "checkpoint-stop"))
                            for witness in ("saw-clean-eof", "saw-nonzero-exit"):
                                require((root / witness).exists() == (scenario == "nonzero"))
                            for record in journal.iterdir():
                                require(PROFILE not in record.read_bytes())
                            require(journal.joinpath("settled").exists() == (scenario == "ordinary"))
                            require(journal.joinpath("possibly-sent").exists() ==
                                    (scenario in {"ordinary", "invalid", "nonzero", "detached"}))
                            print(f"{scenario}: {owner}/{watcher}, empty leaf", flush=True)
                        finally:
                            if not leaf.empty():
                                leaf.kill()
                            checked_until(leaf.empty, time.monotonic() + 3)
                            leaf.path.rmdir()
                finally:
                    control.kill()
                    control.wait(timeout=5)
        finally:
            require(library.fixture_clear_keyring() == 0)
    except BaseException:
        print(f"Offline fixture scratch retained at {work}", file=sys.stderr)
        raise
    else:
        require(shutil.rmtree.avoids_symlink_attacks)
        shutil.rmtree(work)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(run())
    except (HolderRefused, OSError, subprocess.SubprocessError):
        raise SystemExit("Offline Claude holder qualification refused") from None
