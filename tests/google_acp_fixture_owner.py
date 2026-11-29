"""Linux namespace custody for the offline Google ACP test process."""

from functools import lru_cache
import json
import os
from pathlib import Path
import select
import shutil
import signal
import subprocess
import tempfile
import time

from oc_google._offline_acp import DIALOGUE_SECONDS, FixtureRefused, _offline_exchange


BWRAP = "/usr/bin/bwrap"
PYTHON = "/usr/bin/python3"
TOOL_ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
CHILD = Path(__file__).with_name("google_acp_fixture_child.py").resolve(strict=True)
_SETUP_ACCEPT = b"\xa5"
_SETUP_REFUSED = 125
_SETUP_BOOTSTRAP = r"""
import os
import sys

if os.read(0, 1) != b"\xa5":
    os._exit(125)
os.execv(sys.executable, (sys.executable, "-ISB", "/fixture.py", sys.argv[1]))
"""
ISOLATION = (
    BWRAP, "--unshare-all", "--unshare-user", "--disable-userns", "--cap-drop", "ALL",
    "--new-session", "--die-with-parent", "--as-pid-1", "--clearenv",
)


class CustodyUnconfirmed(RuntimeError):
    """The harness could not verify retirement and retained its private scratch."""


def namespace_available():
    if not Path(BWRAP).is_file():
        return False
    result = subprocess.run([*ISOLATION, *_python_mounts(), "--", PYTHON, "-ISB",
                             "-c", "import os; assert os.getpid() == 1"],
                            env=TOOL_ENV, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=3, check=False)
    return result.returncode == 0


@lru_cache(maxsize=1)
def _python_mounts():
    script = "import _hashlib,sysconfig; print(sysconfig.get_path('stdlib')); print(_hashlib.__file__)"
    stdlib, extension = subprocess.check_output([PYTHON, "-ISB", "-c", script], env=TOOL_ENV,
                                                 text=True, timeout=3).splitlines()
    mounts = {PYTHON, stdlib}
    for executable in (PYTHON, extension):
        lines = subprocess.check_output(["/usr/bin/ldd", executable], env=TOOL_ENV,
                                        text=True, timeout=3).splitlines()
        for line in lines:
            fields = line.split()
            paths = [field for field in fields if field.startswith("/")]
            for item in paths:
                mounts.add(item)
    args = []
    for target in sorted(mounts):
        source = Path(target).resolve(strict=True)
        args.extend(("--ro-bind", str(source), target))
    site = Path(stdlib) / "site-packages"
    if site.is_dir():
        args.extend(("--tmpfs", str(site)))
    return tuple(args)


def _read_info(descriptor, deadline):
    poll = select.poll()
    poll.register(descriptor, select.POLLIN | select.POLLHUP)
    data = bytearray()
    while not data.endswith(b"}\n"):
        remaining = deadline - time.monotonic()
        if remaining <= 0 or len(data) >= 4096 or not poll.poll(int(remaining * 1000)):
            raise RuntimeError("Fixture namespace information unavailable")
        chunk = os.read(descriptor, 4096 - len(data))
        if not chunk:
            raise RuntimeError("Fixture namespace information unavailable")
        data.extend(chunk)
    record = json.loads(data)
    if (type(record) is not dict or type(record.get("child-pid")) is not int
            or record["child-pid"] <= 1):
        raise RuntimeError("Invalid fixture namespace information")
    return record


def _proc_field(path, name):
    for line in path.read_text().splitlines():
        key, _, value = line.partition(":")
        if key == name:
            return value.split()
    raise RuntimeError("Missing fixture process identity")


def _verify_namespace(record, candidate_pidfd, supervisor_pid):
    pid = str(record["child-pid"])
    proc = Path("/proc") / pid
    for name in ("mnt", "net", "pid"):
        namespace = (proc / "ns" / name).stat().st_ino
        if namespace != record.get(f"{name}-namespace") or namespace == (Path("/proc/self/ns") / name).stat().st_ino:
            raise RuntimeError("Unexpected fixture namespace identity")
    parent = int(pid)
    for _ in range(4):
        parent = int(_proc_field(Path("/proc") / str(parent) / "status", "PPid")[0])
        if parent == supervisor_pid or parent <= 1:
            break
    fdinfo = Path("/proc/self/fdinfo") / str(candidate_pidfd)
    if (parent != supervisor_pid or _proc_field(fdinfo, "Pid") != [pid]
            or _proc_field(fdinfo, "NSpid") != [pid, "1"]):
        raise RuntimeError("Fixture process is not the owned namespace init")


class FixtureOwner:
    def __init__(self, case, *, seconds=DIALOGUE_SECONDS):
        self._mounts = _python_mounts()
        self.scratch = Path(tempfile.mkdtemp(prefix="oc-google-acp-"))
        self._case = case
        self._seconds = seconds
        self._process = None
        self._pidfd = None
        self._started = False
        self._retirement_confirmed = True

    def _start(self):
        info_read, info_write = os.pipe()
        try:
            (self.scratch / "home").mkdir(mode=0o700)
            command = [
                *ISOLATION, "--info-fd", str(info_write),
                *self._mounts, "--ro-bind", str(CHILD), "/fixture.py",
                "--bind", str(self.scratch), "/scratch", "--chdir", "/scratch",
                "--setenv", "HOME", "/scratch/home", "--setenv", "LANG", "C.UTF-8",
                "--", PYTHON, "-ISB", "-c", _SETUP_BOOTSTRAP, self._case,
            ]
            self.deadline = time.monotonic() + self._seconds
            self._process = subprocess.Popen(command, cwd=self.scratch, env=TOOL_ENV, close_fds=True,
                                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                             pass_fds=(info_write,))
            self._retirement_confirmed = False
            record = _read_info(info_read, self.deadline)
            candidate_pidfd = os.pidfd_open(record["child-pid"])
            try:
                _verify_namespace(record, candidate_pidfd, self._process.pid)
                self._pidfd = candidate_pidfd
            finally:
                if self._pidfd != candidate_pidfd:
                    os.close(candidate_pidfd)
            if time.monotonic() >= self.deadline or os.write(self._process.stdin.fileno(), _SETUP_ACCEPT) != 1:
                raise RuntimeError("Fixture setup authorization did not settle")
        finally:
            os.close(info_read)
            os.close(info_write)

    def retired(self):
        if self._pidfd is None:
            return False
        poll = select.poll()
        poll.register(self._pidfd, select.POLLIN)
        return self._process.poll() is not None and bool(poll.poll(0))

    def _retire(self):
        if self._process is None:
            return True
        for pipe in (self._process.stdin, self._process.stdout, self._process.stderr):
            pipe.close()
        if self.retired():
            return True
        try:
            if self._pidfd is None:
                return self._retire_unverified_setup()
            try:
                # Exiting the verified PID 1 terminates its namespace.
                signal.pidfd_send_signal(self._pidfd, signal.SIGKILL)
            except ProcessLookupError:
                pass
            self._process.wait(timeout=2)
            return self.retired()
        except (OSError, subprocess.TimeoutExpired):
            return False

    def _retire_unverified_setup(self):
        # The exact Bubblewrap child reports its init's setup refusal after reaping it.
        try:
            return self._process.wait(timeout=1) == _SETUP_REFUSED
        except subprocess.TimeoutExpired:
            self._process.kill()
            self._process.wait(timeout=1)
            return False

    def exchange(self, *, owner_current=lambda: True, claim=lambda: True, before_prompt_write=None):
        if self._started:
            raise FixtureRefused("Offline Google ACP fixture was already spent")
        self._started = True
        try:
            self._start()
            return _offline_exchange(self._process, owner_current=owner_current, claim=claim,
                                     retired=self.retired, deadline=self.deadline,
                                     before_prompt_write=before_prompt_write)
        finally:
            try:
                self._retirement_confirmed = self._retire()
                if not self._retirement_confirmed:
                    raise CustodyUnconfirmed(f"Fixture retirement unconfirmed. Retained {self.scratch}")
            finally:
                if self._pidfd is not None:
                    os.close(self._pidfd)

    def release(self):
        """Remove the harness-owned scratch after the caller has inspected marker files."""
        if not self._retirement_confirmed:
            raise CustodyUnconfirmed(f"Fixture retirement unconfirmed. Retained {self.scratch}")
        shutil.rmtree(self.scratch)
