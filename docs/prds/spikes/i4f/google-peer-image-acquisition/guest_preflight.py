"""Data-only intake for an already authenticated disposable acquisition clone.

The controller independently trusts and pins the baseline kernel, interpreter
and import closure before invoking this script with reviewed Python -IB -S.
It supplies the exact boot UUID and positive management UID/GID from the
verified clone's management channel, establishes mount isolation, and bounds
the complete invocation and stdout
with an outer watchdog. Accept a report only after complete output and exit
zero. A matching boot UUID alone cannot establish clone identity.

This script hashes held local tool files without invoking them. A separately
reviewed phase approves those hashes and the trusted loaders, libraries and
configuration before collecting tool versions or the nftables baseline.
"""

from contextlib import contextmanager
import hashlib
import json
import os
import re
import stat
import sys
import time


_BOOT = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_KERNEL = re.compile(r"[A-Za-z0-9._+~-]{1,128}")
_PYTHON_TARGET = re.compile(r"(?:/usr/bin/)?(python3\.[0-9]{1,2})")
_NFT_PATH = "/usr/bin/nft"
_ID = re.compile(r"[1-9][0-9]{0,9}")
_MAX_ID = 2**32 - 2
_DISK = {"btrfs", "ext4", "xfs"}
_SHARED = {"9p", "virtiofs", "nfs", "nfs4", "cifs", "smb3"}
_READ = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
_LEAF = _READ | os.O_NOFOLLOW
_DIR = _LEAF | os.O_DIRECTORY
_REPORT_CAP = 8 * 1024
_TOOL_CAP = 128 * 1024 * 1024
_DEADLINE_SECONDS = 30


class PreflightError(ValueError):
    """The read-only guest evidence could not be established."""


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise PreflightError("Guest preflight deadline expired")
    return remaining


@contextmanager
def _opened(path, flags, *, parent=None):
    fd = os.open(path, flags, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def _bounded_read(fd, maximum, deadline):
    raw = bytearray()
    while len(raw) <= maximum:
        _remaining(deadline)
        block = os.read(fd, min(16384, maximum - len(raw) + 1))
        if not block:
            _remaining(deadline)
            return bytes(raw)
        raw.extend(block)
    raise PreflightError("Guest evidence exceeded its byte bound")


def _read_leaf(path, maximum, deadline, *, parent=None):
    with _opened(path, _LEAF, parent=parent) as fd:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise PreflightError("Expected a regular guest evidence leaf")
        return _bounded_read(fd, maximum, deadline)


def _identity(fd):
    info = os.fstat(fd)
    return {"dev": info.st_dev, "ino": info.st_ino}


def _require_boot(proc, expected, deadline):
    marker = _read_leaf("sys/kernel/random/boot_id", 37, deadline, parent=proc)
    if marker != expected.encode("ascii") + b"\n":
        raise PreflightError("Expected independently observed guest boot marker")


def _mounts(raw):
    mounts = {}
    count = 0
    for line in raw.splitlines():
        before, separator, after = line.partition(b" - ")
        fields = before.split()
        tail = after.split()
        if not separator or len(fields) < 6 or len(tail) != 3:
            raise PreflightError("Malformed guest mount topology")
        mountpoint = fields[4].decode("ascii")
        fstype = tail[0].decode("ascii")
        count += 1
        if count > 1024 or fstype in _SHARED or fstype.startswith("fuse."):
            raise PreflightError("Guest mount topology is not isolated")
        # A stack at one path makes the effective identity ambiguous.
        if not mountpoint.startswith("/") or mountpoint in mounts:
            raise PreflightError("Ambiguous guest mount topology")
        mounts[mountpoint] = fstype
    for path, fstype in (("/proc", "proc"), ("/sys/fs/cgroup", "cgroup2"),
                         ("/sys/fs/selinux", "selinuxfs")):
        if mounts.get(path) != fstype:
            raise PreflightError("Required guest filesystem is missing")
    return mounts


def _capacity(mounts):
    tmp = "/var/tmp"
    covers = [path for path in mounts if path == "/" or tmp == path or tmp.startswith(path + "/")]
    if not covers:
        raise PreflightError("Missing guest disk mount")
    fstype = mounts[max(covers, key=len)]
    if fstype not in _DISK:
        raise PreflightError("Guest temporary filesystem is not disk-backed")
    # Hold each component so a symlink cannot redirect the capacity probe.
    with (_opened("/", _DIR) as root,
          _opened("var", _DIR, parent=root) as var,
          _opened("tmp", _DIR, parent=var) as disk):
        info = os.fstatvfs(disk)
    free_bytes = info.f_frsize * info.f_bavail
    dynamic_inodes = fstype == "btrfs" and info.f_files == info.f_favail == 0
    if not 0 < free_bytes < 2**63 or not (dynamic_inodes or 0 < info.f_favail < 2**63):
        raise PreflightError("Invalid guest filesystem capacity")
    return {"fstype": fstype, "bytes_available": free_bytes, "inodes_available": info.f_favail}


def _file_pin(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode,
            info.st_size, info.st_ctime_ns, info.st_mtime_ns, info.st_nlink)


def _binary_pin(path, deadline):
    if os.path.realpath(path) != path:
        raise PreflightError("Expected canonical guest tool path")
    with _opened(path, _LEAF) as fd:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_mode & 0o022
                or not before.st_mode & 0o111 or not 0 < before.st_size <= _TOOL_CAP):
            raise PreflightError("Unexpected guest executable identity")
        digest = hashlib.sha256()
        size = 0
        while True:
            _remaining(deadline)
            chunk = os.read(fd, min(1024 * 1024, before.st_size + 1 - size))
            if not chunk:
                break
            size += len(chunk)
            if size > before.st_size:
                raise PreflightError("Guest executable grew during hashing")
            digest.update(chunk)
        if size != before.st_size:
            raise PreflightError("Guest executable shrank during hashing")
        fingerprint = _file_pin(before)
        current = os.stat(path, follow_symlinks=False)
        if fingerprint != _file_pin(os.fstat(fd)) or fingerprint != _file_pin(current):
            raise PreflightError("Guest tool file changed during byte hashing")
        _remaining(deadline)
        return {"path": path, "dev": before.st_dev, "ino": before.st_ino,
                "size": size, "sha256": digest.hexdigest()}


def _canonical(record):
    return json.dumps(record, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _python_pin(alias):
    info = os.lstat(alias)
    if info.st_uid != 0:
        raise PreflightError("Untrusted guest Python interpreter alias")
    if stat.S_ISREG(info.st_mode):
        return alias, _file_pin(info)
    if stat.S_ISLNK(info.st_mode):
        match = _PYTHON_TARGET.fullmatch(os.readlink(alias))
        if match is not None:
            return "/usr/bin/" + match[1], _file_pin(info)
    raise PreflightError("Unexpected guest Python interpreter path")


def _observe(proc, expected_boot, deadline):
    _require_boot(proc, expected_boot, deadline)
    kernel = os.uname()
    if kernel.sysname != "Linux" or kernel.machine != "x86_64" or not _KERNEL.fullmatch(kernel.release):
        raise PreflightError("Unexpected guest kernel or architecture")
    mountinfo = _read_leaf("self/mountinfo", 128 * 1024, deadline, parent=proc)
    mounts = _mounts(mountinfo)
    if _read_leaf("/sys/fs/selinux/enforce", 2, deadline) not in (b"1", b"1\n"):
        raise PreflightError("Guest SELinux is not enforcing")
    tmp = _capacity(mounts)
    # Pinned procfs magic link, opened read-only for identity.
    with (_opened("self/ns/net", _READ, parent=proc) as net,
          _opened("/sys/fs/cgroup", _DIR) as cgroup):
        net_pin, proc_pin, cgroup_pin = _identity(net), _identity(proc), _identity(cgroup)
        controllers = _read_leaf("cgroup.controllers", 512, deadline, parent=cgroup).split()
        if (not controllers or len(set(controllers)) != len(controllers)
                or any(re.fullmatch(rb"[a-z][a-z0-9_]{0,31}", item) is None for item in controllers)):
            raise PreflightError("Unexpected cgroup v2 controller inventory")

        python_alias = "/usr/bin/python3"
        python_path, python_alias_pin = _python_pin(python_alias)
        python = _binary_pin(python_path, deadline)
        podman = _binary_pin("/usr/bin/podman", deadline)
        nft = _binary_pin(_NFT_PATH, deadline)
        if _python_pin(python_alias) != (python_path, python_alias_pin):
            raise PreflightError("Guest Python interpreter alias changed")
        python["alias"] = python_alias
        if _identity(proc) != proc_pin or _identity(cgroup) != cgroup_pin:
            raise PreflightError("Held guest filesystem identity changed")
        with _opened("self/ns/net", _READ, parent=proc) as current:
            if _identity(current) != net_pin or _identity(net) != net_pin:
                raise PreflightError("Supervisor network namespace changed")

    if _read_leaf("self/mountinfo", 128 * 1024, deadline, parent=proc) != mountinfo:
        raise PreflightError("Guest mount topology changed")
    _require_boot(proc, expected_boot, deadline)
    return {
        "schema": "google-peer-acquisition-preflight-v2", "boot_id": expected_boot,
        "kernel": {"release": kernel.release, "architecture": kernel.machine},
        "selinux": "Enforcing", "procfs": proc_pin, "network_namespace": net_pin,
        "cgroup2": cgroup_pin | {"controllers": [item.decode("ascii") for item in sorted(controllers)]},
        "var_tmp": tmp, "tools": {"python": python, "podman": podman, "nft": nft},
    }


def _parse_identity(raw):
    if type(raw) is not str or _ID.fullmatch(raw) is None:
        raise PreflightError("Expected canonical positive management UID and GID")
    uid_or_gid = int(raw)
    if uid_or_gid > _MAX_ID:
        raise PreflightError("Management UID or GID exceeds the supported range")
    return uid_or_gid


def capture(expected_boot, uid, gid):
    if type(expected_boot) is not str or not _BOOT.fullmatch(expected_boot):
        raise PreflightError("Expected exact guest boot UUID")
    expected_uid, expected_gid = _parse_identity(uid), _parse_identity(gid)
    if os.getresuid() != (expected_uid,) * 3 or os.getresgid() != (expected_gid,) * 3:
        raise PreflightError("Guest credentials do not match the unprivileged management identity")
    deadline = time.monotonic() + _DEADLINE_SECONDS
    with _opened("/proc", _DIR) as proc:
        result = _canonical(_observe(proc, expected_boot, deadline)) + b"\n"
    if len(result) > _REPORT_CAP:
        raise PreflightError("Guest preflight report exceeded its byte bound")
    _remaining(deadline)
    return result


def main(argv):
    if (len(argv) != 3 or sys.executable != "/usr/bin/python3"
            or not sys.flags.isolated or not sys.flags.no_site or not sys.flags.dont_write_bytecode):
        return 2
    try:
        report = capture(*argv)
        if sys.stdout.buffer.write(report) != len(report):
            return 1
        sys.stdout.buffer.flush()
    except (OSError, ValueError, RecursionError):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
