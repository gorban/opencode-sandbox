"""Guest-only synthetic prebound identity control.

This is an inert measurement building block, not a complete R4 case controller.
It has no command-line entry point. A later exact preboot package must pin its
source/image/runtime and add the negative case matrix before execution.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import signal
import socket
import stat
import struct
import subprocess
import time

from peer_identity_control import (
    EvidenceError, ProcessPin, observe_peer, pidfd_live, require_distinct_live_tasks,
)


_ID = re.compile(r"[a-f0-9]{64}\Z")
_IMAGE = re.compile(r"[a-f0-9]{64}\Z")
_LENGTH = struct.Struct("!I")
_REPLY_LIMIT = 8192
_NONCE_LENGTH = 32
_MCS = re.compile(r"[^:]+:[^:]+:[^:]+:s0:c(\d{1,4}),c(\d{1,4})\Z", re.ASCII)
_SOCKET_NAME = "provider.sock"
_POD_IDFILE = "pod.id"
_CONTAINER_IDFILE = "container.id"
_RELAY_PYTHON = "/usr/local/bin/python3"
_NO_NEW_PRIVILEGES = "no-new-privileges"
_SCRATCH_PARENT = Path("/var/tmp")
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_REGULAR_INPUT_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
_HELPER_LIMIT = 131072
_COMMAND_OUTPUT_LIMIT = 65536
_SO_COOKIE = getattr(socket, "SO_COOKIE", 57)
_HELPER_FILES = ("peer_identity_control.py", "peer_identity_helper.py")
_NETWORK_LEAK_FIELDS = (
    "Gateway", "IPAddress", "IPv6Gateway", "GlobalIPv6Address", "MacAddress",
    "SecondaryIPAddresses", "SecondaryIPv6Addresses",
)
_PODMAN_DEFAULT_CAPS = frozenset({
    "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL",
    "CAP_NET_BIND_SERVICE", "CAP_SETFCAP", "CAP_SETGID", "CAP_SETPCAP",
    "CAP_SETUID", "CAP_SYS_CHROOT",
})


def _only_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceError("Duplicate synthetic reply key")
        result[key] = value
    return result


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise EvidenceError("Synthetic exchange exceeded its total deadline")
    return remaining


def _read_exact(channel, count, deadline):
    data = bytearray()
    while len(data) < count:
        channel.settimeout(_remaining(deadline))
        part = channel.recv(count - len(data))
        if not part:
            raise EvidenceError("Synthetic relay reply ended early")
        data.extend(part)
    return bytes(data)


def _mcs(label):
    match = _MCS.fullmatch(label)
    if match is None:
        raise EvidenceError("Unqualified relay SELinux label")
    first, second = map(int, match.groups())
    if first == second or first >= 1024 or second >= 1024:
        raise EvidenceError("Invalid relay MCS categories")
    return frozenset((first, second))


def _open_private_source(path):
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in path.parts[1:]:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                              dir_fd=fd)
            previous_fd, fd = fd, next_fd
            os.close(previous_fd)
        info = os.fstat(fd)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise EvidenceError("Missing private helper source")
        result, fd = fd, None
        return result
    finally:
        if fd is not None:
            os.close(fd)


def _observed_socket(listener, pathname, provider_fd):
    fd_stat = os.fstat(listener.fileno())
    name_stat = os.stat(_SOCKET_NAME, dir_fd=provider_fd, follow_symlinks=False)
    if not stat.S_ISSOCK(fd_stat.st_mode) or not stat.S_ISSOCK(name_stat.st_mode):
        raise EvidenceError("Synthetic endpoint is not a socket")
    raw_cookie = listener.getsockopt(socket.SOL_SOCKET, _SO_COOKIE, 8)
    if len(raw_cookie) != 8:
        raise EvidenceError("Listener socket cookie is missing")
    label = os.getxattr(pathname, "security.selinux", follow_symlinks=False).rstrip(b"\0").decode("ascii")
    after = os.stat(_SOCKET_NAME, dir_fd=provider_fd, follow_symlinks=False)
    if (name_stat.st_dev, name_stat.st_ino) != (after.st_dev, after.st_ino):
        raise EvidenceError("Socket pathname changed during SELinux observation")
    return {
        "socket_fd": [fd_stat.st_dev, fd_stat.st_ino],
        "socket_cookie": struct.unpack("=Q", raw_cookie)[0],
        "pathname_vfs": [name_stat.st_dev, name_stat.st_ino],
        "pathname_label": label,
    }


def _verify_process_placement(expected, broker, infra, container_id, process_label,
                              cgroup_root=Path("/sys/fs/cgroup")):
    if expected.identity["selinux_label"] != process_label:
        raise EvidenceError("Relay process security label differs from container")
    for name in ("pid", "ipc", "mnt", "net", "cgroup"):
        if expected.identity["namespaces"][name] == broker.identity["namespaces"][name]:
            raise EvidenceError("Relay retained a host process namespace")
    if expected.identity["namespaces"]["net"] != infra.identity["namespaces"]["net"]:
        raise EvidenceError("Relay network namespace differs from pinned pod infra")
    raw = bytes.fromhex(expected.identity["cgroup_hex"])
    prefix, separator, path = raw.rstrip(b"\n").partition(b"0::/")
    if (prefix or not separator or not path or b"\n" in path
            or container_id.encode("ascii") not in path
            or any(unit in (b"", b".", b"..") for unit in path.split(b"/"))):
        raise EvidenceError("Relay cgroup is not the pinned container")
    root_fd = os.open(cgroup_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    directory_fd = root_fd
    try:
        for unit in path.split(b"/"):
            next_fd = os.open(unit.decode("ascii"),
                              os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                              dir_fd=directory_fd)
            previous_fd, directory_fd = directory_fd, next_fd
            if previous_fd != root_fd:
                os.close(previous_fd)
        def read_member(name):
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                         dir_fd=directory_fd)
            try:
                return os.read(fd, 4097)
            finally:
                os.close(fd)
        members = read_member("cgroup.procs")
        stats = read_member("cgroup.stat")
    finally:
        try:
            if directory_fd != root_fd:
                os.close(directory_fd)
        finally:
            os.close(root_fd)
    if members != f"{expected.pid}\n".encode("ascii"):
        raise EvidenceError("Relay container cgroup has a different process census")
    stat_lines = stats.splitlines()
    if (len(stats) > 4096 or not 1 <= len(stat_lines) <= 64
            or stat_lines.count(b"nr_descendants 0") != 1):
        raise EvidenceError("Relay container has nested process cgroups")


def _verify_pod_network(detail, pod_id, container_id):
    infra = detail.get("InfraConfig") or {}
    command = detail.get("CreateCommand") or []
    containers = detail.get("Containers") or []
    ids = {item.get("Id") for item in containers if type(item) is dict}
    if (detail.get("Id") != pod_id or detail.get("CreateInfra") is not True
            or type(command) is not list or "--network=none" not in command
            or infra.get("HostNetwork") is not False
            or infra.get("Networks") not in (None, [])
            or infra.get("PortBindings") not in (None, [], {})
            or detail.get("NumContainers") != 2 or len(containers) != 2
            or container_id not in ids
            or detail.get("InfraContainerID") not in ids):
        raise EvidenceError("Synthetic pod network or membership changed")
    return detail["InfraContainerID"]


def _network_has_no_route(settings):
    if type(settings) is not dict or settings.get("Ports") not in (None, {}, []):
        return False
    networks = settings.get("Networks")
    if networks is None:
        networks = {}
    if type(networks) is not dict or set(networks) not in (set(), {"none"}):
        return False
    if any(settings.get(field) for field in _NETWORK_LEAK_FIELDS):
        return False
    return all(type(value) is dict and not any(value.get(field) for field in _NETWORK_LEAK_FIELDS)
               for value in networks.values())


def _verify_infra_network(detail, pod_id, infra_id, *, require_running):
    host = detail.get("HostConfig") or {}
    settings = detail.get("NetworkSettings") or {}
    state = detail.get("State") or {}
    pid = state.get("Pid")
    if (detail.get("Id") != infra_id or detail.get("Pod") != pod_id
            or detail.get("IsInfra") is not True
            or (require_running and (state.get("Running") is not True
                                     or type(pid) is not int or pid <= 0))
            or (not require_running and (state.get("Running") is not False
                                         or type(pid) is not int or pid != 0))
            or host.get("NetworkMode") != "none" or host.get("Privileged") is not False
            or host.get("PortBindings") not in (None, {}, [])
            or not _network_has_no_route(settings)):
        raise EvidenceError("Pinned pod infra network or process changed")
    return pid if require_running else None


def _verify_created_relay(detail, *, pod_id, infra_id, image, provider, source, mcs_level):
    if (detail.get("Pod") != pod_id or detail.get("Image", "").removeprefix("sha256:") != image
            or detail.get("IsInfra") is not False):
        raise EvidenceError("Synthetic relay container identity changed")
    _verify_relay_isolation_flags(detail, infra_id, mcs_level)
    _verify_relay_mounts(detail, provider, source)
    _verify_relay_command(detail)
    mount_label = detail.get("MountLabel", "")
    process_label = detail.get("ProcessLabel", "")
    if (process_label != f"system_u:system_r:container_t:{mcs_level}"
            or mount_label != f"system_u:object_r:container_file_t:{mcs_level}"):
        raise EvidenceError("Synthetic relay labels have different MCS")
    return process_label, mount_label


def _verify_relay_isolation_flags(detail, infra_id, mcs_level):
    host = detail.get("HostConfig", {})
    network = detail.get("NetworkSettings") or {}
    drops = host.get("CapDrop")
    normalized_drops = ({value.upper() for value in drops}
                        if type(drops) is list and all(type(value) is str for value in drops)
                        else set())
    if (host.get("Privileged") is not False or host.get("ReadonlyRootfs") is not True
            or host.get("PidMode") != "private" or host.get("IpcMode") != "private"
            or host.get("CgroupMode") != "private"
            or host.get("Memory") != 128 * 1024**2
            or host.get("MemorySwap") != 128 * 1024**2
            or host.get("PidsLimit") != 64
            or normalized_drops not in ({"ALL"}, _PODMAN_DEFAULT_CAPS) or host.get("CapAdd")
            or host.get("SecurityOpt") not in (
                [_NO_NEW_PRIVILEGES],
                [_NO_NEW_PRIVILEGES, f"label=level:{mcs_level}"],
                [f"label=level:{mcs_level}", _NO_NEW_PRIVILEGES],
            )
            or host.get("NetworkMode") != "container:" + infra_id
            or host.get("PortBindings") not in (None, {}, [])
            or host.get("PublishAllPorts") not in (None, False)
            or host.get("Devices") not in (None, [])
            or detail.get("EffectiveCaps") not in (None, [])
            or not _network_has_no_route(network)):
        raise EvidenceError("Synthetic relay isolation flags changed")


def _verify_relay_mounts(detail, provider, source):
    mounts = detail.get("Mounts")
    expected = {"/provider": str(provider), "/source": str(source)}
    if type(mounts) is not list or len(mounts) != 2:
        raise EvidenceError("Synthetic relay mount count changed")
    for item in mounts:
        destination = item.get("Destination")
        if (destination not in expected or item.get("Type") != "bind"
                or item.get("Source") != expected[destination]
                or item.get("RW") is not False
                or item.get("Mode") != "Z"
                or item.get("Propagation") != "rprivate"
                or not {"nosuid", "nodev", "noexec"} <= set(item.get("Options") or ())):
            raise EvidenceError("Synthetic relay mount differs from pin")


def _verify_relay_command(detail):
    config = detail.get("Config", {})
    entry = config.get("Entrypoint")
    if entry not in (_RELAY_PYTHON, [_RELAY_PYTHON]):
        raise EvidenceError("Synthetic relay entrypoint changed")
    if config.get("Cmd") != ["-B", "/source/peer_identity_helper.py"] or config.get("User") != "0:0":
        raise EvidenceError("Synthetic relay command changed")
    env = config.get("Env")
    if type(env) is not list or "HOME=/nonexistent" not in env:
        raise EvidenceError("Synthetic relay environment changed")
    forbidden = ("PROXY", "TOKEN", "SECRET", "AUTH", "AWS_", "GOOGLE_", "OPENAI_", "ANTHROPIC_")
    if (any(any(mark in item.partition("=")[0].upper() for mark in forbidden) for item in env)
            or any(item.partition("=")[0].upper().startswith("PYTHON")
                   and item.partition("=")[0] not in {"PYTHON_VERSION", "PYTHON_SHA256"}
                   for item in env)):
        raise EvidenceError("Unexpected provider or network environment")


class GuestPodman:
    """Run only fixed Podman commands in the separately approved guest account."""

    def __init__(self, *, home, runtime_dir):
        for candidate in (home, runtime_dir):
            info = os.lstat(candidate)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o700):
                raise EvidenceError("Guest Podman state is not private")
        self.env = {
            "HOME": str(home), "XDG_RUNTIME_DIR": str(runtime_dir),
            "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
        }

    def run(self, *arguments, timeout=30, check=True):
        argv = ("/usr/bin/podman", *arguments)
        result = _bounded_run(argv, self.env, timeout)
        if check and result.returncode != 0:
            raise EvidenceError("Exact guest Podman operation failed")
        return result

    def identifier(self, *arguments):
        value = self.run(*arguments).stdout.decode("ascii").strip()
        if _ID.fullmatch(value) is None:
            raise EvidenceError("Podman returned a noncanonical ID")
        return value

    def inspect(self, identifier):
        if _ID.fullmatch(identifier) is None:
            raise EvidenceError("Invalid inspected container ID")
        raw = self.run("container", "inspect", identifier).stdout
        result = json.loads(raw, object_pairs_hook=_only_object)
        if type(result) is not list or len(result) != 1 or result[0].get("Id") != identifier:
            raise EvidenceError("Podman inspected a different container")
        return result[0]

    def inspect_pod(self, identifier):
        if _ID.fullmatch(identifier) is None:
            raise EvidenceError("Invalid inspected pod ID")
        raw = self.run("pod", "inspect", identifier).stdout
        result = json.loads(raw, object_pairs_hook=_only_object)
        if type(result) is not dict or result.get("Id") != identifier:
            raise EvidenceError("Podman inspected a different pod")
        return result

    def inventory(self):
        commands = {
            "containers": ("ps", "--all", "--quiet"),
            "pods": ("pod", "ps", "--quiet"),
            "volumes": ("volume", "ls", "--quiet"),
            "networks": ("network", "ls", "--format", "{{.Name}}"),
        }
        snapshot = {}
        for kind, command in commands.items():
            rows = self.run(*command).stdout.decode("ascii").splitlines()
            if (len(rows) > 128 or any(not row or len(row) > 128 for row in rows)
                    or len(rows) != len(set(rows))):
                raise EvidenceError("Guest Podman inventory is not bounded")
            snapshot[kind] = sorted(rows)
        return snapshot


def _command_time_left(argv, timeout, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise subprocess.TimeoutExpired(argv, timeout)
    return remaining


def _read_command_stream(selector, stream, output):
    data = os.read(stream.fileno(), min(_COMMAND_OUTPUT_LIMIT,
                                        _COMMAND_OUTPUT_LIMIT + 1 - len(output)))
    if not data:
        selector.unregister(stream)
        return
    output.extend(data)
    if len(output) > _COMMAND_OUTPUT_LIMIT:
        raise EvidenceError("Unbounded Podman diagnostic")


def _capture_command(process, argv, timeout, deadline):
    outputs = {process.stdout: bytearray(), process.stderr: bytearray()}
    with selectors.DefaultSelector() as selector:
        for stream in outputs:
            selector.register(stream, selectors.EVENT_READ)
        while selector.get_map():
            remaining = _command_time_left(argv, timeout, deadline)
            for key, _ in selector.select(remaining):
                _read_command_stream(selector, key.fileobj, outputs[key.fileobj])
    remaining = _command_time_left(argv, timeout, deadline)
    return subprocess.CompletedProcess(
        argv, process.wait(timeout=remaining),
        bytes(outputs[process.stdout]), bytes(outputs[process.stderr]),
    )


def _terminate_command(process, primary):
    if process.returncode is None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError as error:
            primary.add_note(f"Exact command kill failed: {error.errno}")
    try:
        process.wait(timeout=5)
    except (OSError, subprocess.TimeoutExpired) as error:
        primary.add_note(f"Exact command reap failed: {type(error).__name__}")


def _close_command_pipes(process, primary):
    failed = False
    for stream in (process.stdout, process.stderr):
        try:
            stream.close()
        except OSError:
            failed = True
    if failed:
        detail = "Exact command pipe close failed"
        if primary is None:
            raise EvidenceError(detail)
        primary.add_note(detail)


def _bounded_run(argv, env, timeout):
    """Capture a fixed command without retaining more than 64 KiB per stream."""
    process = subprocess.Popen(
        argv, env=env, cwd="/", stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, start_new_session=True,
    )
    deadline = time.monotonic() + timeout
    primary_error = None
    try:
        return _capture_command(process, argv, timeout, deadline)
    except BaseException as primary:
        primary_error = primary
        _terminate_command(process, primary)
        raise
    finally:
        _close_command_pipes(process, primary_error)


def _validate_control_pins(image, source_dir, source_hashes, mcs_level):
    if type(image) is not str or _IMAGE.fullmatch(image) is None:
        raise EvidenceError("Unpinned relay image")
    if type(mcs_level) is not str:
        raise EvidenceError("Unpinned relay MCS level")
    _mcs(f"system_u:system_r:container_t:{mcs_level}")
    source_path = Path(source_dir)
    if not source_path.is_absolute() or ".." in source_path.parts:
        raise EvidenceError("Invalid helper source path")
    if (type(source_hashes) is not dict or not set(_HELPER_FILES) <= source_hashes.keys()
            or any(type(source_hashes[name]) is not str
                   or _ID.fullmatch(source_hashes[name]) is None for name in _HELPER_FILES)):
        raise EvidenceError("Missing pinned helper source hashes")
    return source_path


def _new_scratch_name(parent_fd):
    parent = os.fstat(parent_fd)
    if parent.st_uid != 0 or stat.S_IMODE(parent.st_mode) != 0o1777:
        raise EvidenceError("Synthetic scratch parent is not protected")
    for _ in range(8):
        name = "oc-google-peer-" + secrets.token_hex(16)
        try:
            os.mkdir(name, mode=0o700, dir_fd=parent_fd)
        except FileExistsError:
            continue
        return name
    raise EvidenceError("Could not allocate exclusive synthetic scratch")


def _verify_owned_directory(fd):
    info = os.fstat(fd)
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise EvidenceError("Synthetic scratch directory is not private")


def _open_scratch_parent():
    # Open each component without following a symlink, then verify the held
    # sticky directory before using it to allocate or remove any basename.
    var_fd = os.open(_SCRATCH_PARENT.parent, _DIR_FLAGS)
    try:
        tmp_fd = os.open(_SCRATCH_PARENT.name, _DIR_FLAGS, dir_fd=var_fd)
    except BaseException as primary:
        _close_failed_scratch_fd(var_fd, primary)
        raise
    try:
        os.close(var_fd)
    except BaseException as primary:
        _close_failed_scratch_fd(tmp_fd, primary)
        raise
    return tmp_fd


def _close_failed_scratch_fd(fd, primary):
    try:
        os.close(fd)
    except Exception as error:
        primary.add_note(f"Scratch descriptor close also failed: {type(error).__name__}")
    except BaseException as error:
        controls = (KeyboardInterrupt, SystemExit)
        if not isinstance(primary, controls) or not isinstance(error, controls):
            raise
        primary.add_note(f"Scratch descriptor close also raised {type(error).__name__}")


def _remove_initial_directory(name, parent_fd, child_fd, failures, failure):
    try:
        entry = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if child_fd is None:
            if not stat.S_ISDIR(entry.st_mode) or entry.st_uid != os.geteuid():
                raise EvidenceError("Initial scratch directory ownership changed")
        else:
            _verify_held_directory(entry, child_fd)
        os.rmdir(name, dir_fd=parent_fd)
    except FileNotFoundError:
        pass
    except (OSError, EvidenceError):
        failures.append(failure)


def _verify_held_directory(entry, child_fd):
    held = os.fstat(child_fd)
    if (not stat.S_ISDIR(entry.st_mode)
            or (entry.st_dev, entry.st_ino) != (held.st_dev, held.st_ino)):
        raise EvidenceError("Owned scratch directory identity changed")


def _remove_scratch_members(directory_fd, names, failures, failure, *, missing_ok=False):
    for name in names:
        try:
            os.unlink(name, dir_fd=directory_fd)
        except FileNotFoundError:
            if not missing_ok:
                failures.append(failure)
        except OSError:
            failures.append(failure)


def _read_pinned_helper(source_fd, name, expected_hash):
    input_fd = os.open(name, _REGULAR_INPUT_FLAGS, dir_fd=source_fd)
    try:
        info = os.fstat(input_fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or not 0 < info.st_size <= _HELPER_LIMIT):
            raise EvidenceError("Unpinned helper source metadata")
        body = bytearray()
        while len(body) <= _HELPER_LIMIT:
            piece = os.read(input_fd, min(8192, _HELPER_LIMIT + 1 - len(body)))
            if not piece:
                break
            body.extend(piece)
        if (len(body) != info.st_size or len(body) > _HELPER_LIMIT
                or hashlib.sha256(body).hexdigest() != expected_hash):
            raise EvidenceError("Helper source bytes differ from pin")
        return body
    finally:
        os.close(input_fd)


def _write_pinned_helper(target_fd, name, body):
    output_fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
                        0o400, dir_fd=target_fd)
    try:
        view = memoryview(body)
        while view:
            written = os.write(output_fd, view)
            if written <= 0:
                raise EvidenceError("Helper staging write made no progress")
            view = view[written:]
        # The capability-free relay must already map to the owner to traverse
        # the 0700 source directory. Pin owner read access independently of umask.
        os.fchmod(output_fd, 0o400)
        os.fsync(output_fd)
    finally:
        os.close(output_fd)


class PositiveControl:
    """Own one fresh pod, container, socket and private scratch directory."""

    def __init__(self, podman, *, image, source_dir, source_hashes, mcs_level):
        self.source_dir = _validate_control_pins(image, source_dir, source_hashes, mcs_level)
        self.podman = podman
        self.image = image
        self.source_hashes = source_hashes
        self.mcs_level = mcs_level
        self.input_source_fd = None
        self.tmp_fd = None
        self.root_fd = None
        self.provider_fd = None
        self.source_fd = None
        self.root = None
        self._scratch_children = []
        try:
            self._prepare_scratch()
            self._stage_helpers()
        except BaseException as primary:
            failures = self._cleanup_initial_scratch()
            if failures:
                primary.add_note("Initial synthetic scratch cleanup uncertain: "
                                 + ",".join(failures))
            raise
        self.socket_path = self.provider / _SOCKET_NAME
        self.listener = None
        self.accepted = None
        self._socket_vfs = None
        self.pod_id = None
        self.infra_id = None
        self.infra_pid = None
        self.container_id = None
        self.pod_create_attempted = False
        self.container_create_attempted = False
        self._closed = False

    def _prepare_scratch(self):
        self.input_source_fd = _open_private_source(self.source_dir)
        self.tmp_fd = _open_scratch_parent()
        # Pin the root's basename before opening it so partial setup can recover it.
        self.root = _SCRATCH_PARENT / _new_scratch_name(self.tmp_fd)
        self.source = self.root / "source"
        self.provider = self.root / "provider"
        self.root_fd = os.open(self.root.name, _DIR_FLAGS, dir_fd=self.tmp_fd)
        _verify_owned_directory(self.root_fd)
        self.provider_fd = self._open_scratch_child("provider")
        _verify_owned_directory(self.provider_fd)
        self.source_fd = self._open_scratch_child("source")
        _verify_owned_directory(self.source_fd)

    def _open_scratch_child(self, name):
        os.mkdir(name, mode=0o700, dir_fd=self.root_fd)
        self._scratch_children.append(name)
        return os.open(name, _DIR_FLAGS, dir_fd=self.root_fd)

    def _cleanup_initial_scratch(self):
        failures = []
        if self.source_fd is not None:
            _remove_scratch_members(self.source_fd, _HELPER_FILES, failures,
                                    "helper-unlink", missing_ok=True)
        for name in reversed(self._scratch_children):
            _remove_initial_directory(name, self.root_fd, getattr(self, f"{name}_fd"),
                                      failures, "directory-remove")
        if self.root is not None:
            _remove_initial_directory(self.root.name, self.tmp_fd, self.root_fd,
                                      failures, "root-remove")
        failures.extend(self._release_dirfds())
        return failures

    def _read_idfile(self, name):
        try:
            fd = os.open(name, _REGULAR_INPUT_FLAGS, dir_fd=self.root_fd)
        except FileNotFoundError:
            return None
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_nlink != 1):
                raise EvidenceError("Invalid exact Podman ID file")
            raw = os.read(fd, 66)
            identifier = raw.rstrip(b"\n")
            if (info.st_size != len(raw)
                    or raw not in (identifier, identifier + b"\n")
                    or _ID.fullmatch(identifier.decode("ascii")) is None):
                raise EvidenceError("Invalid exact Podman ID file")
            return identifier.decode("ascii")
        finally:
            os.close(fd)

    def _release_dirfds(self):
        failures = []
        for name in ("source_fd", "provider_fd", "root_fd", "tmp_fd", "input_source_fd"):
            fd = getattr(self, name, None)
            if fd is not None:
                setattr(self, name, None)
                try:
                    os.close(fd)
                except OSError:
                    failures.append(name)
        return failures

    def _stage_helpers(self):
        source_fd = self.input_source_fd
        target_fd = self.source_fd
        if source_fd is None or target_fd is None:
            raise EvidenceError("Helper source or target descriptor is missing")
        for name in _HELPER_FILES:
            body = _read_pinned_helper(source_fd, name, self.source_hashes[name])
            _write_pinned_helper(target_fd, name, body)
        listing_fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC,
                             dir_fd=target_fd)
        try:
            observed = set(os.listdir(listing_fd))
        finally:
            os.close(listing_fd)
        if observed != set(_HELPER_FILES):
            raise EvidenceError("Helper staging directory is not closed")
        os.fsync(target_fd)

    def _create(self):
        self.pod_create_attempted = True
        self.pod_id = self.podman.identifier(
            "pod", "create", "--network=none", "--infra=true",
            "--pod-id-file", str(self.root / _POD_IDFILE),
        )
        if self._read_idfile(_POD_IDFILE) != self.pod_id:
            raise EvidenceError("Podman pod ID file differs from created pod")
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.settimeout(10)
        previous_umask = os.umask(0o077)
        try:
            self.listener.bind(str(self.socket_path))
        finally:
            os.umask(previous_umask)
        bound = os.stat(_SOCKET_NAME, dir_fd=self.provider_fd, follow_symlinks=False)
        self._socket_vfs = (bound.st_dev, bound.st_ino)
        if not stat.S_ISSOCK(bound.st_mode) or stat.S_IMODE(bound.st_mode) & 0o077:
            raise EvidenceError("Synthetic socket pathname is not private")
        self.listener.listen(1)
        before = _observed_socket(self.listener, self.socket_path, self.provider_fd)
        self.container_create_attempted = True
        self.container_id = self.podman.identifier(
            "container", "create", "--pod", self.pod_id, "--pull=never",
            "--cidfile", str(self.root / _CONTAINER_IDFILE),
            "--http-proxy=false", "--image-volume=ignore", "--log-driver=none",
            "--restart=no", "--read-only", "--user=0:0", "--pid=private",
            "--ipc=private", "--cgroupns=private", "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--security-opt", f"label=level:{self.mcs_level}",
            "--memory=128m", "--memory-swap=128m", "--pids-limit=64",
            "--env", "HOME=/nonexistent",
            "--volume", f"{self.provider}:/provider:ro,Z,nosuid,nodev,noexec",
            "--volume", f"{self.source}:/source:ro,Z,nosuid,nodev,noexec",
            "--entrypoint", _RELAY_PYTHON, self.image,
            "-B", "/source/peer_identity_helper.py",
        )
        if self._read_idfile(_CONTAINER_IDFILE) != self.container_id:
            raise EvidenceError("Podman container ID file differs from created container")
        self.infra_id = _verify_pod_network(
            self.podman.inspect_pod(self.pod_id), self.pod_id, self.container_id,
        )
        infra_detail = self.podman.inspect(self.infra_id)
        _verify_infra_network(infra_detail, self.pod_id, self.infra_id, require_running=False)
        detail = self.podman.inspect(self.container_id)
        process_label, mount_label = _verify_created_relay(
            detail, pod_id=self.pod_id, infra_id=self.infra_id, image=self.image,
            provider=self.provider, source=self.source, mcs_level=self.mcs_level,
        )
        self.podman.run("pod", "start", self.pod_id)
        started_infra = self.podman.inspect(self.infra_id)
        self.infra_pid = _verify_infra_network(
            started_infra, self.pod_id, self.infra_id, require_running=True,
        )
        started = self.podman.inspect(self.container_id)
        pid = started.get("State", {}).get("Pid")
        if (type(pid) is not int or pid <= 0 or started.get("State", {}).get("Running") is not True
                or started.get("ProcessLabel") != process_label
                or started.get("EffectiveCaps") not in (None, [])):
            raise EvidenceError("Synthetic relay process incarnation changed")
        after = _observed_socket(self.listener, self.socket_path, self.provider_fd)
        if (before["socket_fd"] != after["socket_fd"]
                or before["socket_cookie"] != after["socket_cookie"]
                or before["pathname_vfs"] != after["pathname_vfs"]
                or tuple(after["pathname_vfs"]) != self._socket_vfs
                or after["pathname_label"] != mount_label):
            raise EvidenceError("Prebound endpoint changed during Podman relabel/start")
        return pid, process_label, mount_label, after

    def measure(self, nonce):
        if type(nonce) is not bytes or len(nonce) != _NONCE_LENGTH:
            raise EvidenceError("Invalid synthetic nonce")
        pid, process_label, mount_label, socket_pin = self._create()
        deadline = time.monotonic() + 30
        with (ProcessPin(os.getpid()) as broker, ProcessPin(pid) as expected,
              ProcessPin(self.infra_pid) as infra):
            _verify_process_placement(expected, broker, infra, self.container_id, process_label)
            self.listener.settimeout(_remaining(deadline))
            self.accepted, _ = self.listener.accept()
            self.accepted.settimeout(_remaining(deadline))
            host_seen = observe_peer(self.accepted)
            if (host_seen["peerpidfd"]["pidfs"] != expected.identity["pidfs"]
                    or host_seen["peerpidfd"]["live"] is not True):
                raise EvidenceError("Accepted relay peer did not match the pinned process")
            expected.recheck()
            self.accepted.settimeout(_remaining(deadline))
            self.accepted.sendall(nonce)
            self.accepted.shutdown(socket.SHUT_WR)
            length, = _LENGTH.unpack(_read_exact(self.accepted, _LENGTH.size, deadline))
            if not 0 < length <= _REPLY_LIMIT:
                raise EvidenceError("Invalid synthetic reply frame")
            reply = json.loads(_read_exact(self.accepted, length, deadline), object_pairs_hook=_only_object)
            self.accepted.settimeout(_remaining(deadline))
            if self.accepted.recv(1):
                raise EvidenceError("Unexpected extra synthetic reply")
            expected.recheck()
            infra.recheck()
            broker.recheck()
        if (type(reply) is not dict or reply.get("nonce_hex") != nonce.hex()
                or reply.get("role") != "relay-observed"
                or reply.get("endpoint_sequence") != "prebound_identity_control"
                or reply.get("production_verdict") != "UNQUALIFIED"
                or reply.get("production_held_start_qualified") is not False
                or type(reply.get("observation")) is not dict
                or type(reply["observation"].get("peerpidfd")) is not dict):
            raise EvidenceError("Relay-side observation did not match this control")
        return {
            "schema": "google-peer-identity-positive-v1",
            "endpoint_sequence": "prebound_identity_control",
            "production_held_start_qualified": False,
            "production_verdict": "UNQUALIFIED",
            "nonce_hex": nonce.hex(),
            "pod_id": self.pod_id,
            "container_id": self.container_id,
            "host_observation": host_seen,
            "relay_observation": reply["observation"],
            "expected_relay": expected.identity,
            "expected_broker": broker.identity,
            "expected_pod_infra": infra.identity,
            "pod_infra_id": self.infra_id,
            "relay_reported_broker_pidfs_match": (
                reply["observation"]["peerpidfd"].get("pidfs") == list(broker.identity["pidfs"])
            ),
            "socket": socket_pin,
            "process_label": process_label,
            "mount_label": mount_label,
        }

    def close(self):
        try:
            self._close_owned()
        except BaseException as primary:
            failures = self._release_dirfds()
            if failures:
                primary.add_note("Directory descriptor close also failed: " + ",".join(failures))
            raise
        failures = self._release_dirfds()
        if failures:
            raise EvidenceError("Directory descriptor close failed: " + ",".join(failures))

    def _close_owned(self):
        if self._closed:
            return
        self._closed = True
        failures = []
        for endpoint in (self.accepted, self.listener):
            if endpoint is not None:
                try:
                    endpoint.close()
                except OSError:
                    failures.append("socket-close")
        remote_failures = self._remove_podman_resources()
        if remote_failures:
            raise EvidenceError("Exact synthetic Podman cleanup uncertain: "
                                + ",".join(failures + remote_failures))
        self._remove_owned_scratch(failures)
        if failures:
            raise EvidenceError("Exact synthetic scratch cleanup uncertain: " + ",".join(failures))

    def _recover_podman_id(self, kind, name, failures):
        if getattr(self, f"{kind}_id", None) is not None or not getattr(
                self, f"{kind}_create_attempted", False):
            return
        try:
            recovered = self._read_idfile(name)
        except (OSError, EvidenceError, UnicodeDecodeError):
            failures.append(f"{kind}-idfile")
            return
        if recovered is None:
            failures.append(f"{kind}-create-unknown")
        else:
            setattr(self, f"{kind}_id", recovered)

    def _remove_podman_resources(self):
        failures = []
        for kind, name in (("container", _CONTAINER_IDFILE), ("pod", _POD_IDFILE)):
            self._recover_podman_id(kind, name, failures)
        self._remove_podman_resource("container", self.container_id, ("rm",), failures)
        self._remove_podman_resource("pod", self.pod_id, ("pod", "rm"), failures)
        return failures

    def _remove_podman_resource(self, kind, identifier, remove_command, failures):
        if identifier is None:
            return
        try:
            result = self.podman.run(*remove_command, "--force", identifier, check=False)
            if result.returncode != 0:
                failures.append(kind)
            elif self.podman.run(kind, "exists", identifier, check=False).returncode != 1:
                failures.append(f"{kind}-readback")
        except (OSError, EvidenceError, subprocess.TimeoutExpired):
            failures.append(f"{kind}-operation")

    def _cleanup_socket_state(self):
        try:
            current = os.stat(_SOCKET_NAME, dir_fd=self.provider_fd, follow_symlinks=False)
        except FileNotFoundError:
            return False, self._socket_vfs is not None
        except OSError:
            return False, True
        changed = ((current.st_dev, current.st_ino) != self._socket_vfs
                   or not stat.S_ISSOCK(current.st_mode))
        return True, changed

    def _remove_owned_scratch(self, failures):
        socket_exists, socket_changed = self._cleanup_socket_state()
        if socket_changed:
            failures.append("socket-path-change")
        _remove_scratch_members(self.source_fd, _HELPER_FILES, failures, "scratch-helper-unlink")
        _remove_scratch_members(self.root_fd, (_CONTAINER_IDFILE, _POD_IDFILE), failures,
                                "scratch-idfile-unlink", missing_ok=True)
        if socket_exists and not socket_changed:
            _remove_scratch_members(self.provider_fd, (_SOCKET_NAME,), failures,
                                    "scratch-socket-unlink")
        for name, parent_fd, child_fd in (
            ("source", self.root_fd, self.source_fd),
            ("provider", self.root_fd, self.provider_fd),
            (self.root.name, self.tmp_fd, self.root_fd),
        ):
            try:
                entry = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                _verify_held_directory(entry, child_fd)
                os.rmdir(name, dir_fd=parent_fd)
            except (OSError, EvidenceError):
                failures.append("scratch-dir-remove")

    def __enter__(self):
        return self

    def __exit__(self, _type, _value, _traceback):
        try:
            self.close()
        except Exception as cleanup:
            if _value is None:
                raise
            _value.add_note(f"Synthetic cleanup also failed: {cleanup}")
        return False


def _stop_selfcheck_child(child, pidfd):
    try:
        if pidfd is None:
            child.kill()
        elif pidfd_live(pidfd):
            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _reap_selfcheck_child(child):
    try:
        child.wait(timeout=6)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(timeout=2)


class _SelfcheckCleanup:
    """Retain the first control exception until every owned resource is handled."""

    def __init__(self):
        self.failures = []
        self.interrupt = None

    def attempt(self, label, ordinary_errors, operation, *args):
        try:
            operation(*args)
        except ordinary_errors:
            self.failures.append(label)
        except BaseException as error:
            if not isinstance(error, (KeyboardInterrupt, SystemExit)):
                raise
            if self.interrupt is None:
                self.interrupt = error

    def finish(self, primary):
        if self.interrupt is not None:
            if self.failures:
                self.interrupt.add_note("Disposable self-check cleanup also failed: "
                                        + ",".join(self.failures))
            if primary is not None and self.interrupt is not primary:
                raise self.interrupt from primary
            raise self.interrupt
        if self.failures:
            detail = "Disposable self-check cleanup uncertain: " + ",".join(self.failures)
            if primary is None:
                raise EvidenceError(detail)
            primary.add_note(detail)


def _clean_selfcheck(children, held, primary):
    cleanup = _SelfcheckCleanup()
    for index, child in enumerate(children):
        pidfd = held[index] if index < len(held) else None
        cleanup.attempt("signal", (OSError,), _stop_selfcheck_child, child, pidfd)
    for child in children:
        cleanup.attempt("reap", (OSError, subprocess.TimeoutExpired), _reap_selfcheck_child, child)
    for pidfd in held:
        cleanup.attempt("pidfd-close", (OSError,), os.close, pidfd)
    cleanup.finish(primary)


def distinct_task_selfcheck():
    """Use two disposable same-UID children to reject singleton pidfd inodes."""
    children = []
    held = []
    primary_error = None
    try:
        for _ in range(2):
            child = subprocess.Popen(
                ("/usr/bin/sleep", "5"), env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            children.append(child)
            held.append(os.pidfd_open(child.pid))
        identities = require_distinct_live_tasks(*held)
        return [list(item) for item in identities]
    except BaseException as error:
        primary_error = error
        raise
    finally:
        _clean_selfcheck(children, held, primary_error)


def calibrate(podman, *, image, source_dir, source_hashes):
    """Two fresh positives only; no directional or production verdict."""
    selfcheck = distinct_task_selfcheck()
    cases = []
    # Draw without replacement directly from the OS-backed secure generator.
    available = list(range(1024))
    categories = [available.pop(secrets.randbelow(len(available))) for _ in range(4)]
    levels = []
    for pair in (categories[:2], categories[2:]):
        low, high = sorted(pair)
        levels.append(f"s0:c{low},c{high}")
    for level in levels:
        with PositiveControl(podman, image=image, source_dir=source_dir,
                             source_hashes=source_hashes, mcs_level=level) as control:
            case = control.measure(os.urandom(_NONCE_LENGTH))
        case["cleanup"] = {"exact_container_pod_and_scratch_absent": True}
        cases.append(case)
    if (cases[0]["pod_id"] == cases[1]["pod_id"]
            or cases[0]["container_id"] == cases[1]["container_id"]
            or cases[0]["nonce_hex"] == cases[1]["nonce_hex"]
            or _mcs(cases[0]["process_label"]) == _mcs(cases[1]["process_label"])):
        raise EvidenceError("Calibration generations were not independent")
    return {
        "schema": "google-peer-identity-calibration-v1",
        "endpoint_sequence": "prebound_identity_control",
        "production_held_start_qualified": False,
        "production_verdict": "UNQUALIFIED",
        "direction_verdicts": {
            "relay_as_seen_by_broker": "NOT_EVALUATED",
            "broker_as_seen_by_relay": "NOT_EVALUATED",
        },
        "distinct_task_pidfs": selfcheck,
        "cases": cases,
    }
