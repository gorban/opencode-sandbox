"""Inert, provider-local construction of the unqualified Google relay artifact."""

from contextlib import ExitStack
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from oc_openai import session_broker as relay_mod
from oc_openai.session_relay import RELAY_MEMORY_LIMIT
from oc_openai.shell_cleanup_owner import _open_owned_dir_pin
from oc_providers.contracts import MAX_PROVIDER_SLOTS, RELAY_PORT_MAX, RELAY_PORT_MIN, is_valid_instance_label

from .native_artifacts import _listdir_fresh


SCHEMA = "google-relay-ready/v1"
REVIEW_BASE = "96ae56aeb8b72bdec9bdbba83fbd04303f3651f4"
ENTRY = "/source/google_relay_entry.py"
_RELAY_SOURCE = "relay.py"
_SESSION_SOURCE = "session_relay.py"
_GOOGLE_ENTRY_SOURCE = "google_relay_entry.py"
_READY_RECORD = "google-relay.ready"
_FAILED_RECORD = "google-relay.failed"
_SESSION_ENTRY = "/source/session_relay.py"
_SOURCE_NAMES = (_RELAY_SOURCE, _SESSION_SOURCE, _GOOGLE_ENTRY_SOURCE)
_JOB_NAMES = {"source", "provider", "grant", "proof"}
_JOB_NAMES_WITH_CONTROL = {*_JOB_NAMES, "google-relay-control"}
_MAX_SOURCE = 1024 * 1024
_MAX_RECORD = 64 * 1024
_OPEN_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_OPEN_PATH_DIR = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_OPEN_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
_CREATE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
_UNSAFE = ":,\x00\t\r\n\v\f "
_MAX_HELD_DESCRIPTORS = 16


class GoogleRelayConstructionError(RuntimeError):
    """The one-shot inert Google relay artifact could not be constructed."""


@dataclass(frozen=True)
class _DirIdentity:
    dev: int
    ino: int
    uid: int
    mode: int

    @classmethod
    def from_stat(cls, info):
        return cls(info.st_dev, info.st_ino, info.st_uid, stat.S_IMODE(info.st_mode))


@dataclass(frozen=True)
class _Identity:
    dev: int
    ino: int
    uid: int
    mode: int
    nlink: int

    @classmethod
    def from_stat(cls, info):
        return cls(info.st_dev, info.st_ino, info.st_uid, stat.S_IMODE(info.st_mode), info.st_nlink)


@dataclass
class _Pin:
    path: Path
    parent_fd: int
    root_fd: int
    parent_identity: _DirIdentity
    identity: _Identity | _DirIdentity

    def close(self):
        descriptors = tuple(
            descriptor for descriptor in (self.root_fd, self.parent_fd) if descriptor is not None
        )
        self.root_fd = self.parent_fd = None
        _close_all(descriptors)

    def verify(self, *, private=False):
        if _DirIdentity.from_stat(os.fstat(self.parent_fd)) != self.parent_identity:
            raise GoogleRelayConstructionError("pinned parent changed")
        current = os.fstat(self.root_fd)
        relative = os.stat(self.path.name, dir_fd=self.parent_fd, follow_symlinks=False)
        absolute = os.lstat(self.path)
        expected = self.identity
        identity_cls = type(expected)
        for info in (current, relative, absolute):
            if not stat.S_ISDIR(info.st_mode) or identity_cls.from_stat(info) != expected:
                raise GoogleRelayConstructionError("pinned directory changed")
        if current.st_uid != os.geteuid() or (private and stat.S_IMODE(current.st_mode) != 0o700):
            raise GoogleRelayConstructionError("pinned directory is not private")
        if not private and current.st_mode & 0o022:
            raise GoogleRelayConstructionError("checkout root is writable by another user")


@dataclass(frozen=True)
class _File:
    name: str
    data: bytes
    identity: _Identity
    size: int
    digest: str
    parents: tuple[tuple[str, _DirIdentity], ...] = ()


class _Custody:
    """Keep original source objects alive until the final path readback."""

    def __init__(self):
        self._held = []

    def hold(self, descriptor, identity):
        if len(self._held) >= _MAX_HELD_DESCRIPTORS:
            raise GoogleRelayConstructionError("source descriptor bound exceeded")
        self._held.append((descriptor, identity))

    def verify(self):
        for descriptor, identity in self._held:
            if type(identity).from_stat(os.fstat(descriptor)) != identity:
                raise GoogleRelayConstructionError("retained source changed")

    def close(self):
        descriptors = [descriptor for descriptor, _identity in reversed(self._held)]
        self._held.clear()
        _close_all(descriptors)


@dataclass
class _ControlOwner:
    descriptor: int | None = None


def _finish_cleanup(closers, *, primary=None):
    first_oserror = None

    def run_closer(closer):
        nonlocal first_oserror
        try:
            closer()
        except OSError as exc:
            if primary is not None:
                primary.add_note(f"cleanup also failed: {exc!r}")
            elif first_oserror is None:
                first_oserror = exc

    try:
        with ExitStack() as stack:
            for closer in reversed(tuple(closers)):
                stack.callback(run_closer, closer)
    except BaseException as control:
        if first_oserror is not None:
            control.add_note(f"cleanup also failed: {first_oserror!r}")
        if primary is not None and control is not primary and control.__context__ is None:
            control.__context__ = primary
        raise
    if first_oserror is not None:
        raise first_oserror


def _run_diagnostic(action, *, primary):
    def retain_primary(_exc_type, exception, _traceback):
        if exception is not None and exception is not primary and exception.__context__ is None:
            exception.__context__ = primary
        return False

    with ExitStack() as stack:
        stack.push(retain_primary)
        try:
            action()
        except (OSError, RuntimeError) as failure:
            primary.add_note(f"diagnostic also failed: {failure!r}")


def _close_all(descriptors, *, primary=None):
    _finish_cleanup(
        (lambda descriptor=descriptor: os.close(descriptor) for descriptor in descriptors),
        primary=primary,
    )


def _close_owners(owners, *, primary=None):
    _finish_cleanup(
        (owner.close for owner in owners if owner is not None),
        primary=primary,
    )


def _finalize_constructor(owners, control, primary):
    def retain_primary(_exc_type, exception, _traceback):
        if exception is not None and primary is not None and exception.__context__ is None:
            exception.__context__ = primary
        return False

    def record_failure(_exc_type, exception, _traceback):
        selected = exception if exception is not None else primary
        if (control.descriptor is not None and selected is not None
                and not isinstance(selected, (KeyboardInterrupt, SystemExit))):
            _run_diagnostic(
                lambda: _record_failed_marker(control.descriptor), primary=selected,
            )
        return False

    def close_control(_exc_type, exception, _traceback):
        selected = exception if exception is not None else primary
        descriptor, control.descriptor = control.descriptor, None
        if descriptor is not None:
            _close_all((descriptor,), primary=selected)
        return False

    with ExitStack() as stack:
        stack.push(retain_primary)
        stack.push(close_control)
        stack.push(record_failure)
        stack.callback(_close_owners, owners, primary=primary)


@dataclass(frozen=True)
class _Authority:
    normalized: dict
    root: Path
    source: Path
    provider_socket: Path
    grant: Path
    proof_file: Path
    incarnation: str
    generation: int
    lease: object
    lease_directory: Path
    lease_active_record: bytes
    lease_deadline_ns: int
    lease_directory_identity: tuple[int, int]
    lease_lock_identity: tuple[int, int]
    lease_lifetime_identity: tuple[int, int]


def _safe_absolute(path):
    if type(path) is not str and not isinstance(path, Path):
        raise GoogleRelayConstructionError("path is not lexical")
    text = str(path)
    candidate = Path(text)
    if (not candidate.is_absolute() or not candidate.name or text.startswith("//")
            or text != os.path.normpath(text)
            or any(character in text for character in _UNSAFE)):
        raise GoogleRelayConstructionError("unsafe absolute path")
    return candidate


def _pin(path, *, private):
    path = _safe_absolute(path)
    pinned = _open_owned_dir_pin(str(path))
    if pinned is None:
        raise GoogleRelayConstructionError("directory could not be pinned")
    parent_fd, root_fd, dev, ino = pinned
    result = None
    try:
        identity_cls = _Identity if private else _DirIdentity
        result = _Pin(
            path, parent_fd, root_fd, _DirIdentity.from_stat(os.fstat(parent_fd)),
            identity_cls.from_stat(os.fstat(root_fd)),
        )
        if (result.identity.dev, result.identity.ino) != (dev, ino):
            raise GoogleRelayConstructionError("pin identity changed")
        result.verify(private=private)
        return result
    except BaseException as exc:
        if result is None:
            _close_all((root_fd, parent_fd), primary=exc)
        else:
            _close_owners((result,), primary=exc)
        raise


def _read_file(parent_fd, name, *, mode=None, expected=None, custody=None, max_size=_MAX_SOURCE):
    fd = os.open(name, _OPEN_FILE, dir_fd=parent_fd)
    primary = None
    try:
        before = os.fstat(fd)
        entry = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or (mode is not None and stat.S_IMODE(before.st_mode) != mode)
                or (mode is None and before.st_mode & 0o022) or before.st_nlink != 1
                or not 0 <= before.st_size <= max_size
                or (before.st_dev, before.st_ino) != (entry.st_dev, entry.st_ino)):
            raise GoogleRelayConstructionError(f"invalid source member: {name}")
        data = b""
        while len(data) <= max_size:
            block = os.read(fd, min(65536, max_size + 1 - len(data)))
            if not block:
                break
            data += block
        after = os.fstat(fd)
        final_entry = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if (len(data) > max_size or _Identity.from_stat(after) != _Identity.from_stat(before)
                or _Identity.from_stat(final_entry) != _Identity.from_stat(before)
                or len(data) != before.st_size):
            raise GoogleRelayConstructionError(f"source member changed: {name}")
        if expected is not None and data != expected:
            raise GoogleRelayConstructionError(f"source provenance mismatch: {name}")
        identity = _Identity.from_stat(before)
        result = _File(name, data, identity, len(data), hashlib.sha256(data).hexdigest())
        if custody is not None:
            custody.hold(fd, identity)
            fd = None
        return result
    except BaseException as exc:
        primary = exc
        raise
    finally:
        if fd is not None:
            descriptor, fd = fd, None
            _close_all((descriptor,), primary=primary)


def _write_once(parent_fd, name, data, mode):
    fd = os.open(name, _CREATE, 0o400, dir_fd=parent_fd)
    primary = None
    try:
        os.fchmod(fd, mode)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise GoogleRelayConstructionError("short write")
            view = view[written:]
        os.fsync(fd)
    except BaseException as exc:
        primary = exc
        raise
    finally:
        descriptor, fd = fd, None
        _close_all((descriptor,), primary=primary)
    os.fsync(parent_fd)


def _source_path(checkout, relative, *, custody=None):
    current = os.dup(checkout.root_fd)
    parents = []
    primary = None
    try:
        parts = relative.split("/")
        walked = []
        for part in parts[:-1]:
            following, identity = _open_dir(current, part, mode=None, track_nlink=False)
            following_primary = None
            try:
                info = os.fstat(following)
                if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                    raise GoogleRelayConstructionError("untrusted source directory")
                walked.append(part)
                parents.append(("/".join(walked), identity))
                if custody is not None:
                    duplicate = os.dup(following)
                    try:
                        custody.hold(duplicate, identity)
                    except BaseException as exc:
                        _close_all((duplicate,), primary=exc)
                        raise
                previous, current, following = current, following, None
                _close_all((previous,))
            except BaseException as exc:
                following_primary = exc
                raise
            finally:
                if following is not None:
                    descriptor, following = following, None
                    _close_all((descriptor,), primary=following_primary)
        source = _read_file(current, parts[-1], custody=custody)
        if _DirIdentity.from_stat(os.fstat(current)) != parents[-1][1]:
            raise GoogleRelayConstructionError("source parent changed")
        return _File(source.name, source.data, source.identity, source.size, source.digest, tuple(parents))
    except BaseException as exc:
        primary = exc
        raise
    finally:
        descriptor, current = current, None
        _close_all((descriptor,), primary=primary)


def _open_dir(parent_fd, name, *, mode=0o700, nlink=None, track_nlink=True):
    fd = os.open(name, _OPEN_DIR, dir_fd=parent_fd)
    try:
        info = os.fstat(fd)
        entry = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or (mode is not None and stat.S_IMODE(info.st_mode) != mode)
                or (info.st_dev, info.st_ino) != (entry.st_dev, entry.st_ino)
                or (nlink is not None and info.st_nlink != nlink)):
            raise GoogleRelayConstructionError(f"invalid directory: {name}")
        identity_cls = _Identity if track_nlink else _DirIdentity
        return fd, identity_cls.from_stat(info)
    except BaseException as exc:
        descriptor, fd = fd, None
        _close_all((descriptor,), primary=exc)
        raise


def _json(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def _manifest(members):
    payload = [{"name": item.name, "size": item.size, "mode": item.identity.mode, "sha256": item.digest}
               for item in members]
    return hashlib.sha256(_json(payload)).hexdigest()


def _verify_source_artifact(source_fd, control_fd, trusted, staged, ready_marker):
    if set(_listdir_fresh(source_fd)) != set(_SOURCE_NAMES) or set(_listdir_fresh(control_fd)) != {_READY_RECORD}:
        raise GoogleRelayConstructionError("artifact set changed")
    for name in _SOURCE_NAMES:
        current = _read_file(source_fd, name, mode=0o444, expected=trusted[name].data)
        expected = staged[name]
        if (current.identity != expected.identity or current.size != expected.size
                or current.digest != expected.digest):
            raise GoogleRelayConstructionError("staged member identity changed")
    current_marker = _read_file(control_fd, _READY_RECORD, mode=0o400, max_size=_MAX_RECORD)
    if current_marker != ready_marker:
        raise GoogleRelayConstructionError("ready record changed")


def _verify_checkout_sources(checkout, trusted):
    mapping = {
        _RELAY_SOURCE: "oc_openai/managed/relay.py",
        _SESSION_SOURCE: "oc_openai/session_relay.py",
        _GOOGLE_ENTRY_SOURCE: "oc_google/google_relay_entry.py",
    }
    for name, relative in mapping.items():
        current = _source_path(checkout, relative)
        if current != trusted[name]:
            raise GoogleRelayConstructionError("checkout source changed")


def _record_identity(identity):
    record = {"dev": identity.dev, "ino": identity.ino, "uid": identity.uid, "mode": identity.mode}
    if isinstance(identity, _Identity):
        record["nlink"] = identity.nlink
    return record


def _verify_absolute_child(root, name, identity):
    info = os.lstat(root / name)
    if _Identity.from_stat(info) != identity or not stat.S_ISDIR(info.st_mode):
        raise GoogleRelayConstructionError(f"absolute child changed: {name}")


def _verify_job_directories(job_pin, root_path, directories):
    for name, (descriptor, identity) in directories.items():
        current = os.fstat(descriptor)
        relative = os.stat(name, dir_fd=job_pin.root_fd, follow_symlinks=False)
        if (_Identity.from_stat(current) != identity or _Identity.from_stat(relative) != identity
                or not stat.S_ISDIR(current.st_mode)):
            raise GoogleRelayConstructionError(f"job directory changed: {name}")
        _verify_absolute_child(root_path, name, identity)


def _validate_job(job):
    if type(job) is not relay_mod._SessionJob or not isinstance(job.lease, relay_mod.relay_mod.Lease):
        raise GoogleRelayConstructionError("invalid session job")
    root = _safe_absolute(job.root)
    source = _safe_absolute(job.source_dir)
    provider_socket = _safe_absolute(job.provider_socket)
    grant = _safe_absolute(job.grant)
    proof_file = _safe_absolute(job.proof_file)
    expected = {
        "source": source,
        "provider": provider_socket.parent,
        "grant": grant,
        "proof": proof_file.parent,
    }
    if any(Path(value) != root / name for name, value in expected.items()):
        raise GoogleRelayConstructionError("job layout changed")
    if provider_socket != root / "provider" / "provider.sock" or proof_file != root / "proof" / "relay":
        raise GoogleRelayConstructionError("job final paths changed")
    return root


def _validate_authority(job, slot_index, port, provider_label):
    label = provider_label.removeprefix("google/") if type(provider_label) is str else None
    if (type(slot_index) is not int or not 0 <= slot_index < MAX_PROVIDER_SLOTS or type(port) is not int
            or not RELAY_PORT_MIN <= port <= RELAY_PORT_MAX or type(provider_label) is not str
            or not provider_label.startswith("google/") or not is_valid_instance_label(label)
            or type(job.incarnation) is not str or not re.fullmatch(r"inc_[0-9a-f]{32}", job.incarnation, re.ASCII)
            or type(job.generation) is not int or not 1 <= job.generation <= 2**63 - 1
            or type(job.lease.deadline_ns) is not int or not 1 <= job.lease.deadline_ns <= 2**63 - 1):
        raise GoogleRelayConstructionError("invalid relay authority")


def _snapshot_authority(normalized, job):
    lease = job.lease
    return _Authority(
        dict(normalized), job.root, job.source_dir, job.provider_socket, job.grant, job.proof_file,
        job.incarnation, job.generation, lease, lease.directory, lease.active_record, lease.deadline_ns,
        lease.directory_identity, lease.lock_identity, lease.lifetime_identity,
    )


def _verify_authority(snapshot, spec, normalized, job):
    if ("_prepared_pod" in spec or "_prepared_pod" in normalized
            or relay_mod._validate_spec(spec) != snapshot.normalized or normalized != snapshot.normalized
            or job.root != snapshot.root or job.source_dir != snapshot.source
            or job.provider_socket != snapshot.provider_socket or job.grant != snapshot.grant
            or job.proof_file != snapshot.proof_file or job.incarnation != snapshot.incarnation
            or job.generation != snapshot.generation or job.lease is not snapshot.lease
            or job.lease.directory != snapshot.lease_directory
            or job.lease.active_record != snapshot.lease_active_record
            or job.lease.deadline_ns != snapshot.lease_deadline_ns
            or job.lease.directory_identity != snapshot.lease_directory_identity
            or job.lease.lock_identity != snapshot.lease_lock_identity
            or job.lease.lifetime_identity != snapshot.lease_lifetime_identity):
        raise GoogleRelayConstructionError("relay authority changed during projection")


def _record_failed_marker(control_fd):
    try:
        if _FAILED_RECORD not in os.listdir(control_fd):
            payload = _json({"schema": "google-relay-failed/v1", "code": "construction_failed"})
            _write_once(control_fd, _FAILED_RECORD, payload, 0o400)
            marker = _read_file(control_fd, _FAILED_RECORD, mode=0o400, max_size=_MAX_RECORD)
            if marker.data != payload:
                raise GoogleRelayConstructionError("failed record changed")
    except (OSError, GoogleRelayConstructionError):
        # The diagnostic is non-authoritative; never replace the construction failure.
        return


def _open_job_layout(job_pin):
    opened = []
    try:
        result = []
        for name, nlink in (("source", 2), ("provider", None), ("grant", None), ("proof", None)):
            descriptor, identity = _open_dir(job_pin.root_fd, name, nlink=nlink)
            opened.append(descriptor)
            result.append((descriptor, identity))
        return result
    except BaseException as exc:
        _close_all(reversed(opened), primary=exc)
        raise


def _validate_builder_args(args, normalized, job, slot_index, port, provider_label):
    prefix = [
        "create", "--pull=never", "--name", f"{normalized['pod']}-relay-{slot_index}",
        "--pod", normalized["pod"], "--label", "oc.sandbox=1", "--label",
        f"oc.instance={normalized['instance']}", "--label", "oc.role=provider-relay", "--label",
        f"oc.provider-slot={slot_index}", "--label", f"oc.provider={provider_label}",
        "--http-proxy=false", "--image-volume=ignore", "--log-driver=none", "--restart=no",
        "--user=0:0", "--ipc=private", "--pid=private", "--cgroupns=private", "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
    ]
    if type(args) is not list or args[:len(prefix)] != prefix:
        raise GoogleRelayConstructionError("relay argv hardening changed")
    mcs = args[len(prefix):len(prefix) + 2]
    mcs_match = re.fullmatch(r"label=level:s0:c(\d+),c(\d+)", mcs[1], re.ASCII) if len(mcs) == 2 else None
    categories = tuple(map(int, mcs_match.groups())) if mcs_match is not None else ()
    agent_match = re.fullmatch(r"s0:c(\d+),c(\d+)", normalized["level"], re.ASCII)
    agent_categories = set(map(int, agent_match.groups())) if agent_match is not None else set()
    if (len(mcs) != 2 or mcs[0] != "--security-opt" or len(categories) != 2
            or categories[0] >= categories[1] or len(agent_categories) != 2
            or any(not 0 <= category <= 1023 for category in categories)
            or set(categories) == agent_categories):
        raise GoogleRelayConstructionError("relay MCS projection changed")
    suffix = [
        "--read-only", "--pids-limit=64",
        f"--memory={RELAY_MEMORY_LIMIT}", f"--memory-swap={RELAY_MEMORY_LIMIT}",
        "-v", f"{job.source_dir}:/source:ro,Z,nosuid,nodev,noexec",
        "-v", f"{job.provider_socket.parent}:/provider:ro,Z,nosuid,nodev,noexec",
        "-v", f"{job.grant}:/grant:ro,Z,nosuid,nodev,noexec",
        "-v", f"{job.proof_file.parent}:/proof:ro,Z,nosuid,nodev,noexec",
        normalized["relay_image"], "python3", "-B", _SESSION_ENTRY, job.incarnation,
        str(job.generation), str(job.lease.deadline_ns), str(port),
    ]
    if args != [*prefix, *mcs, *relay_mod._hardening_args(normalized), *suffix]:
        raise GoogleRelayConstructionError("relay argv projection changed")


def _load_trusted_sources(checkout, custody):
    return {
        _RELAY_SOURCE: _source_path(checkout, "oc_openai/managed/relay.py", custody=custody),
        _SESSION_SOURCE: _source_path(checkout, "oc_openai/session_relay.py", custody=custody),
        _GOOGLE_ENTRY_SOURCE: _source_path(checkout, "oc_google/google_relay_entry.py", custody=custody),
    }


def _configure_control_path(path_fd):
    os.chmod(f"/proc/self/fd/{path_fd}", 0o700)
    return _Identity.from_stat(os.fstat(path_fd))


def _open_control_directory(job_pin, path_identity):
    control_fd = None
    try:
        control_fd = os.open("google-relay-control", _OPEN_DIR, dir_fd=job_pin.root_fd)
        os.fchmod(control_fd, 0o700)
        info = os.fstat(control_fd)
        entry = os.stat("google-relay-control", dir_fd=job_pin.root_fd, follow_symlinks=False)
        control_id = _Identity.from_stat(info)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700 or info.st_nlink != 2
                or _Identity.from_stat(info) != path_identity
                or (info.st_dev, info.st_ino) != (entry.st_dev, entry.st_ino)):
            raise GoogleRelayConstructionError("invalid directory: google-relay-control")
        return control_fd, control_id
    except BaseException as exc:
        if control_fd is not None:
            descriptor, control_fd = control_fd, None
            _close_all((descriptor,), primary=exc)
        raise


def _recover_control_failure(job_pin, path_fd, path_object, control_fd, primary):
    if control_fd is not None:
        _record_failed_marker(control_fd)
        return
    if path_fd is None or path_object is None:
        return
    recovery_fd = None
    try:
        os.chmod(f"/proc/self/fd/{path_fd}", 0o700)
        recovery_fd = os.open("google-relay-control", _OPEN_DIR, dir_fd=job_pin.root_fd)
        recovered = os.fstat(recovery_fd)
        if (recovered.st_dev, recovered.st_ino) == path_object:
            _record_failed_marker(recovery_fd)
    except OSError:
        pass
    finally:
        if recovery_fd is not None:
            descriptor, recovery_fd = recovery_fd, None
            _close_all((descriptor,), primary=primary)


def _create_control_directory(job_pin, root_path, before_root, control):
    path_fd = control_fd = None
    path_object = None
    primary = None
    try:
        try:
            os.mkdir("google-relay-control", 0o700, dir_fd=job_pin.root_fd)
        except FileExistsError as exc:
            raise GoogleRelayConstructionError("control directory already exists") from exc
        # A restrictive inherited umask can create mode 000. O_PATH pins that exact inode
        # without traversal permission; the proc descriptor link changes the pinned object,
        # not a replaceable basename, before the ordinary descriptor is opened and fchmod'ed.
        path_fd = os.open("google-relay-control", _OPEN_PATH_DIR, dir_fd=job_pin.root_fd)
        initial = os.fstat(path_fd)
        path_object = (initial.st_dev, initial.st_ino)
        path_identity = _configure_control_path(path_fd)
        control_fd, control_id = _open_control_directory(job_pin, path_identity)
        os.fsync(job_pin.root_fd)
        changed_root = _Identity.from_stat(os.fstat(job_pin.root_fd))
        if (changed_root.nlink != before_root.nlink + 1 or changed_root.dev != before_root.dev
                or changed_root.ino != before_root.ino):
            raise GoogleRelayConstructionError("control directory link accounting failed")
        job_pin.identity = changed_root
        _verify_absolute_child(root_path, "google-relay-control", control_id)
        if set(_listdir_fresh(job_pin.root_fd)) != _JOB_NAMES_WITH_CONTROL or _listdir_fresh(control_fd):
            raise GoogleRelayConstructionError("control directory is not empty")
        descriptor, path_fd = path_fd, None
        _close_all((descriptor,))
        control.descriptor, control_fd = control_fd, None
        return control_id
    except Exception as exc:
        primary = exc
        _run_diagnostic(
            lambda: _recover_control_failure(job_pin, path_fd, path_object, control_fd, exc),
            primary=exc,
        )
        raise
    except BaseException as exc:
        primary = exc
        raise
    finally:
        descriptors = tuple(item for item in (control_fd, path_fd) if item is not None)
        control_fd = path_fd = None
        _close_all(descriptors, primary=primary)


def _verify_existing_staged_sources(source_fd, trusted, custody):
    if set(os.listdir(source_fd)) != {_RELAY_SOURCE, _SESSION_SOURCE}:
        raise GoogleRelayConstructionError("source directory is not closed")
    return [
        _read_file(source_fd, _RELAY_SOURCE, mode=0o444,
                   expected=trusted[_RELAY_SOURCE].data, custody=custody),
        _read_file(source_fd, _SESSION_SOURCE, mode=0o444,
                   expected=trusted[_SESSION_SOURCE].data, custody=custody),
    ]


def _stage_google_entry(source_fd, trusted, existing, custody):
    _write_once(source_fd, _GOOGLE_ENTRY_SOURCE, trusted[_GOOGLE_ENTRY_SOURCE].data, 0o444)
    members = [*existing, _read_file(
        source_fd, _GOOGLE_ENTRY_SOURCE, mode=0o444,
        expected=trusted[_GOOGLE_ENTRY_SOURCE].data, custody=custody,
    )]
    if set(_listdir_fresh(source_fd)) != set(_SOURCE_NAMES):
        raise GoogleRelayConstructionError("staged source is not closed")
    return members


def _ready_payload(job_pin, checkout, identities, control_id, members):
    source_id, provider_id, grant_id, proof_id = identities
    member_records = [
        {"name": item.name, **_record_identity(item.identity), "size": item.size,
         "sha256": item.digest} for item in members
    ]
    ready = _json({
        "schema": SCHEMA, "review_base": REVIEW_BASE, "source_manifest_sha256": _manifest(members),
        "staged_manifest_sha256": hashlib.sha256(_json(member_records)).hexdigest(),
        "job_parent": _record_identity(job_pin.parent_identity),
        "job_root": _record_identity(job_pin.identity), "source": _record_identity(source_id),
        "provider": _record_identity(provider_id), "grant": _record_identity(grant_id),
        "proof": _record_identity(proof_id), "control": _record_identity(control_id),
        "checkout": _record_identity(checkout.identity),
        "checkout_parent": _record_identity(checkout.parent_identity), "members": member_records,
    })
    if len(ready) > _MAX_RECORD:
        raise GoogleRelayConstructionError("ready record is too large")
    return ready


def _verify_construction(job_pin, checkout, root_path, directories, source_fd, control_fd,
                         trusted, staged, marker, custody):
    custody.verify()
    for pin in (job_pin, checkout):
        pin.verify(private=pin is job_pin)
    if set(_listdir_fresh(job_pin.root_fd)) != _JOB_NAMES_WITH_CONTROL:
        raise GoogleRelayConstructionError("job root changed")
    _verify_job_directories(job_pin, root_path, directories)
    _verify_source_artifact(source_fd, control_fd, trusted, staged, marker)
    _verify_checkout_sources(checkout, trusted)


def _project_relay_args(spec, normalized, job, root_path, slot_index, port, provider_label):
    authority = _snapshot_authority(normalized, job)
    args = relay_mod._build_relay_args(
        normalized, job, slot_index=slot_index, port=port, provider_label=provider_label,
    )
    _verify_authority(authority, spec, normalized, job)
    if _validate_job(job) != root_path:
        raise GoogleRelayConstructionError("job changed during projection")
    _validate_authority(job, slot_index, port, provider_label)
    _validate_builder_args(args, normalized, job, slot_index, port, provider_label)
    # _validate_builder_args has fixed every element, so the entry is the only change.
    result = list(args)
    result[result.index(_SESSION_ENTRY)] = ENTRY
    return result


def _pin_checkout(checkout_root, custody):
    checkout_path = _safe_absolute(
        Path(os.path.abspath(__file__)).parent.parent if checkout_root is None else checkout_root,
    )
    checkout = _pin(checkout_path, private=False)
    try:
        if checkout_root is None:
            loaded = _source_path(checkout, "oc_google/text_relay.py", custody=custody)
            loaded_path = Path(os.path.abspath(__file__))
            loaded_info = os.lstat(loaded_path)
            if (loaded_path != checkout.path / "oc_google/text_relay.py"
                    or (loaded.identity.dev, loaded.identity.ino) !=
                    (loaded_info.st_dev, loaded_info.st_ino)):
                raise GoogleRelayConstructionError("loaded module identity changed")
        return checkout
    except BaseException as exc:
        _close_owners((checkout,), primary=exc)
        raise


def _close_layout(layout, *, primary=None):
    _close_all((descriptor for descriptor, _identity in layout), primary=primary)


def _construct_from_layout(spec, normalized, job, root_path, job_pin, checkout, layout, custody,
                           control, slot_index, port, provider_label):
    (source_fd, source_id), (provider_fd, provider_id), (grant_fd, grant_id), (proof_fd, proof_id) = layout
    identities = (source_id, provider_id, grant_id, proof_id)
    directories = {
        "source": (source_fd, source_id), "provider": (provider_fd, provider_id),
        "grant": (grant_fd, grant_id), "proof": (proof_fd, proof_id),
    }
    layout_primary = None
    try:
        if len({(item.dev, item.ino) for item in identities}) != len(identities):
            raise GoogleRelayConstructionError("aliased job layout")
        _verify_job_directories(job_pin, root_path, directories)
        trusted = _load_trusted_sources(checkout, custody)
        existing = _verify_existing_staged_sources(source_fd, trusted, custody)
        control_id = _create_control_directory(job_pin, root_path, job_pin.identity, control)
        directories["google-relay-control"] = (control.descriptor, control_id)
        members = _stage_google_entry(source_fd, trusted, existing, custody)
        ready = _ready_payload(job_pin, checkout, identities, control_id, members)
        _write_once(control.descriptor, _READY_RECORD, ready, 0o400)
        marker = _read_file(
            control.descriptor, _READY_RECORD, mode=0o400, custody=custody, max_size=_MAX_RECORD,
        )
        if marker.data != ready or set(_listdir_fresh(control.descriptor)) != {_READY_RECORD}:
            raise GoogleRelayConstructionError("ready record changed")
        staged = {item.name: item for item in members}
        _verify_construction(job_pin, checkout, root_path, directories, source_fd, control.descriptor,
                             trusted, staged, marker, custody)
        result = _project_relay_args(
            spec, normalized, job, root_path, slot_index, port, provider_label,
        )
        _verify_construction(job_pin, checkout, root_path, directories, source_fd, control.descriptor,
                             trusted, staged, marker, custody)
        return result
    except BaseException as exc:
        layout_primary = exc
        raise
    finally:
        _close_layout(layout, primary=layout_primary)


def construct_unprepared_relay(spec, job, *, slot_index, port, provider_label, checkout_root=None):
    """Stage the inert entry and return one validated unprepared relay argv."""
    if type(spec) is not dict or "_prepared_pod" in spec:
        raise GoogleRelayConstructionError("prepared relay is outside this gate")
    try:
        normalized = relay_mod._validate_spec(spec)
    except ValueError as exc:
        raise GoogleRelayConstructionError("invalid relay specification") from exc
    if "_prepared_pod" in normalized:
        raise GoogleRelayConstructionError("prepared relay is outside this gate")
    root_path = _validate_job(job)
    _validate_authority(job, slot_index, port, provider_label)
    job_pin = checkout = None
    custody = _Custody()
    control = _ControlOwner()
    primary = None
    try:
        job_pin = _pin(root_path, private=True)
        if set(os.listdir(job_pin.root_fd)) != _JOB_NAMES:
            raise GoogleRelayConstructionError("job root is not closed")
        layout = _open_job_layout(job_pin)
        # The socket pathname and proof bytes are deliberately never opened or read.
        try:
            checkout = _pin_checkout(checkout_root, custody)
        except BaseException as exc:
            _close_layout(layout, primary=exc)
            raise
        result = _construct_from_layout(
            spec, normalized, job, root_path, job_pin, checkout, layout, custody,
            control, slot_index, port, provider_label,
        )
        return result
    except Exception as exc:
        if isinstance(exc, GoogleRelayConstructionError):
            primary = exc
            raise
        primary = GoogleRelayConstructionError("Google relay construction failed")
        raise primary from exc
    except BaseException as exc:
        primary = exc
        raise
    finally:
        owners = (custody, checkout, job_pin)
        custody = checkout = job_pin = None
        _finalize_constructor(owners, control, primary)
