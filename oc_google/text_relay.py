"""Inert, provider-local construction of the unqualified Google relay artifact."""

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from oc_openai import session_broker as relay_mod
from oc_openai.shell_cleanup_owner import _open_owned_dir_pin
from oc_providers.contracts import MAX_PROVIDER_SLOTS, RELAY_PORT_MAX, RELAY_PORT_MIN, is_valid_instance_label


SCHEMA = "google-relay-ready/v1"
REVIEW_BASE = "96ae56aeb8b72bdec9bdbba83fbd04303f3651f4"
ENTRY = "/source/google_relay_entry.py"
_SOURCE_NAMES = ("relay.py", "session_relay.py", "google_relay_entry.py")
_JOB_NAMES = {"source", "provider", "grant", "proof"}
_JOB_NAMES_WITH_CONTROL = {*_JOB_NAMES, "google-relay-control"}
_MAX_SOURCE = 1024 * 1024
_MAX_RECORD = 64 * 1024
_OPEN_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_OPEN_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
_CREATE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
_UNSAFE = ":,\x00\t\r\n\v\f "


class GoogleRelayConstructionError(RuntimeError):
    """The one-shot inert Google relay artifact could not be constructed."""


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
    parent_identity: _Identity
    identity: _Identity

    def close(self):
        os.close(self.root_fd)
        os.close(self.parent_fd)

    def verify(self, *, private=False):
        if _Identity.from_stat(os.fstat(self.parent_fd)) != self.parent_identity:
            raise GoogleRelayConstructionError("pinned parent changed")
        current = os.fstat(self.root_fd)
        relative = os.stat(self.path.name, dir_fd=self.parent_fd, follow_symlinks=False)
        absolute = os.lstat(self.path)
        expected = self.identity
        for info in (current, relative, absolute):
            if (not stat.S_ISDIR(info.st_mode) or _Identity.from_stat(info) != expected):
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
    parents: tuple[tuple[str, _Identity], ...] = ()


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
    if (not candidate.is_absolute() or text != os.path.normpath(text)
            or any(character in text for character in _UNSAFE)):
        raise GoogleRelayConstructionError("unsafe absolute path")
    return candidate


def _pin(path, *, private):
    path = _safe_absolute(path)
    pinned = _open_owned_dir_pin(str(path))
    if pinned is None:
        raise GoogleRelayConstructionError("directory could not be pinned")
    parent_fd, root_fd, dev, ino = pinned
    result = _Pin(
        path, parent_fd, root_fd, _Identity.from_stat(os.fstat(parent_fd)), _Identity.from_stat(os.fstat(root_fd)),
    )
    try:
        if (result.identity.dev, result.identity.ino) != (dev, ino):
            raise GoogleRelayConstructionError("pin identity changed")
        result.verify(private=private)
        return result
    except BaseException:
        result.close()
        raise


def _read_file(parent_fd, name, *, mode=None, expected=None):
    fd = os.open(name, _OPEN_FILE, dir_fd=parent_fd)
    try:
        before = os.fstat(fd)
        entry = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or (mode is not None and stat.S_IMODE(before.st_mode) != mode)
                or (mode is None and before.st_mode & 0o022) or before.st_nlink != 1
                or not 0 <= before.st_size <= _MAX_SOURCE
                or (before.st_dev, before.st_ino) != (entry.st_dev, entry.st_ino)):
            raise GoogleRelayConstructionError(f"invalid source member: {name}")
        data = b""
        while len(data) <= _MAX_SOURCE:
            block = os.read(fd, min(65536, _MAX_SOURCE + 1 - len(data)))
            if not block:
                break
            data += block
        after = os.fstat(fd)
        if len(data) > _MAX_SOURCE or _Identity.from_stat(after) != _Identity.from_stat(before) or len(data) != before.st_size:
            raise GoogleRelayConstructionError(f"source member changed: {name}")
        if expected is not None and data != expected:
            raise GoogleRelayConstructionError(f"source provenance mismatch: {name}")
        return _File(name, data, _Identity.from_stat(before), len(data), hashlib.sha256(data).hexdigest())
    finally:
        os.close(fd)


def _write_once(parent_fd, name, data, mode):
    fd = os.open(name, _CREATE, 0o400, dir_fd=parent_fd)
    try:
        os.fchmod(fd, mode)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise GoogleRelayConstructionError("short write")
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(parent_fd)


def _source_path(checkout, relative):
    current = os.dup(checkout.root_fd)
    parents = []
    try:
        parts = relative.split("/")
        walked = []
        for part in parts[:-1]:
            following, identity = _open_dir(current, part, mode=None)
            info = os.fstat(following)
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                os.close(following)
                raise GoogleRelayConstructionError("untrusted source directory")
            walked.append(part)
            parents.append(("/".join(walked), identity))
            os.close(current)
            current = following
        source = _read_file(current, parts[-1])
        return _File(source.name, source.data, source.identity, source.size, source.digest, tuple(parents))
    finally:
        os.close(current)


def _open_dir(parent_fd, name, *, mode=0o700, nlink=None):
    fd = os.open(name, _OPEN_DIR, dir_fd=parent_fd)
    try:
        info = os.fstat(fd)
        entry = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or (mode is not None and stat.S_IMODE(info.st_mode) != mode)
                or (info.st_dev, info.st_ino) != (entry.st_dev, entry.st_ino)
                or (nlink is not None and info.st_nlink != nlink)):
            raise GoogleRelayConstructionError(f"invalid directory: {name}")
        return fd, _Identity.from_stat(info)
    except BaseException:
        os.close(fd)
        raise


def _json(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def _manifest(members):
    payload = [{"name": item.name, "size": item.size, "mode": item.identity.mode, "sha256": item.digest}
               for item in members]
    return hashlib.sha256(_json(payload)).hexdigest()


def _verify_source_artifact(source_fd, control_fd, trusted, staged, ready_marker):
    if set(os.listdir(source_fd)) != set(_SOURCE_NAMES) or set(os.listdir(control_fd)) != {"google-relay.ready"}:
        raise GoogleRelayConstructionError("artifact set changed")
    for name in _SOURCE_NAMES:
        current = _read_file(source_fd, name, mode=0o444, expected=trusted[name].data)
        expected = staged[name]
        if (current.identity != expected.identity or current.size != expected.size
                or current.digest != expected.digest):
            raise GoogleRelayConstructionError("staged member identity changed")
    current_marker = _read_file(control_fd, "google-relay.ready", mode=0o400)
    if current_marker != ready_marker:
        raise GoogleRelayConstructionError("ready record changed")


def _verify_checkout_sources(checkout, trusted):
    mapping = {
        "relay.py": "oc_openai/managed/relay.py",
        "session_relay.py": "oc_openai/session_relay.py",
        "google_relay_entry.py": "oc_google/google_relay_entry.py",
    }
    for name, relative in mapping.items():
        current = _source_path(checkout, relative)
        if current != trusted[name]:
            raise GoogleRelayConstructionError("checkout source changed")


def _record_identity(identity):
    return {"dev": identity.dev, "ino": identity.ino, "uid": identity.uid,
            "mode": identity.mode, "nlink": identity.nlink}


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
    expected = {
        "source": job.source_dir,
        "provider": job.provider_socket.parent,
        "grant": job.grant,
        "proof": job.proof_file.parent,
    }
    if any(Path(value) != root / name for name, value in expected.items()):
        raise GoogleRelayConstructionError("job layout changed")
    if job.provider_socket != root / "provider" / "provider.sock" or job.proof_file != root / "proof" / "relay":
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
        if "google-relay.failed" not in os.listdir(control_fd):
            payload = _json({"schema": "google-relay-failed/v1", "code": "construction_failed"})
            _write_once(control_fd, "google-relay.failed", payload, 0o400)
    except BaseException:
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
    except BaseException:
        for descriptor in reversed(opened):
            os.close(descriptor)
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
    mcs_match = re.fullmatch(r"label=level:s0:c([0-9]+),c([0-9]+)", mcs[1], re.ASCII) if len(mcs) == 2 else None
    categories = tuple(map(int, mcs_match.groups())) if mcs_match is not None else ()
    agent_match = re.fullmatch(r"s0:c([0-9]+),c([0-9]+)", normalized["level"], re.ASCII)
    agent_categories = set(map(int, agent_match.groups())) if agent_match is not None else set()
    if (len(mcs) != 2 or mcs[0] != "--security-opt" or len(set(categories)) != 2
            or any(not 0 <= category <= 1023 for category in categories)
            or not set(categories).isdisjoint(agent_categories)):
        raise GoogleRelayConstructionError("relay MCS projection changed")
    suffix = [
        "--read-only", "--pids-limit=64", "--memory=128m", "--memory-swap=128m",
        "-v", f"{job.source_dir}:/source:ro,Z,nosuid,nodev,noexec",
        "-v", f"{job.provider_socket.parent}:/provider:ro,Z,nosuid,nodev,noexec",
        "-v", f"{job.grant}:/grant:ro,Z,nosuid,nodev,noexec",
        "-v", f"{job.proof_file.parent}:/proof:ro,Z,nosuid,nodev,noexec",
        normalized["relay_image"], "python3", "-B", "/source/session_relay.py", job.incarnation,
        str(job.generation), str(job.lease.deadline_ns), str(port),
    ]
    if args != [*prefix, *mcs, *suffix]:
        raise GoogleRelayConstructionError("relay argv projection changed")


def construct_unprepared_relay(spec, job, *, slot_index, port, provider_label, checkout_root=None):
    """Stage the inert entry and return one validated unprepared relay argv."""
    normalized = relay_mod._validate_spec(spec)
    if "_prepared_pod" in normalized:
        raise GoogleRelayConstructionError("prepared relay is outside this gate")
    root_path = _validate_job(job)
    _validate_authority(job, slot_index, port, provider_label)
    job_pin = checkout = None
    control_fd = None
    try:
        job_pin = _pin(root_path, private=True)
        if set(os.listdir(job_pin.root_fd)) != _JOB_NAMES:
            raise GoogleRelayConstructionError("job root is not closed")
        before_root = job_pin.identity
        layout = _open_job_layout(job_pin)
        (source_fd, source_id), (provider_fd, provider_id), (grant_fd, grant_id), (proof_fd, proof_id) = layout
        try:
            identities = (source_id, provider_id, grant_id, proof_id)
            directories = {
                "source": (source_fd, source_id), "provider": (provider_fd, provider_id),
                "grant": (grant_fd, grant_id), "proof": (proof_fd, proof_id),
            }
            if len({(item.dev, item.ino) for item in identities}) != len(identities):
                raise GoogleRelayConstructionError("aliased job layout")
            _verify_job_directories(job_pin, root_path, directories)
            # The socket pathname and proof bytes are deliberately never opened or read.
            checkout_path = _safe_absolute(
                Path(__file__).absolute().parent.parent if checkout_root is None else checkout_root,
            )
            checkout = _pin(checkout_path, private=False)
            if checkout_root is None:
                loaded = _source_path(checkout, "oc_google/text_relay.py")
                loaded_path = Path(__file__).absolute()
                loaded_info = os.lstat(loaded_path)
                if (loaded_path != checkout.path / "oc_google/text_relay.py"
                        or (loaded.identity.dev, loaded.identity.ino) != (loaded_info.st_dev, loaded_info.st_ino)):
                    raise GoogleRelayConstructionError("loaded module identity changed")
            trusted = {
                "relay.py": _source_path(checkout, "oc_openai/managed/relay.py"),
                "session_relay.py": _source_path(checkout, "oc_openai/session_relay.py"),
                "google_relay_entry.py": _source_path(checkout, "oc_google/google_relay_entry.py"),
            }
            if set(os.listdir(source_fd)) != {"relay.py", "session_relay.py"}:
                raise GoogleRelayConstructionError("source directory is not closed")
            existing = [
                _read_file(source_fd, "relay.py", mode=0o444, expected=trusted["relay.py"].data),
                _read_file(source_fd, "session_relay.py", mode=0o444, expected=trusted["session_relay.py"].data),
            ]
            try:
                os.mkdir("google-relay-control", 0o700, dir_fd=job_pin.root_fd)
            except FileExistsError as exc:
                raise GoogleRelayConstructionError("control directory already exists") from exc
            os.chmod("google-relay-control", 0o700, dir_fd=job_pin.root_fd, follow_symlinks=False)
            os.fsync(job_pin.root_fd)
            changed_root = _Identity.from_stat(os.fstat(job_pin.root_fd))
            if changed_root.nlink != before_root.nlink + 1 or changed_root.dev != before_root.dev or changed_root.ino != before_root.ino:
                raise GoogleRelayConstructionError("control directory link accounting failed")
            job_pin.identity = changed_root
            control_fd, control_id = _open_dir(job_pin.root_fd, "google-relay-control", nlink=2)
            directories["google-relay-control"] = (control_fd, control_id)
            _verify_absolute_child(root_path, "google-relay-control", control_id)
            if set(os.listdir(job_pin.root_fd)) != _JOB_NAMES_WITH_CONTROL or os.listdir(control_fd):
                raise GoogleRelayConstructionError("control directory is not empty")
            _write_once(source_fd, "google_relay_entry.py", trusted["google_relay_entry.py"].data, 0o444)
            members = existing + [_read_file(source_fd, "google_relay_entry.py", mode=0o444,
                                             expected=trusted["google_relay_entry.py"].data)]
            if set(os.listdir(source_fd)) != set(_SOURCE_NAMES):
                raise GoogleRelayConstructionError("staged source is not closed")
            manifest = _manifest(members)
            member_records = [
                {"name": item.name, **_record_identity(item.identity), "size": item.size,
                 "sha256": item.digest} for item in members
            ]
            ready = _json({
                "schema": SCHEMA, "review_base": REVIEW_BASE, "source_manifest_sha256": manifest,
                "staged_manifest_sha256": hashlib.sha256(_json(member_records)).hexdigest(),
                "job_parent": _record_identity(job_pin.parent_identity),
                "job_root": _record_identity(job_pin.identity), "source": _record_identity(source_id),
                "provider": _record_identity(provider_id), "grant": _record_identity(grant_id),
                "proof": _record_identity(proof_id),
                "control": _record_identity(control_id), "checkout": _record_identity(checkout.identity),
                "checkout_parent": _record_identity(checkout.parent_identity),
                "members": member_records,
            })
            if len(ready) > _MAX_RECORD:
                raise GoogleRelayConstructionError("ready record is too large")
            _write_once(control_fd, "google-relay.ready", ready, 0o400)
            marker = _read_file(control_fd, "google-relay.ready", mode=0o400)
            if marker.data != ready or set(os.listdir(control_fd)) != {"google-relay.ready"}:
                raise GoogleRelayConstructionError("ready record changed")
            for pin in (job_pin, checkout):
                pin.verify(private=pin is job_pin)
            if set(os.listdir(job_pin.root_fd)) != _JOB_NAMES_WITH_CONTROL:
                raise GoogleRelayConstructionError("job root changed")
            _verify_job_directories(job_pin, root_path, directories)
            staged = {item.name: item for item in members}
            _verify_source_artifact(source_fd, control_fd, trusted, staged, marker)
            _verify_checkout_sources(checkout, trusted)
            authority = _snapshot_authority(normalized, job)
            args = relay_mod._build_relay_args(
                normalized, job, slot_index=slot_index, port=port, provider_label=provider_label,
            )
            _verify_authority(authority, spec, normalized, job)
            if _validate_job(job) != root_path:
                raise GoogleRelayConstructionError("job changed during projection")
            _validate_authority(job, slot_index, port, provider_label)
            _validate_builder_args(args, normalized, job, slot_index, port, provider_label)
            result = list(args)
            entry_index = result.index("/source/session_relay.py")
            result[entry_index] = ENTRY
            comparison = list(result)
            comparison[entry_index] = "/source/session_relay.py"
            if comparison != args:
                raise GoogleRelayConstructionError("relay argv delta widened")
            for pin in (job_pin, checkout):
                pin.verify(private=pin is job_pin)
            if set(os.listdir(job_pin.root_fd)) != _JOB_NAMES_WITH_CONTROL:
                raise GoogleRelayConstructionError("job root changed")
            _verify_job_directories(job_pin, root_path, directories)
            _verify_source_artifact(source_fd, control_fd, trusted, staged, marker)
            _verify_checkout_sources(checkout, trusted)
            return result
        finally:
            for fd in (source_fd, provider_fd, grant_fd, proof_fd):
                os.close(fd)
    except BaseException as exc:
        if control_fd is not None:
            _record_failed_marker(control_fd)
        if isinstance(exc, GoogleRelayConstructionError):
            raise
        raise GoogleRelayConstructionError("Google relay construction failed") from exc
    finally:
        if control_fd is not None:
            os.close(control_fd)
        if checkout is not None:
            checkout.close()
        if job_pin is not None:
            job_pin.close()
