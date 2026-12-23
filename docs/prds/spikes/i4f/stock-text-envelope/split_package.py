"""Build and measure private I4f package inputs from reviewed, offline pins.

Use trusted Linux procfs, source and Git. Verification records byte measurements
during the call. Executable review, staging custody and guest approval are separate.
"""

from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass
from datetime import date
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

import musl_intake
from split_preflight import (
    FileIdentity, PreflightError, VerifiedFile, _at, _identity, _is_digest,
    _opened, _readable, _require, _unique_keys,
)


SCHEMA = "oc-i4f-split-package-v1"
SCOPE = "offline-package-inputs"
MANIFEST = "split-manifest.json"
CONTROL = "control.tar"
STAGE_FILES = (MANIFEST, CONTROL, musl_intake.IMAGE, musl_intake.SOURCE)
CAPTURE = "docs/prds/spikes/i4f/stock-text-envelope/capture.py"
CONFIG_SHA = "804ee8dce3aaeedd6c1044dd4995d581021904f75a5c408ad6fff6e418f8d504"
MAX_MANIFEST = 64 * 1024
MAX_CONTROL = 128 * musl_intake.MIB - MAX_MANIFEST
MAX_MEMBERS = 128
BLOCK = 512
END = bytes(2 * BLOCK)
CHUNK = 128 * 1024
OID = re.compile(r"[0-9a-f]{40}")
CASE = re.compile(r"[0-9a-f]{32}")
DAY = re.compile(r"\d{4}-\d{2}-\d{2}", re.ASCII)
PRINTABLE_ASCII = re.compile(r"[\x20-\x7e]+")
GIT_MODE = {b"100644", b"100755"}
OCI_SHA_PREFIX = "sha256:"
CLEANUP_FAILURE = "could not completely discard owned scratch stage"


@dataclass(frozen=True, slots=True)
class GitOrigin:
    repo_path: str
    blob: str


@dataclass(frozen=True, slots=True)
class MemberPin:
    path: str
    roles: tuple[str, ...]
    sha256: str
    origin: GitOrigin | None  # None identifies the one optional fixed config.


@dataclass(frozen=True, slots=True)
class Controller:
    commit: str
    tree: str
    launcher_sha256: str
    containerfile_agent_sha256: str
    capture_sha256: str


@dataclass(frozen=True, slots=True)
class Selection:
    case_id: str
    utc_day: str
    controller: Controller
    members: tuple[MemberPin, ...]
    evidence_bytes: int
    config_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class Capacity:
    free_bytes: int
    quota_bytes: int


@dataclass(frozen=True, slots=True)
class DetachedPins:
    manifest_sha256: str
    package_sha256: str


@dataclass(frozen=True, slots=True)
class Expectations:
    selection: Selection
    pins: DetachedPins
    capacity: Capacity


@dataclass(frozen=True, slots=True)
class HeldDataInputs:
    image_fd: int
    source_fd: int
    scratch_parent: Path
    capacity: Capacity
    fixed_config: bytes | None = None


@dataclass(frozen=True, slots=True)
class PackageMeasurement:
    stage: FileIdentity
    files: tuple[VerifiedFile, ...]
    pins: DetachedPins
    required_bytes: int
    containerfile_agent_changed: bool


@dataclass(frozen=True, slots=True)
class Assembly:
    stage: Path
    measurement: PackageMeasurement


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("utf-8")


def _object(value, fields):
    _require(type(value) is dict and value.keys() == set(fields.split()),
             "invalid manifest field set")


def _counter(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def _is_oid(value):
    return type(value) is str and OID.fullmatch(value) is not None


def _path(value):
    _require(type(value) is str and PRINTABLE_ASCII.fullmatch(value) and "\\" not in value
             and all(part not in ("", ".", "..") for part in value.split("/")),
             "invalid relative inventory path")
    return value


def _inventory(paths):
    unique = set(paths)
    _require(len(paths) == len(unique), "duplicate inventory path")
    for path in paths:
        parent, _, _ = path.rpartition("/")
        while parent:
            _require(parent not in unique, "inventory file/directory collision")
            parent, _, _ = parent.rpartition("/")


def _ustar_path(path):
    raw = _path(path).encode("ascii")
    if len(raw) <= 100:
        return raw, b""
    prefix, sep, name = raw.rpartition(b"/")
    _require(sep and len(prefix) <= 155 and len(name) <= 100, "path does not fit canonical USTAR")
    return name, prefix


def _header(path, size):
    name, prefix = _ustar_path(path)
    _require(_counter(size, 0, MAX_CONTROL), "control member size outside bound")
    raw = bytearray(BLOCK)
    raw[:len(name)] = name
    raw[100:124] = b"0000444\0" + b"0000000\0" * 2
    raw[124:148] = f"{size:011o}\0".encode("ascii") + b"00000000000\0"
    raw[148:157] = b"        0"
    raw[257:265] = b"ustar\x0000"
    raw[329:345] = b"0000000\0" * 2
    raw[345:345 + len(prefix)] = prefix
    raw[148:156] = f"{sum(raw):06o}\0 ".encode("ascii")
    return bytes(raw)


def _padding(size):
    return bytes(-size % BLOCK)


def _roles(value):
    return (type(value) is tuple and bool(value)
            and all(type(role) is str and PRINTABLE_ASCII.fullmatch(role) for role in value)
            and tuple(sorted(set(value))) == value)


def _git_origin_path(origin):
    _require(type(origin) is GitOrigin and _is_oid(origin.blob), "invalid Git origin pin")
    path = _path(origin.repo_path)
    _require(path != "oc-sandbox", "launcher restricted to provenance")
    return path


def _selection(selection):
    _require(type(selection) is Selection and type(selection.case_id) is str
             and CASE.fullmatch(selection.case_id) and int(selection.case_id, 16),
             "invalid reviewed case ID")
    day = selection.utc_day
    _require(type(day) is str and DAY.fullmatch(day), "invalid reviewed UTC day")
    try:
        date.fromisoformat(day)
    except ValueError as error:
        raise PreflightError("invalid reviewed UTC day") from error
    controller = selection.controller
    _require(type(controller) is Controller and _is_oid(controller.commit) and _is_oid(controller.tree)
             and _is_digest(controller.launcher_sha256) and _is_digest(controller.containerfile_agent_sha256)
             and controller.capture_sha256 == musl_intake.CAPTURE_SHA,
             "invalid reviewed controller provenance")
    _require(_counter(selection.evidence_bytes, 1, 512 * musl_intake.MIB), "invalid reviewed evidence budget")
    members = selection.members
    _require(type(members) is tuple and 1 <= len(members) <= MAX_MEMBERS, "reviewed member count outside bound")
    paths, origins = [], []
    config_count = 0
    for member in members:
        _require(type(member) is MemberPin and _is_digest(member.sha256) and _roles(member.roles),
                 "invalid reviewed member pin")
        _ustar_path(member.path)
        paths.append(member.path)
        origin_path = None
        if member.origin is None:
            config_count += 1
            _require(member.sha256 == selection.config_sha256 == CONFIG_SHA, "fixed config pin mismatch")
        else:
            origin_path = _git_origin_path(member.origin)
            origins.append(origin_path)
        if origin_path == CAPTURE or member.path.rsplit("/", 1)[-1] == "capture.py":
            _require(member.sha256 == controller.capture_sha256, "packed capture digest mismatch")
    _inventory(paths)
    _inventory(origins)
    _require(paths == sorted(paths), "reviewed members must be in ASCII path order")
    _require(config_count == int(selection.config_sha256 is not None), "fixed config count mismatch")


def _member_record(member, size):
    origin = {"kind": "fixed-config"} if member.origin is None else {"kind": "git", **asdict(member.origin)}
    return {"path": member.path, "roles": list(member.roles), "bytes": size,
            "sha256": member.sha256, "origin": origin}


def _reject_number(_value):
    raise PreflightError("unexpected manifest number")


def _read_manifest(raw, selection):
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys,
                          parse_constant=_reject_number, parse_float=_reject_number)
        _require(_canonical(data) == raw, "noncanonical manifest JSON")
    except PreflightError:
        raise
    except (ValueError, RecursionError):
        raise PreflightError("invalid manifest JSON") from None
    _object(data, "schema scope case_id utc_day controller image_build_source oci control capacity")
    _require(data["schema"] == SCHEMA and data["scope"] == SCOPE, "unsupported package manifest")
    _require(data["case_id"] == selection.case_id and data["utc_day"] == selection.utc_day,
             "manifest case or UTC day differs from reviewed selection")
    _require(data["controller"] == asdict(selection.controller), "manifest controller provenance mismatch")

    source = data["image_build_source"]
    _object(source, "bytes sha256 commit tree containerfile_agent_sha256")
    _require(_counter(source["bytes"], 1, musl_intake.SOURCE_SIZE) and _is_oid(source["commit"])
             and _is_oid(source["tree"]) and _is_digest(source["sha256"])
             and _is_digest(source["containerfile_agent_sha256"]), "invalid image-build source pin")
    oci = data["oci"]
    _object(oci, "bytes sha256 converted_manifest_sha256 source_local_manifest_sha256 config_sha256 closure_sha256")
    _require(_counter(oci["bytes"], 1, musl_intake.IMAGE_SIZE)
             and all(_is_digest(value) for key, value in oci.items() if key != "bytes"), "invalid OCI pin")

    control = data["control"]
    _object(control, "bytes sha256 members")
    _require(_counter(control["bytes"], 1, MAX_CONTROL) and _is_digest(control["sha256"]),
             "invalid control archive pin")
    rows = control["members"]
    _require(type(rows) is list and len(rows) == len(selection.members), "control member count mismatch")
    length = len(END)
    for row, member in zip(rows, selection.members, strict=True):
        _object(row, "path roles bytes sha256 origin")
        size = row["bytes"]
        _require(_counter(size, 0, MAX_CONTROL) and row == _member_record(member, size),
                 "manifest member differs from reviewed inventory")
        length += BLOCK + size + (-size % BLOCK)
    _require(length == control["bytes"], "manifest control size mismatch")

    capacity = data["capacity"]
    _object(capacity, "evidence_bytes required_bytes")
    _require(_counter(capacity["evidence_bytes"], 1, 512 * musl_intake.MIB)
             and capacity["evidence_bytes"] == selection.evidence_bytes, "manifest evidence budget mismatch")
    _require(_counter(capacity["required_bytes"], 1, (1 << 63) - 1), "invalid manifest capacity")
    return data


def _file_policy(fd, identity):
    _require(stat.S_ISREG(identity.mode) and stat.S_IMODE(identity.mode) in (0o400, 0o600)
             and identity.links == 1 and os.fstat(fd).st_uid == os.geteuid(),
             "unsafe held package file")


def _read_mode(fd):
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    return not flags & os.O_PATH and (flags & os.O_ACCMODE) != os.O_WRONLY


def _distinct(identities):
    _require(len({(item.device, item.inode) for item in identities}) == len(identities),
             "aliased held package files")


def _exact_entries(stage):
    remaining = set(STAGE_FILES)
    # Read a fresh directory stream without touching the caller's scan offset.
    with _opened(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=stage) as scan, os.scandir(scan) as entries:
        for entry in entries:
            _require(entry.name in remaining, "unexpected stage inventory")
            remaining.remove(entry.name)
    _require(not remaining, "unexpected stage inventory")


def _check_stage(stage, before, files):
    for name, (fd, identity) in files.items():
        with _at(stage, name) as current:
            _require(_identity(fd) == _identity(current) == identity, "staged path or file changed")
    _exact_entries(stage)
    _require(_identity(stage) == before, "stage directory changed")


@contextmanager
def _duplicate(fd):
    _require(_counter(fd, 0, (1 << 31) - 1), "invalid held descriptor")
    copy = os.dup(fd)
    try:
        _require(_read_mode(copy), "expected a readable held descriptor")
        yield copy
    finally:
        os.close(copy)


@contextmanager
def _held_stage(stage_fd):
    with _duplicate(stage_fd) as stage:
        before = _identity(stage)
        _require(stat.S_ISDIR(before.mode) and stat.S_IMODE(before.mode) == 0o700
                 and os.fstat(stage).st_uid == os.geteuid(), "unsafe held stage directory")
        _exact_entries(stage)
        with ExitStack() as opened:
            files = {name: opened.enter_context(_readable(stage, name)) for name in STAGE_FILES}
            for fd, identity in files.values():
                _file_policy(fd, identity)
            _distinct([identity for _, identity in files.values()])
            yield before, files
            _check_stage(stage, before, files)


def _blocks(fd, length):
    position = 0
    while position < length:
        block = os.pread(fd, min(CHUNK, length - position), position)
        _require(block, "held file truncated")
        yield block
        position += len(block)
    _require(not os.pread(fd, 1, position), "held file grew")


def _archive_records(files):
    image_fd, image_identity = files[musl_intake.IMAGE]
    source_fd, source_identity = files[musl_intake.SOURCE]
    image, source = musl_intake.measure_archives(image_fd, source_fd)
    _require(image["bytes"] == image_identity.size and source["bytes"] == source_identity.size,
             "measured archive size mismatch")
    oci = {
        "bytes": image["bytes"], "sha256": image["sha256"],
        "converted_manifest_sha256": image["manifest"].removeprefix(OCI_SHA_PREFIX),
        "source_local_manifest_sha256": image["source_local_manifest_pin"].removeprefix(OCI_SHA_PREFIX),
        "config_sha256": image["config_id"].removeprefix(OCI_SHA_PREFIX),
        "closure_sha256": _sha(_canonical(image)),
    }
    return oci, {key: value for key, value in source.items() if key != "file"}, image["layers"]


def _capacity(capacity, layers, control_size, evidence, oci, source):
    _require(type(capacity) is Capacity, "independent capacity observations required")
    return musl_intake.budget(
        layers, control_size + MAX_MANIFEST, evidence, capacity.free_bytes, capacity.quota_bytes,
        image_bytes=oci["bytes"], source_bytes=source["bytes"],
    )["required_bytes"]


def _framed(files):
    framed = hashlib.sha256(SCHEMA.encode("ascii") + b"\0")
    measurements = []
    for name in STAGE_FILES:
        fd, identity = files[name]
        framed.update(name.encode("ascii") + b"\0" + identity.size.to_bytes(8, "big"))
        digest = hashlib.sha256()
        for block in _blocks(fd, identity.size):
            framed.update(block)
            digest.update(block)
        measurements.append(VerifiedFile(name, digest.hexdigest(), identity))
    return framed.hexdigest(), tuple(measurements)


def _blob_hasher(size):
    # SHA-1 is the Git blob ID format. An independent SHA-256 pin is also required.
    return hashlib.sha1(f"blob {size}".encode("ascii") + b"\0", usedforsecurity=False)


def _member_bytes(stream, member, size, output):
    sha256 = hashlib.sha256()
    git_blob = _blob_hasher(size)
    remaining = size
    while remaining:
        block = stream.read(min(CHUNK, remaining))
        _require(block, "control member data truncated")
        sha256.update(block)
        git_blob.update(block)
        if output is not None:
            output.write(block)
        remaining -= len(block)
    _require(sha256.hexdigest() == member.sha256, "control member SHA-256 mismatch")
    if member.origin is not None:
        _require(git_blob.hexdigest() == member.origin.blob, "control member Git blob mismatch")


def _read_control(fd, rows, selection):
    with os.fdopen(os.dup(fd), "rb") as stream:
        stream.seek(0)
        for row, member in zip(rows, selection.members, strict=True):
            size = row["bytes"]
            _require(stream.read(BLOCK) == _header(member.path, size), "noncanonical USTAR header")
            _member_bytes(stream, member, size, None)
            padding = _padding(size)
            _require(stream.read(len(padding)) == padding, "noncanonical USTAR padding")
        _require(stream.read(len(END)) == END and not stream.read(1), "invalid USTAR terminator or suffix")


def _measure(before, files, manifest, manifest_sha256, expected_package_sha256=None):
    package_sha256, measurements = _framed(files)
    digests = {entry.path: entry.sha256 for entry in measurements}
    _require(digests == {
        MANIFEST: manifest_sha256, CONTROL: manifest["control"]["sha256"],
        musl_intake.IMAGE: manifest["oci"]["sha256"],
        musl_intake.SOURCE: manifest["image_build_source"]["sha256"],
    }, "framed file digest mismatch")
    if expected_package_sha256 is not None:
        _require(package_sha256 == expected_package_sha256, "detached package pin mismatch")
    changed = (manifest["image_build_source"]["containerfile_agent_sha256"]
               != manifest["controller"]["containerfile_agent_sha256"])
    return PackageMeasurement(before, measurements, DetachedPins(digests[MANIFEST], package_sha256),
                              manifest["capacity"]["required_bytes"], changed)


def verify_stage(stage_fd, expected):
    """Measure the four staged files using independent reviewed expectations."""
    _require(type(expected) is Expectations and type(expected.pins) is DetachedPins
             and _is_digest(expected.pins.manifest_sha256) and _is_digest(expected.pins.package_sha256),
             "independent detached pins required")
    selection = expected.selection
    _selection(selection)
    try:
        with _held_stage(stage_fd) as (before, files):
            fd, identity = files[MANIFEST]
            _require(0 < identity.size <= MAX_MANIFEST, "manifest size outside bound")
            raw = b"".join(_blocks(fd, identity.size))
            _require(_sha(raw) == expected.pins.manifest_sha256, "detached manifest pin mismatch")
            manifest = _read_manifest(raw, selection)
            control_fd, control_identity = files[CONTROL]
            control = manifest["control"]
            _require(control_identity.size == control["bytes"], "held control size mismatch")
            _read_control(control_fd, control["members"], selection)
            oci, source, layers = _archive_records(files)
            _require(oci == manifest["oci"] and source == manifest["image_build_source"],
                     "held OCI or image-build source differs from manifest")
            receipt = _measure(before, files, manifest, expected.pins.manifest_sha256,
                               expected.pins.package_sha256)
            required = _capacity(expected.capacity, layers, control_identity.size,
                                 selection.evidence_bytes, oci, source)
            _require(required == receipt.required_bytes, "manifest capacity differs from measured budget")
            return receipt
    except OSError as error:
        raise PreflightError("held stage unavailable") from error


def _git_command(repo, *args):
    return ("/usr/bin/git", "--no-replace-objects", "--literal-pathspecs", "-C", os.fspath(repo), *args)


GIT_ENV = {
    "PATH": "/usr/bin:/bin",
    "LC_ALL": "C",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_NO_LAZY_FETCH": "1",
    "GIT_ALLOW_PROTOCOL": "",
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_OPTIONAL_LOCKS": "0",
}


@contextmanager
def _git_stream(repo, *args):
    with subprocess.Popen(_git_command(repo, *args), env=GIT_ENV,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        try:
            yield process.stdout
            _require(not process.stdout.read(1) and process.wait() == 0, "unexpected Git object output")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


def _git_bytes(repo, limit, *args):
    with _git_stream(repo, *args) as stream:
        data = stream.read(limit + 1)
        _require(len(data) <= limit, "Git object output exceeds bound")
    return data


def _git_tree(repo, controller):
    commit = controller.commit
    _require(_git_bytes(repo, 16, "cat-file", "-t", commit) == b"commit\n",
             "reviewed object is not a Git commit")
    data = _git_bytes(repo, musl_intake.MIB, "cat-file", "commit", commit)
    object_id = hashlib.sha1(f"commit {len(data)}".encode("ascii") + b"\0" + data,
                             usedforsecurity=False).hexdigest()
    _require(object_id == commit and data.split(b"\n", 1)[0] == b"tree " + controller.tree.encode("ascii"),
             "reviewed commit/tree mismatch")
    _require(_git_bytes(repo, 16, "cat-file", "-t", controller.tree) == b"tree\n",
             "reviewed Git tree unavailable")


def _git_entry(repo, tree, repo_path):
    raw_path = repo_path.encode("ascii")
    record = _git_bytes(repo, len(raw_path) + 80, "ls-tree", "--full-tree", "-z", tree, "--", repo_path)
    fields, tab, entry = record.partition(b"\t")
    columns = fields.split()
    _require(tab and entry == raw_path + b"\0" and len(columns) == 3,
             "literal Git inventory path missing or ambiguous")
    mode, kind, blob = columns
    _require(mode in GIT_MODE and kind == b"blob", "Git inventory path must be a regular blob")
    blob = blob.decode("ascii")
    _require(_is_oid(blob), "invalid Git inventory blob ID")
    return blob


def _git_size(repo, blob, limit):
    size = _git_bytes(repo, 32, "cat-file", "-s", blob)
    _require(size.endswith(b"\n") and size[:-1].isdigit(), "invalid Git blob length")
    length = int(size)
    _require(0 <= length <= limit, "Git blob size outside bound")
    return length


def _provenance(repo, controller):
    _git_tree(repo, controller)
    launcher_id = _git_entry(repo, controller.tree, "oc-sandbox")
    launcher = _git_bytes(repo, musl_intake.MIB, "cat-file", "blob", launcher_id)
    _require(_sha(launcher) == controller.launcher_sha256
             and _sha(musl_intake.containerfile(launcher)) == controller.containerfile_agent_sha256,
             "reviewed launcher or Containerfile.agent provenance mismatch")
    capture_id = _git_entry(repo, controller.tree, CAPTURE)
    capture = _git_bytes(repo, musl_intake.MIB, "cat-file", "blob", capture_id)
    _require(_sha(capture) == controller.capture_sha256, "reviewed capture provenance mismatch")


@contextmanager
def _new_file(stage, name):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(name, flags | os.O_CLOEXEC, 0o600, dir_fd=stage)
    with os.fdopen(fd, "wb") as output:
        os.fchmod(output.fileno(), 0o600)
        yield output


def _write_control(stage, repo, selection, config):
    records = []
    tree = selection.controller.tree
    with _new_file(stage, CONTROL) as output:
        for member in selection.members:
            origin = member.origin
            if origin is None:
                size = len(config)
            else:
                blob = _git_entry(repo, tree, origin.repo_path)
                _require(blob == origin.blob, "reviewed Git blob ID differs from literal tree path")
                size = _git_size(repo, blob, MAX_CONTROL)
            padding = _padding(size)
            _require(output.tell() + BLOCK + size + len(padding) + len(END) <= MAX_CONTROL,
                     "control archive size outside bound")
            output.write(_header(member.path, size))
            if origin is None:
                output.write(config)
            else:
                with _git_stream(repo, "cat-file", "blob", blob) as stream:
                    _member_bytes(stream, member, size, output)
            output.write(padding)
            records.append(_member_record(member, size))
        output.write(END)
    return records


def _copy_inputs(stage, copies):
    for name, (fd, identity), size in zip(
        STAGE_FILES[2:], copies, (musl_intake.IMAGE_SIZE, musl_intake.SOURCE_SIZE), strict=True,
    ):
        _require(0 < identity.size <= size, "held intake input size outside bound")
        # Preserve the caller's offset and avoid a read-side metadata write.
        readonly = os.fstatvfs(fd).f_flag & os.ST_RDONLY
        atime = 0 if readonly else os.O_NOATIME
        with _opened(f"/proc/self/fd/{fd}", os.O_RDONLY | atime) as reader, _new_file(stage, name) as output:
            _require(_identity(reader) == identity, "held intake input changed before copy")
            for block in _blocks(reader, identity.size):
                output.write(block)
    for fd, identity in copies:
        _require(_identity(fd) == identity, "held intake input changed during copy")


def _assemble_stage(stage, repo, selection, data, copies):
    rows = _write_control(stage, repo, selection, data.fixed_config)
    _copy_inputs(stage, copies)
    with ExitStack() as opened:
        files = {name: opened.enter_context(_readable(stage, name)) for name in STAGE_FILES[1:]}
        control_fd, control_identity = files[CONTROL]
        control_digest = hashlib.sha256()
        for block in _blocks(control_fd, control_identity.size):
            control_digest.update(block)
        oci, source, layers = _archive_records(files)
        required = _capacity(data.capacity, layers, control_identity.size, selection.evidence_bytes, oci, source)
        manifest = {
            "schema": SCHEMA, "scope": SCOPE, "case_id": selection.case_id, "utc_day": selection.utc_day,
            "controller": asdict(selection.controller), "image_build_source": source, "oci": oci,
            "control": {"bytes": control_identity.size, "sha256": control_digest.hexdigest(), "members": rows},
            "capacity": {"evidence_bytes": selection.evidence_bytes, "required_bytes": required},
        }
        raw = _canonical(manifest)
        _require(len(raw) <= MAX_MANIFEST, "manifest size outside bound")
        _read_manifest(raw, selection)
        with _new_file(stage, MANIFEST) as output:
            output.write(raw)
        files[MANIFEST] = opened.enter_context(_readable(stage, MANIFEST))
        before = _identity(stage)
        receipt = _measure(before, files, manifest, _sha(raw))
        _check_stage(stage, before, files)
        for fd, identity in copies:
            _require(_identity(fd) == identity, "held intake input changed during assembly")
        return receipt


def _try_cleanup(remove, name, directory, failure):
    try:
        remove(name, dir_fd=directory)
    except FileNotFoundError:
        pass
    except OSError:
        if CLEANUP_FAILURE not in getattr(failure, "__notes__", ()):
            failure.add_note(CLEANUP_FAILURE)


def assemble(trusted_repo, reviewed_selection, held_data_inputs):
    """Create an exclusive package under a trusted, private scratch parent.

    The caller keeps both input descriptors and independently reviews the
    emitted detached pins before verification. No Git ref or checkout is read.
    """
    selection, data = reviewed_selection, held_data_inputs
    _selection(selection)
    _require(type(data) is HeldDataInputs, "held intake descriptors required")
    config = data.fixed_config
    if selection.config_sha256 is None:
        _require(config is None, "unrequested fixed config bytes")
    else:
        _require(type(config) is bytes and len(config) <= MAX_CONTROL and _sha(config) == selection.config_sha256,
                 "fixed config bytes differ from reviewed pin")
    try:
        with ExitStack() as opened:
            copies = []
            for original in (data.image_fd, data.source_fd):
                fd = opened.enter_context(_duplicate(original))
                identity = _identity(fd)
                _file_policy(fd, identity)
                copies.append((fd, identity))
            _distinct([identity for _, identity in copies])
            parent = opened.enter_context(_opened(data.scratch_parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW))
            _require(stat.S_IMODE(_identity(parent).mode) == 0o700 and os.fstat(parent).st_uid == os.geteuid(),
                     "unsafe scratch parent")
            _provenance(trusted_repo, selection.controller)
            output_path = Path(data.scratch_parent).absolute()
            stage_name = Path(tempfile.mkdtemp(prefix="split-package-", dir=f"/proc/self/fd/{parent}")).name
            stage_path = output_path / stage_name
            try:
                with _opened(stage_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent) as stage:
                    try:
                        receipt = _assemble_stage(stage, trusted_repo, selection, data, copies)
                        with _opened(stage_path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW) as current:
                            _require(_identity(current) == receipt.stage, "scratch stage path changed")
                    except BaseException as failure:
                        for name in STAGE_FILES:
                            _try_cleanup(os.unlink, name, stage, failure)
                        raise
            except BaseException as failure:
                _try_cleanup(os.rmdir, stage_name, parent, failure)
                raise
            return Assembly(stage_path, receipt)
    except OSError as error:
        public_error = PreflightError("trusted source or held assembly input unavailable")
        if CLEANUP_FAILURE in getattr(error, "__notes__", ()):
            public_error.add_note(CLEANUP_FAILURE)
        raise public_error from error
