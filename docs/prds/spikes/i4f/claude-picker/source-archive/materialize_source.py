"""Materialize the pinned source into a single-use unprivileged quarantine.

Run from a trusted controller source directory in a trusted Linux mount
namespace, as the dedicated staging UID. A receipt records a checked copy in
quarantine. It does not authorize execution or substitute for re-verification
during transfer to a separately owned promotion stage.
"""

import hashlib
import json
import os
import re
import stat
import sys
from contextlib import ExitStack, contextmanager

import verify_source as source


TREE = "tree"
MOUNT_ID = re.compile(rb"^mnt_id:[ \t]+(\d+)$", re.ASCII | re.MULTILINE)
NEW_FILE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
CHANGED = "quarantine entry changed"
UNSAFE = "unsafe quarantine metadata"


@contextmanager
def open_entry(parent, name, flags, mode=0o600):
    fd = os.open(name, flags, mode, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def mount_id(fdinfo, fd):
    with open_entry(fdinfo, str(fd), source.READ_FLAGS | os.O_NOFOLLOW) as record:
        raw = os.read(record, 4096)
        source.require(len(raw) < 4096 and os.read(record, 1) == b"", "invalid mount identity record")
    matches = MOUNT_ID.findall(raw)
    source.require(len(matches) == 1, "missing or ambiguous mount identity")
    return int(matches[0])


def read_entry(dir_fd, name):
    return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)


def node_key(info):
    return (info.st_dev, info.st_ino)


def verify_node(fdinfo, location, fd, file_type, mode):
    info = os.fstat(fd)
    source.require(
        stat.S_IFMT(info.st_mode) == file_type and stat.S_IMODE(info.st_mode) == mode
        and info.st_uid == os.geteuid() and info.st_gid == os.getegid(),
        UNSAFE,
    )
    source.require((info.st_dev, mount_id(fdinfo, fd)) == location, "quarantine mount changed")
    return info


def same_entry(dir_fd, name, before):
    source.require(source.identity(read_entry(dir_fd, name)) == source.identity(before), CHANGED)


def write_all(fd, data):
    remaining = memoryview(data)
    while remaining:
        written = os.write(fd, remaining)
        source.require(0 < written <= len(remaining), "incomplete quarantine write")
        remaining = remaining[written:]


def entry_mode(expected):
    return 0o700 if expected["executable"] else 0o600


class Quarantine:
    def __init__(self, root, proc, fdinfo, location):
        self.root = root
        self.proc = proc
        self.fdinfo = fdinfo
        self.location = location
        self.directories = {"": node_key(os.fstat(root))}
        self.files = {}

    def checked_directory(self, fd, path):
        info = verify_node(self.fdinfo, self.location, fd, stat.S_IFDIR, 0o700)
        source.require(node_key(info) == self.directories[path], CHANGED)
        return info

    @contextmanager
    def directory(self, path):
        current = self.root
        # Intermediate entries are required to be already created and pinned.
        # Open each relative component separately. Never traverse a symlink.
        with ExitStack() as stack:
            self.checked_directory(current, "")
            relative = []
            for part in path.split("/") if path else ():
                relative.append(part)
                current = stack.enter_context(open_entry(current, part, source.DIR_FLAGS))
                self.checked_directory(current, "/".join(relative))
            yield current

    def create_directory(self, path):
        parent, _, name = path.rpartition("/")
        with self.directory(parent) as directory:
            os.mkdir(name, 0o700, dir_fd=directory)
            created = read_entry(directory, name)
            with open_entry(directory, name, source.DIR_FLAGS) as fd:
                opened = verify_node(self.fdinfo, self.location, fd, stat.S_IFDIR, 0o700)
                source.require(source.identity(opened) == source.identity(created), CHANGED)
                self.directories[path] = node_key(opened)

    def write_member(self, path, payload, expected):
        parent, _, name = path.rpartition("/")
        mode = entry_mode(expected)
        with self.directory(parent) as directory, open_entry(directory, name, NEW_FILE, mode) as fd:
            initial = verify_node(self.fdinfo, self.location, fd, stat.S_IFREG, mode)
            source.require(initial.st_nlink == 1 and initial.st_size == 0, UNSAFE)
            write_all(fd, payload)
            os.fsync(fd)
            info = verify_node(self.fdinfo, self.location, fd, stat.S_IFREG, mode)
            source.require(info.st_nlink == 1 and info.st_size == expected["size"], UNSAFE)
            same_entry(directory, name, info)
            self.files[path] = source.identity(info)

    def verify_file(self, directory, name, path, expected):
        mode = entry_mode(expected)
        with open_entry(directory, name, source.PIN_FLAGS) as pinned:
            info = verify_node(self.fdinfo, self.location, pinned, stat.S_IFREG, mode)
            source.require(source.identity(info) == self.files[path], CHANGED)
            source.require(info.st_nlink == 1 and info.st_size == expected["size"], UNSAFE)
            with open_entry(self.proc, str(pinned), source.READ_FLAGS) as fd:
                opened = verify_node(self.fdinfo, self.location, fd, stat.S_IFREG, mode)
                source.require(source.identity(opened) == self.files[path], CHANGED)
                with os.fdopen(fd, "rb", buffering=0, closefd=False) as stream:
                    payload = source.read_document(stream, expected["size"])
                source.require(hashlib.sha256(payload).hexdigest() == expected["sha256"], CHANGED)
                source.require(source.identity(os.fstat(fd)) == self.files[path], CHANGED)
            same_entry(directory, name, info)

    def verify_tree(self, directory, relative, children):
        initial = self.checked_directory(directory, relative)
        expected = children[relative]
        require_contents(directory, expected.keys())
        for name, entry in expected.items():
            path = f"{relative}/{name}" if relative else name
            if entry["kind"] == "file":
                self.verify_file(directory, name, path, entry)
            else:
                with open_entry(directory, name, source.DIR_FLAGS) as child:
                    checked = self.verify_tree(child, path, children)
                same_entry(directory, name, checked)
        os.fsync(directory)
        source.require(source.identity(os.fstat(directory)) == source.identity(initial), CHANGED)
        return initial


def children_by_directory(expected):
    children = {"": {}}
    for path in sorted(expected):
        entry = expected[path]
        parent, _, name = path.rpartition("/")
        children[parent][name] = entry
        if entry["kind"] == "directory":
            children[path] = {}
    return children


def require_contents(directory, expected):
    actual = set()
    # Reopening the directory gives each scan its own cursor.
    with open_entry(directory, ".", source.DIR_FLAGS) as scan_fd, os.scandir(scan_fd) as rows:
        for row in rows:
            source.require(row.name in expected and row.name not in actual, CHANGED)
            actual.add(row.name)
    source.require(actual == expected, CHANGED)


def populate(parent, fdinfo, proc, archive, expected, binding):
    initial = os.fstat(parent)
    location = initial.st_dev, mount_id(fdinfo, parent)
    verify_node(fdinfo, location, parent, stat.S_IFDIR, 0o700)
    require_contents(parent, set())
    os.mkdir(TREE, 0o700, dir_fd=parent)
    changed = os.fstat(parent)
    created = read_entry(parent, TREE)
    with open_entry(parent, TREE, source.DIR_FLAGS) as tree:
        opened = verify_node(fdinfo, location, tree, stat.S_IFDIR, 0o700)
        source.require(source.identity(opened) == source.identity(created), CHANGED)
        require_contents(tree, set())
        copy = Quarantine(tree, proc, fdinfo, location)
        children = children_by_directory(expected)
        for path in sorted(children.keys() - {""}):
            copy.create_directory(path)
        archive.seek(0)
        source.verify_archive(archive, expected, binding, write_member=copy.write_member)
        checked = copy.verify_tree(tree, "", children)
        same_entry(parent, TREE, checked)
    os.fsync(parent)
    require_contents(parent, {TREE})
    source.require(source.identity(os.fstat(parent)) == source.identity(changed), CHANGED)
    return changed, checked


def materialize(stage, manifest_pin, quarantine, *, binding=source.FROZEN):
    source.require(os.geteuid() != 0, "materialization requires an unprivileged user")
    parts = source.stage_parts(quarantine)
    with (
        source.private_stage(stage) as inputs,
        source.proc_descriptor_directory() as proc,
        source.proc_descriptor_directory("fdinfo") as fdinfo,
        source.open_input(inputs, proc, source.MANIFEST, source.MANIFEST_CAP) as (manifest, size),
        source.open_input(inputs, proc, source.ARCHIVE, source.SOURCE_CAP, binding.size) as (archive, _),
        source.directory_path(parts) as parent,
    ):
        raw = source.read_document(manifest, size)
        expected = source.manifest_entries(raw, manifest_pin, binding, strict=True)
        # Verify the complete archive before the first output write. Replay the
        # same pinned descriptor through the same parser during materialization.
        source.verify_archive(archive, expected, binding)
        parent_info, tree_info = populate(parent, fdinfo, proc, archive, expected, binding)
    with source.directory_path(parts) as current:
        source.require(source.identity(os.fstat(current)) == source.identity(parent_info), CHANGED)
        same_entry(current, TREE, tree_info)
    return {
        **source.source_pins(binding, manifest_pin),
        "scope": "source-quarantine-only",
        "members": len(expected),
        "tree_identity": {"device": tree_info.st_dev, "inode": tree_info.st_ino},
    }


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 3:
        print("Usage: materialize_source.py PRIVATE_INPUT MANIFEST_SHA256 EMPTY_QUARANTINE", file=sys.stderr)
        return 2
    try:
        result = materialize(*args)
    except (source.Rejected, OSError):
        print("Source materialization rejected.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
