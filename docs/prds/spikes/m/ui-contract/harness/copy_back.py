"""Host-side copy-back for the contract harness writers.

Run as `python3 -I -B copy_back.py fixtures|schema OUT_DIR REPO_DIR`.

OUT_DIR was writable by third-party code inside a container, so it is
hostile. Before reading anything, the whole tree is normalised and checked
without following links: every entry must be a regular file or a directory,
and every directory is made owner-readable so nothing can hide below it. Only
then are the expected outputs read, each opened with O_NOFOLLOW:

- fixtures: manifest.json and the files it lists. Each name must match the
  fixture path rule and sit in a directory, or be a root file, that the
  generator writes; conformance/ and tool configuration files never qualify.
  Files the previous manifest listed and the new one does not are deleted.
- schema: index.json and DIGEST.

Sizes and entry counts are capped, every target is checked before the first
write, and files are written through random temporary names.
"""

import json
import os
import re
import secrets
import stat
import sys

FIXTURE_FILE = re.compile(r"[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*\.json\Z")
# The directories and root files the generator writes. A new one must be added here.
FIXTURE_DIRS = {"commands", "crew", "design", "events", "host", "hostile", "mini", "negative", "session"}
FIXTURE_ROOT_FILES = {"auth-file.schema.json", "clock.json", "fixture-file.schema.json", "merge-map.json", "schema-gaps.json"}
# Tool configuration names that must never land in the repository, in any directory.
TOOL_CONFIG = re.compile(r"(package|package-lock|tsconfig|jsconfig|biome|deno|vite|vitest|eslint|prettier|babel|turbo|lerna|nx|renovate)([._-].*)?\.json\Z")
MAX_FILE_BYTES = 4 << 20
MAX_TOTAL_BYTES = 64 << 20
MAX_ENTRIES = 4096


def fail(message):
    sys.stderr.write(f"copy_back: {message}\n")
    sys.exit(1)


def normalise(top):
    """Refuse anything but regular files and directories below TOP, and make every entry owner-accessible."""
    pending = [top]
    seen = 0
    while pending:
        directory = pending.pop()
        info = os.lstat(directory)
        if not stat.S_ISDIR(info.st_mode):
            fail(f"not a directory: {directory!r}")
        os.chmod(directory, 0o700)
        for name in os.listdir(directory):
            seen += 1
            if seen > MAX_ENTRIES:
                fail(f"output holds more than {MAX_ENTRIES} entries")
            path = os.path.join(directory, name)
            entry = os.lstat(path)
            if stat.S_ISDIR(entry.st_mode):
                pending.append(path)
            elif stat.S_ISREG(entry.st_mode):
                if entry.st_nlink != 1:
                    fail(f"output file has more than one link: {path!r}")
                if entry.st_size > MAX_FILE_BYTES:
                    fail(f"output file is larger than {MAX_FILE_BYTES} bytes: {path!r}")
                os.chmod(path, 0o600)
            else:
                fail(f"output holds a non-regular entry: {path!r}")


def read_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            fail(f"not a regular file: {path!r}")
        if info.st_size > MAX_FILE_BYTES:
            fail(f"file is larger than {MAX_FILE_BYTES} bytes: {path!r}")
        chunks, total = [], 0
        while chunk := os.read(fd, 1 << 20):
            total += len(chunk)
            if total > MAX_FILE_BYTES:
                fail(f"file is larger than {MAX_FILE_BYTES} bytes: {path!r}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def check_name(rel):
    if not isinstance(rel, str) or not FIXTURE_FILE.match(rel):
        fail(f"bad fixture path: {rel!r}")
    top = rel.split("/", 1)[0]
    if TOOL_CONFIG.match(rel.rsplit("/", 1)[-1]):
        fail(f"refused tool configuration name: {rel!r}")
    if not ((rel.count("/") >= 1 and top in FIXTURE_DIRS) or rel in FIXTURE_ROOT_FILES):
        fail(f"refused fixture path: {rel!r}")
    return rel


def listed(manifest_bytes):
    manifest = json.loads(manifest_bytes)
    files = manifest.get("files") if isinstance(manifest, dict) else None
    if not isinstance(files, dict):
        fail("manifest.json has no files object")
    return {check_name(rel) for rel in files}


def safe_target(repo_dir, rel, create=False):
    """Return REPO_DIR/rel after checking that no existing component is a symlink."""
    path = repo_dir
    parts = rel.split("/")
    for part in parts[:-1]:
        path = os.path.join(path, part)
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            if create:
                os.mkdir(path, 0o755)
            continue
        if not stat.S_ISDIR(info.st_mode):
            fail(f"repository path component is not a directory: {path!r}")
    target = os.path.join(path, parts[-1])
    try:
        if not stat.S_ISREG(os.lstat(target).st_mode):
            fail(f"repository target is not a regular file: {target!r}")
    except FileNotFoundError:
        pass
    return target


def write_if_changed(target, data):
    try:
        if read_regular(target) == data:
            return
    except FileNotFoundError:
        pass
    temporary = f"{target}.{secrets.token_hex(8)}.copy-back.tmp"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fchmod(fd, 0o644)
    except BaseException:
        os.close(fd)
        os.unlink(temporary)
        raise
    os.close(fd)
    os.replace(temporary, target)


def copy_fixtures(out_dir, repo_dir):
    new_manifest = read_regular(os.path.join(out_dir, "manifest.json"))
    new_files = listed(new_manifest)
    try:
        old_files = listed(read_regular(os.path.join(repo_dir, "manifest.json")))
    except FileNotFoundError:
        old_files = set()
    contents, total = {}, len(new_manifest)
    for rel in sorted(new_files):
        contents[rel] = read_regular(os.path.join(out_dir, rel))
        total += len(contents[rel])
        if total > MAX_TOTAL_BYTES:
            fail(f"output is larger than {MAX_TOTAL_BYTES} bytes in total")
    for rel in sorted(new_files | old_files):
        safe_target(repo_dir, rel)
    for rel, data in contents.items():
        write_if_changed(safe_target(repo_dir, rel, create=True), data)
    for rel in sorted(old_files - new_files):
        target = safe_target(repo_dir, rel)
        try:
            os.unlink(target)
        except FileNotFoundError:
            pass
    write_if_changed(os.path.join(repo_dir, "manifest.json"), new_manifest)


def copy_schema(out_dir, repo_dir):
    contents = {name: read_regular(os.path.join(out_dir, name)) for name in ("index.json", "DIGEST")}
    for name in contents:
        safe_target(repo_dir, name)
    for name, data in contents.items():
        write_if_changed(safe_target(repo_dir, name), data)


def main(argv):
    if len(argv) != 4 or argv[1] not in ("fixtures", "schema"):
        fail("usage: copy_back.py fixtures|schema OUT_DIR REPO_DIR")
    mode, out_dir, repo_dir = argv[1], argv[2], argv[3]
    normalise(out_dir)
    if mode == "fixtures":
        copy_fixtures(out_dir, repo_dir)
    else:
        copy_schema(out_dir, repo_dir)


if __name__ == "__main__":
    main(sys.argv)
