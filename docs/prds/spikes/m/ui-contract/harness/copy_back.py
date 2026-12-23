"""Host-side copy-back for the contract harness writers.

Run as `python3 -I -B copy_back.py fixtures|schema|validators|types|broad` with the
writer's output directory (OUT_DIR) as the working directory. The repository
target is derived from this script's own location, never from an argument: the
fixtures directory, the contract schema directory, or the contract generated
directory, or the broad fixture directory (harness/broad-fixture/).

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
- validators, types: closed names in contract/generated/, three for validators (one per dispatch
  group) and types.ts for types, each with the manifest.json that lists the generated files. Nothing else is ever written there.

Sizes and entry counts are capped, every target is checked before the first
write, and files are written through random temporary names. File and
directory modes follow the caller's umask; run.sh sets 022.

Accepted residuals, all of the same kind (something running as the same user
that can already write the checkout and the stage): a directory above the
target swapped for a link after the chain check, and a window between the
`flock` on the stage's `.lock` opened here and the `flock` on the inherited
fd 9. In that window a same-user process that holds the stage lock through
another description could release it, or take it, so the two checks agree
at different moments; nothing it could do there is more than it can already
do to the checkout directly, and the bytes it brings in still face every spec.
"""

import fcntl
import json
import os
from pathlib import Path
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
MANIFEST_FILE = "manifest.json"
NOT_A_STAGE = "run from a run.sh stage's out/ directory"
# run.sh holds the stage lock on this inherited descriptor from the stage's creation to its exit.
STAGE_LOCK_FD = 9
NOT_THIS_RUN = f"inherited fd {STAGE_LOCK_FD} is not this stage's lock: run from the run.sh that holds it"
MAX_FILE_BYTES = 4 << 20
MAX_TOTAL_BYTES = 64 << 20
MAX_ENTRIES = 4096
# This file sits at docs/prds/spikes/m/ui-contract/harness/ in the repository.
REPO_ROOT = Path(__file__).resolve().parents[6]
FIXTURES_DIR = str(REPO_ROOT / "apps" / "dashboard" / "src" / "lib" / "fixtures")
SCHEMA_DIR = str(REPO_ROOT / "apps" / "dashboard" / "src" / "lib" / "contract" / "schema")
GENERATED_DIR = str(REPO_ROOT / "apps" / "dashboard" / "src" / "lib" / "contract" / "generated")
BROAD_DIR = str(REPO_ROOT / "docs" / "prds" / "spikes" / "m" / "ui-contract" / "harness" / "broad-fixture")
# The names each generated-code writer may write into GENERATED_DIR: closed, one per mode, and no other name ever qualifies.
# manifest.json lists the generated files; both writers write the same bytes for it.
GENERATED_FILES = {
    "validators": ("validators-requests.ts", "validators-responses.ts", "validators-events.ts", MANIFEST_FILE),
    "types": ("types.ts", MANIFEST_FILE),
    # the scratch schema of the broad fixture and what the generators render from it; a generated .ts file is stored with .txt added
    "broad": (
        *(f"schema/{name}" for name in ("DIGEST", "commands.schema.json", "common.schema.json", "envelope.schema.json", "events.schema.json", "index.json", "queries.schema.json",
                                        "surface.schema.json", "unicode-policy.json")),
        "generated/manifest.json", "generated/types.ts.txt", "generated/validators-events.ts.txt", "generated/validators-requests.ts.txt", "generated/validators-responses.ts.txt",
    ),
}
TARGET_DIRS = {"validators": GENERATED_DIR, "types": GENERATED_DIR, "broad": BROAD_DIR}


def fail(message):
    sys.stderr.write(f"copy_back: {message}\n")
    sys.exit(1)


def check_output_file(path, entry):
    if entry.st_nlink != 1:
        fail(f"output file has more than one link: {path!r}")
    if entry.st_size > MAX_FILE_BYTES:
        fail(f"output file is larger than {MAX_FILE_BYTES} bytes: {path!r}")
    os.chmod(path, 0o600)


def open_directory(directory):
    """Check DIRECTORY is a real directory, make it owner-readable, and list it."""
    if not stat.S_ISDIR(os.lstat(directory).st_mode):
        fail(f"not a directory: {directory!r}")
    os.chmod(directory, 0o700)
    return [os.path.join(directory, name) for name in os.listdir(directory)]


def normalise(top):
    """Refuse anything but regular files and directories below TOP, and make every entry owner-accessible."""
    pending = [top]
    seen = 0
    while pending:
        for path in open_directory(pending.pop()):
            seen += 1
            if seen > MAX_ENTRIES:
                fail(f"output holds more than {MAX_ENTRIES} entries")
            entry = os.lstat(path)
            if stat.S_ISDIR(entry.st_mode):
                pending.append(path)
            elif stat.S_ISREG(entry.st_mode):
                check_output_file(path, entry)
            else:
                fail(f"output holds a non-regular entry: {path!r}")


def read_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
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


def read_output(out_dir, rel):
    try:
        return read_regular(os.path.join(out_dir, rel))
    except (FileNotFoundError, NotADirectoryError):
        fail(f"output file is missing: {rel!r}")


def listed(manifest_bytes):
    try:
        manifest = json.loads(manifest_bytes)
    except (ValueError, RecursionError):
        fail("manifest.json is not valid JSON or is nested too deeply")
    files = manifest.get("files") if isinstance(manifest, dict) else None
    if not isinstance(files, dict):
        fail("manifest.json has no files object")
    return {check_name(rel) for rel in files}


def check_target_chain(root, target_dir):
    """Refuse unless ROOT and every directory from ROOT down to TARGET_DIR is a real directory, not a link.

    safe_target() only looks below the target directory, so a link at the target itself, or at any
    ancestor between the repository root and it, would send every write somewhere else.
    """
    root, target_dir = str(root), str(target_dir)
    below = os.path.relpath(target_dir, root)
    if below == os.pardir or below.startswith(os.pardir + os.sep):
        fail(f"target is not below the repository root: {target_dir!r}")
    path = root
    for part in [None] + ([] if below == os.curdir else below.split(os.sep)):
        path = path if part is None else os.path.join(path, part)
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            fail(f"repository path is missing: {path!r}")
        if not stat.S_ISDIR(info.st_mode):
            fail(f"repository path is a link or not a directory: {path!r}")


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
                os.mkdir(path)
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
    # Exclusive create refuses any existing entry, a symlink included. The mode
    # follows the caller's umask, which run.sh sets to 022.
    temporary = f"{target}.{secrets.token_hex(8)}.copy-back.tmp"
    handle = open(temporary, "xb")  # only a file this call created is ever cleaned up below
    try:
        with handle:
            handle.write(data)
        os.replace(temporary, target)
    except BaseException:
        if os.path.lexists(temporary):
            os.unlink(temporary)
        raise


def copy_fixtures(out_dir, repo_dir):
    new_manifest = read_output(out_dir, MANIFEST_FILE)
    new_files = listed(new_manifest)
    repo_manifest = safe_target(repo_dir, MANIFEST_FILE)
    try:
        old_files = listed(read_regular(repo_manifest))
    except FileNotFoundError:
        old_files = set()
    contents, total = {}, len(new_manifest)
    for rel in sorted(new_files):
        contents[rel] = read_output(out_dir, rel)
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
    write_if_changed(repo_manifest, new_manifest)


def copy_schema(out_dir, repo_dir):
    contents = {name: read_output(out_dir, name) for name in ("index.json", "DIGEST")}
    for name in contents:
        safe_target(repo_dir, name)
    for name, data in contents.items():
        write_if_changed(safe_target(repo_dir, name), data)


def copy_generated(out_dir, repo_dir, names):
    """Copy exactly NAMES, each one a name of GENERATED_FILES, from OUT_DIR into REPO_DIR (a name may sit in a schema/ or generated/ directory of it)."""
    allowed = {name for group in GENERATED_FILES.values() for name in group}
    for name in names:
        if name not in allowed:
            fail(f"refused generated name: {name!r}")
    contents = {name: read_output(out_dir, name) for name in names}
    for name in contents:
        safe_target(repo_dir, name)
    for name, data in contents.items():
        write_if_changed(safe_target(repo_dir, name, create=True), data)


def copy_back(fixtures, out_dir, repo_dir, root=None, names=None):
    """Check OUT_DIR, then copy its expected outputs into REPO_DIR (fixtures, or schema if not FIXTURES).

    With NAMES, copy exactly those generated-code files instead (see copy_generated).
    With ROOT, REPO_DIR and every directory above it down to ROOT must be real directories first.
    """
    if root is not None:
        check_target_chain(root, repo_dir)
    normalise(out_dir)
    if names is not None:
        copy_generated(out_dir, repo_dir, names)
    elif fixtures:
        copy_fixtures(out_dir, repo_dir)
    else:
        copy_schema(out_dir, repo_dir)


def inherited_lock_is_stage_lock(lock_info):
    """True when the inherited STAGE_LOCK_FD is the stage's .lock and is the descriptor that holds the lock.

    LOCK_INFO is the fstat of the stage's .lock. A held flock only shows that some run.sh is alive, and the
    same file opened by anyone else shows nothing, so the caller must hand down the descriptor that holds the
    lock: the same file (device and inode), and a LOCK_EX that succeeds only through the open file description
    that already holds it, because any other description of the file is refused while the run holds it. The
    lock is never released here (no LOCK_UN), and a descriptor that merely opened the file is refused.
    """
    try:
        held = os.fstat(STAGE_LOCK_FD)
        if (held.st_dev, held.st_ino) != (lock_info.st_dev, lock_info.st_ino):
            return False
        fcntl.flock(STAGE_LOCK_FD, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:  # no fd 9, or another open file description holds the lock (BlockingIOError)
        return False
    return True


def require_stage_output():
    """Refuse to start unless the working directory is the out/ directory of the stage that the calling run.sh holds.

    normalise() rewrites modes, so it must never run anywhere else. A live stage holds an
    exclusive flock on its .lock for the whole run, so a hand-made or dead stage is refused, and the
    caller's inherited fd 9 must be the descriptor that holds that .lock, so a different live run's stage, and a
    process that only opened the file, are refused too.
    """
    here = os.getcwd()
    stage = os.path.dirname(here)
    if os.path.basename(here) != "out" or not os.path.basename(stage).startswith("stage."):
        fail(NOT_A_STAGE)
    lock = os.path.join(stage, ".lock")
    try:
        fd = os.open(lock, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        fail(NOT_A_STAGE)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            fail(NOT_A_STAGE)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if inherited_lock_is_stage_lock(info):
                return
            fail(NOT_THIS_RUN)
        fail("the stage is not held by a running run.sh")
    finally:
        os.close(fd)


def main(argv):
    if len(argv) != 2 or argv[1] not in ("fixtures", "schema", *GENERATED_FILES):
        fail("usage: copy_back.py fixtures|schema|validators|types|broad, run from the writer's output directory")
    require_stage_output()
    if argv[1] in GENERATED_FILES:
        copy_back(False, os.curdir, TARGET_DIRS[argv[1]], REPO_ROOT, GENERATED_FILES[argv[1]])
    elif argv[1] == "fixtures":
        copy_back(True, os.curdir, FIXTURES_DIR, REPO_ROOT)
    else:
        copy_back(False, os.curdir, SCHEMA_DIR, REPO_ROOT)


if __name__ == "__main__":
    main(sys.argv)
