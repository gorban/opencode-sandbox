"""Token-free R5 Python source replica and descriptor-bound retirement."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from hashlib import sha256
import os
from pathlib import Path
import stat

from core_coverage import open_directory
from sonar_checkout import FILE_COUNT_LIMIT, FILE_LIMIT, TREE_LIMIT
from sonar_exec import PublishError
from sonar_r5_source import LEAF_FLAGS, named_state, regular_leaf, require, stamp, validate_parts


ENVELOPE = 'python-copy'
ENVELOPE_OWN = 'python-copy-own'
ENVELOPES = (ENVELOPE, ENVELOPE_OWN)
INNER = 'source'
WRITE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


def identity(info):
    return (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode), info.st_uid, info.st_gid)


def observed(info):
    return (identity(info), stat.S_IMODE(info.st_mode), info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def safe_directory(info, uid, device):
    mode = stat.S_IMODE(info.st_mode)
    return (stat.S_ISDIR(info.st_mode) and info.st_uid == uid and info.st_dev == device
            and mode & 0o7022 == 0 and mode & 0o500 == 0o500)


@dataclass(frozen=True)
class Entry:
    state: tuple
    digest: str | None

    def parity(self):
        # Destination identity, Linux directory size and ctime need not match the original.
        size = self.state[3] if self.digest is not None else None
        return (self.state[1], size, self.state[4], self.digest)


@dataclass
class _CopyInventory:
    original: bool
    device: int
    roster: dict[tuple[str, ...], Entry] = field(default_factory=dict)
    entries: int = 1
    size: int = 0


def same_entry(info, expected):
    return identity(info) == expected and (not stat.S_ISREG(info.st_mode) or info.st_nlink == 1)


def assert_absent(parent, name):
    try:
        named_state(parent, name)
    except FileNotFoundError:
        return
    raise PublishError('Python copy entry remains')


@contextmanager
def list_directory(directory, check):
    """Start each enumeration at offset zero and keep both descriptions bound."""
    initial = os.fstat(directory)
    probe = open_directory('.', directory, 'Python copy census')
    try:
        check()
        require(observed(initial) == observed(os.fstat(probe)), 'Python copy census identity changed')
        with os.scandir(probe) as entries:
            yield entries
        check()
        require(observed(initial) == observed(os.fstat(probe)) == observed(os.fstat(directory)),
                'Python copy census changed during enumeration')
    finally:
        os.close(probe)


def restore(fd, info):
    os.fchmod(fd, stat.S_IMODE(info.st_mode))
    os.utime(fd, ns=(info.st_atime_ns, info.st_mtime_ns))


class PythonCopy:
    def __init__(self, capture, scratch, scratch_fd, held, allow_git_worktree, envelope=ENVELOPE):
        require(envelope in ENVELOPES, 'Unsupported Python copy envelope')
        self.capture = capture
        self.scratch = scratch
        self.scratch_fd = scratch_fd
        self.scratch_initial = os.fstat(scratch_fd)
        self.held = held
        self.allow_git_worktree = allow_git_worktree
        self.envelope_name = envelope
        self.uid = os.geteuid()
        self.created = {}
        self.envelope = self.inner = self.sealed = self.original = None
        self.started = self.retired = False

    def check_scratch(self):
        for info in (os.fstat(self.scratch_fd), self.scratch.lstat()):
            require(same_entry(info, identity(self.scratch_initial))
                    and info.st_uid == self.uid and stat.S_IMODE(info.st_mode) == 0o700
                    and self.scratch.resolve(strict=True) == self.scratch,
                    'Python copy scratch identity or privacy changed')

    def present(self):
        self.check_scratch()
        try:
            named_state(self.scratch_fd, self.envelope_name)
        except FileNotFoundError:
            return False
        return True

    def create_directory(self, parent, name, path):
        self.capture.budget.check()
        os.mkdir(name, 0o700, dir_fd=parent)
        initial = named_state(parent, name)
        require(stat.S_ISDIR(initial.st_mode) and initial.st_uid == self.uid
                and initial.st_dev == self.scratch_initial.st_dev, 'New Python copy directory is not owned')
        self.created[path] = identity(initial)
        fd = open_directory(name, parent, 'new Python copy directory')
        try:
            require(observed(initial) == observed(os.fstat(fd)) and stat.S_IMODE(initial.st_mode) == 0o700,
                    'New Python copy directory is not private')
        except BaseException:
            os.close(fd)
            raise
        return fd

    def create_leaf(self, parent, name, path, info, data):
        fd = os.open(name, WRITE_FLAGS, 0o600, dir_fd=parent)
        try:
            initial = os.fstat(fd)
            require(stat.S_ISREG(initial.st_mode) and initial.st_uid == self.uid
                    and initial.st_dev == self.scratch_initial.st_dev and initial.st_nlink == 1,
                    'New Python copy leaf is not owned')
            self.created[path] = identity(initial)
            remaining = memoryview(data)
            while remaining:
                self.capture.budget.check()
                written = os.write(fd, remaining)
                require(written > 0, 'Python copy write did not advance')
                remaining = remaining[written:]
            restore(fd, info)
            require(observed(os.fstat(fd)) == observed(named_state(parent, name)),
                    'New Python copy leaf entry changed')
        finally:
            os.close(fd)

    def check_envelope(self):
        self.check_scratch()
        self.check_created(self.scratch_fd, self.envelope_name, (), self.envelope)
        require(stat.S_IMODE(os.fstat(self.envelope).st_mode) == 0o700,
                'Python copy envelope is not private')
        self.check_created(self.envelope, INNER, (INNER,), self.inner)
        with list_directory(self.envelope, self.capture.budget.check) as entries:
            self.capture.budget.check()
            first = next(entries, None)
            require(first is not None and first.name == INNER and next(entries, None) is None,
                    'Python copy envelope must contain only source')

    def check_created(self, parent, name, path, fd):
        entry = self.created.get(path)
        require(entry is not None and same_entry(named_state(parent, name), entry)
                and (fd is None or same_entry(os.fstat(fd), entry)),
                'Python copy entry has unverified identity')

    def read_leaf(self, parent, name, info):
        initial = observed(info)
        fd = os.open(name, LEAF_FLAGS, dir_fd=parent)
        try:
            require(observed(os.fstat(fd)) == initial, 'Python copy leaf changed before reading')
            data = self.capture.read_chunks(fd, info.st_size)
            require(initial == observed(os.fstat(fd)) == observed(named_state(parent, name)),
                    'Python copy leaf changed while reading')
            return data
        finally:
            os.close(fd)

    def census(self, root, *, original=False, copy_into=None):
        require(1 <= FILE_COUNT_LIMIT, 'Python copy entry limit exceeded')
        root_info = os.fstat(root)
        inventory = _CopyInventory(original, root_info.st_dev)
        self._walk_directory(root, (), root_info, copy_into, inventory)
        return inventory.roster

    def _walk_directory(self, directory, parts, initial, output, inventory):
        budget = self.capture.budget
        require(safe_directory(initial, self.uid, inventory.device),
                'Python copy directory mode, device or ownership is unsafe')
        require(observed(initial) == observed(os.fstat(directory)), 'Python copy directory changed')
        inventory.roster[parts] = Entry(observed(initial), None)
        with list_directory(directory, budget.check) as children:
            for child in children:
                budget.check()
                inventory.entries += 1
                require(inventory.entries <= FILE_COUNT_LIMIT, 'Python copy entry limit exceeded')
                self._walk_entry(directory, (*parts, child.name), output, inventory)
        if output is not None:
            restore(output, initial)

    def _walk_entry(self, directory, parts, output, inventory):
        name = parts[-1]
        info = named_state(directory, name)
        if inventory.original and parts == ('.git',):
            pointer = self.allow_git_worktree and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            require(stat.S_ISDIR(info.st_mode) or pointer, 'Python copy root Git entry is unsupported')
            inventory.roster[parts] = Entry(observed(info), None)
            return
        validate_parts(parts)
        require(parts not in inventory.roster, 'Python copy census repeated an entry')
        if inventory.original:
            path = '/'.join(parts)
            signature = stamp(info)
            require(self.capture.scope.get(path, signature) == signature
                    and self.capture.parents.get(path, signature) == signature,
                    'Python copy original differs from capture')
        else:
            self.check_created(directory, name, (INNER, *parts), None)
        if stat.S_ISDIR(info.st_mode):
            self._walk_subdirectory(directory, parts, info, output, inventory)
        else:
            self._walk_leaf(directory, parts, info, output, inventory)

    def _walk_subdirectory(self, directory, parts, info, output, inventory):
        name = parts[-1]
        with ExitStack() as nested:
            fd = open_directory(name, directory, 'Python copy directory')
            nested.callback(os.close, fd)
            child_out = None
            if output is not None:
                child_out = self.create_directory(output, name, (INNER, *parts))
                nested.callback(os.close, child_out)
            self._walk_directory(fd, parts, info, child_out, inventory)
            require(observed(named_state(directory, name)) == observed(info), 'Python copy named directory changed')

    def _walk_leaf(self, directory, parts, info, output, inventory):
        require(regular_leaf(info, FILE_LIMIT) and info.st_uid == self.uid and info.st_dev == inventory.device,
                'Python copy leaf is not admitted')
        inventory.size += info.st_size
        require(inventory.size <= TREE_LIMIT, 'Python copy tree byte limit exceeded')
        name = parts[-1]
        data = self.read_leaf(directory, name, info)
        inventory.roster[parts] = Entry(observed(info), sha256(data).hexdigest())
        if output is not None:
            self.create_leaf(output, name, (INNER, *parts), info, data)

    def stage(self):
        require(not self.started, 'Python copy cannot be restaged')
        self.started = True
        with self.capture.operation():
            self.check_scratch()
            self.capture.check_root()
            self.envelope = self.create_directory(self.scratch_fd, self.envelope_name, ())
            self.held.callback(os.close, self.envelope)
            self.inner = self.create_directory(self.envelope, INNER, (INNER,))
            self.held.callback(os.close, self.inner)
            source = self.census(self.capture.root_fd, original=True, copy_into=self.inner)
            self.check_envelope()
            copied = self.census(self.inner)
            self.check_envelope()
            source_parity = {path: entry.parity() for path, entry in source.items() if path != ('.git',)}
            require(source_parity == {path: entry.parity() for path, entry in copied.items()},
                    'Python copy bytes or metadata differ from original')
            require(source == self.census(self.capture.root_fd, original=True),
                    'Python copy original changed while staging')
            self.capture.check_root()
            self.sealed = copied
            self.original = source
            return self.scratch / self.envelope_name / INNER

    def recheck(self):
        require(self.sealed is not None and not self.retired, 'Python copy was not sealed')
        with self.capture.operation():
            self.capture.check_root()
            self.check_envelope()
            current = self.census(self.inner)
            self.check_envelope()
            self.capture.check_root()
            require(current.keys() == self.sealed.keys()
                    and all(entry.state[:-1] == self.sealed[path].state[:-1]
                            and entry.digest == self.sealed[path].digest for path, entry in current.items()),
                    'Sealed Python copy bytes, inventory or metadata changed')
            require(self.original == self.census(self.capture.root_fd, original=True),
                    'Python copy original changed during measurement')
            self.capture.check_root()

    def remove_directory(self, parent, name, path, expected, check):
        check()
        fd = open_directory(name, parent, 'owned Python copy retirement')
        try:
            self.check_created(parent, name, path, fd)
            if path == ():
                require(stat.S_IMODE(os.fstat(fd).st_mode) == 0o700, 'Python copy envelope is not private')
            # Finish this enumeration before deleting to avoid losing names to offset shifts.
            listed = set()
            with list_directory(fd, check) as entries:
                for child in entries:
                    check()
                    subpath = (*path, child.name)
                    self.check_created(fd, child.name, subpath, None)
                    require(child.name not in listed, 'Owned Python copy retirement repeated a name')
                    listed.add(child.name)
            require(listed == expected.get(path, set()), 'Owned Python copy inventory changed before retirement')
            os.fchmod(fd, 0o700)
            for child in sorted(listed):
                check()
                subpath = (*path, child)
                self.check_created(fd, child, subpath, None)
                if self.created[subpath][2] == stat.S_IFDIR:
                    self.remove_directory(fd, child, subpath, expected, check)
                else:
                    require(self.created[subpath][2] == stat.S_IFREG, 'Unexpected owned Python copy entry')
                    os.unlink(child, dir_fd=fd)
                    assert_absent(fd, child)
                    del self.created[subpath]
            check()
            self.check_created(parent, name, path, fd)
            os.rmdir(name, dir_fd=parent)
            assert_absent(parent, name)
            del self.created[path]
        finally:
            os.close(fd)

    def retire(self, check=lambda: None):
        """Remove only verified owned entries. The caller first confirms container absence."""
        check()
        if not self.created:
            require(not self.present(), 'Python copy envelope has unverified identity')
        else:
            self.check_scratch()
            expected = {}
            for path in self.created:
                check()
                if path:
                    expected.setdefault(path[:-1], set()).add(path[-1])
            self.remove_directory(self.scratch_fd, self.envelope_name, (), expected, check)
            require(not self.present(), 'Python copy envelope remains after retirement')
        check()
        self.retired = True


def protected_boundary(path):
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts, 'Python copy boundary is not absolute')
    return path.resolve(strict=False)


@contextmanager
def python_copy_slot(capture, scratch, *, scanner_inputs, sandbox_home, allow_git_worktree=False, envelope=ENVELOPE):
    """Hold a private scratch parent without creating or automatically removing the copy."""
    require(type(allow_git_worktree) is bool, 'Python copy Git mode must be explicit')
    require(envelope in ENVELOPES, 'Unsupported Python copy envelope')
    location = Path(scratch)
    require(location.is_absolute() and '..' not in location.parts and location.resolve(strict=True) == location,
            'Python copy scratch is not an absolute physical directory')
    for boundary in (capture.location, sandbox_home, *scanner_inputs):
        protected = protected_boundary(boundary)
        require(not location.is_relative_to(protected) and not protected.is_relative_to(location),
                'Python copy scratch overlaps a protected root')
    with ExitStack() as held:
        fd = open_directory(location, None, 'Python copy scratch')
        held.callback(os.close, fd)
        slot = PythonCopy(capture, location, fd, held, allow_git_worktree, envelope=envelope)
        slot.check_scratch()
        yield slot
