"""Hash a directory tree without executing, opening or following anything it contains.

Used by `box.py image verify` on a read-only mount of an image (run as a host command in the
unshared user namespace of the rootless engine), by `box.py image build` for the browser tree, and by the tests.

Standalone on purpose: it imports nothing from `tools.dashboard` and never reads `__file__`, so
`box.py` can pass its verified bytes to `/usr/bin/python3 -I -B -` instead of re-opening the path.

Each entry becomes one canonical JSON line `[path, type, mode, uid, gid, size, digest-or-target, xattrs]`,
where xattrs is the sorted list of [name, hex value] of every `security.*` (except `security.selinux`, a
label that storage rewrites per mount) and `system.*` extended attribute: file capabilities and ACLs.
Lines are sorted by the raw bytes of the path and the tree hash is the sha256 of the lines joined
with a newline, plus a trailing newline. Directories and symlinks carry size 0. A symlink is
recorded as a link with its target string and is never opened. A regular file is opened with
O_NOFOLLOW and O_NONBLOCK, must still be the regular file that lstat reported, and is hashed.
Anything else (FIFO, socket, device) is refused.
"""

import errno
import hashlib
import json
import os
import stat
import sys

MAX_ENTRIES = 4_000_000
MAX_DEPTH = 256
CAT_LIMIT = 16 * 1024 * 1024
BLOCK = 1024 * 1024
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class TreeHashError(Exception):
    pass


def _open_dir(name, dir_fd=None):
    try:
        return os.open(name, DIR_FLAGS, dir_fd=dir_fd)
    except OSError as exc:
        raise TreeHashError(f'cannot open directory {ascii(name)}: {exc.strerror}') from exc


def _components(rel):
    if not rel or rel.startswith('/'):
        raise TreeHashError(f'expected a relative path: {ascii(rel)}')
    parts = rel.split('/')
    if any(part in ('', '.', '..') for part in parts):
        raise TreeHashError(f'unsafe path component in {ascii(rel)}')
    return parts


def _open_under(root, rel):
    """Open `root/rel` as a directory descriptor, every component with O_NOFOLLOW."""
    fd = _open_dir(root)
    try:
        for part in _components(rel) if rel else ():
            child = _open_dir(part, fd)
            os.close(fd)
            fd = child
    except BaseException:
        os.close(fd)
        raise
    return fd


def _file_digest(fd, expected_size, shown):
    digest = hashlib.sha256()
    total = 0
    while block := os.read(fd, BLOCK):
        digest.update(block)
        total += len(block)
    if total != expected_size:
        raise TreeHashError(f'file changed while it was read: {ascii(shown)}')
    return digest.hexdigest()


HASHED_XATTR_PREFIXES = ('security.', 'system.')
SKIPPED_XATTRS = ('security.selinux',)


def _xattrs(target):
    """Sorted (name, hex) pairs of the security and system attributes of `target` (a descriptor or a /proc path)."""
    try:
        names = os.listxattr(target, follow_symlinks=False) if isinstance(target, str) else os.listxattr(target)
    except OSError as exc:
        if exc.errno in (errno.ENOTSUP, errno.ENODATA):
            return []
        raise TreeHashError(f'cannot list extended attributes: {exc.strerror}') from exc
    found = []
    for name in names:
        if name in SKIPPED_XATTRS or not name.startswith(HASHED_XATTR_PREFIXES):
            continue
        try:
            value = os.getxattr(target, name, follow_symlinks=False) if isinstance(target, str) else os.getxattr(target, name)
        except OSError as exc:
            raise TreeHashError(f'cannot read extended attribute {ascii(name)}: {exc.strerror}') from exc
        found.append([name, value.hex()])
    return sorted(found)


def _record(path, kind, info, size, detail, xattrs=()):
    return json.dumps([path, kind, stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid, size, detail, list(xattrs)],
                      ensure_ascii=True, separators=(',', ':'))


def _entry(dir_fd, name, path):
    """Return (line, child directory descriptor or None) for one entry; never follows a link."""
    info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    kind = stat.S_IFMT(info.st_mode)
    if kind == stat.S_IFLNK:
        target = os.fsdecode(os.readlink(name, dir_fd=dir_fd))
        return _record(path, 'symlink', info, 0, target, _xattrs(f'/proc/self/fd/{dir_fd}/{name}')), None
    if kind == stat.S_IFDIR:
        child = _open_dir(name, dir_fd)
        again = os.fstat(child)
        if (again.st_dev, again.st_ino) != (info.st_dev, info.st_ino):
            os.close(child)
            raise TreeHashError(f'directory was replaced during the walk: {ascii(path)}')
        return _record(path, 'dir', info, 0, '', _xattrs(child)), child
    if kind != stat.S_IFREG:
        raise TreeHashError(f'refusing a non-regular file: {ascii(path)}')
    try:
        fd = os.open(name, FILE_FLAGS, dir_fd=dir_fd)
    except OSError as exc:
        raise TreeHashError(f'cannot open {ascii(path)}: {exc.strerror}') from exc
    try:
        again = os.fstat(fd)
        if not stat.S_ISREG(again.st_mode) or (again.st_dev, again.st_ino) != (info.st_dev, info.st_ino):
            raise TreeHashError(f'file stopped being a regular file during the walk: {ascii(path)}')
        digest = _file_digest(fd, again.st_size, path)
        attributes = _xattrs(fd)
    finally:
        os.close(fd)
    return _record(path, 'file', again, again.st_size, digest, attributes), None


def _scan_directory(fd, prefix, depth, lines, pending):
    """Append the lines of what `fd` holds to `lines`, and the directories found (opened, to be closed by the caller) to `pending`."""
    if depth > MAX_DEPTH:
        raise TreeHashError(f'tree deeper than {MAX_DEPTH} levels: {ascii(prefix)}')
    for name in os.listdir(fd):
        path = prefix + name
        line, child = _entry(fd, name, path)
        lines.append((os.fsencode(path), line))
        if len(lines) > MAX_ENTRIES:
            raise TreeHashError(f'more than {MAX_ENTRIES} entries')
        if child is not None:
            pending.append((child, path + '/', depth + 1, True))


def _entries_from(root_fd):
    root_info = os.fstat(root_fd)
    lines = [(b'.', _record('.', 'dir', root_info, 0, '', _xattrs(root_fd)))]
    pending = [(root_fd, '', 0, False)]
    try:
        while pending:
            fd, prefix, depth, owned = pending.pop()
            try:
                _scan_directory(fd, prefix, depth, lines, pending)
            finally:
                if owned:
                    os.close(fd)
    finally:
        for fd, _prefix, _depth, owned in pending:
            if owned:
                os.close(fd)
    lines.sort(key=lambda item: item[0])
    return [line for _key, line in lines]


def entries(root, under=None):
    """The canonical lines of the tree at `root` (or of `root/under`)."""
    fd = _open_under(root, under)
    try:
        return _entries_from(fd)
    finally:
        os.close(fd)


def digest_of(lines):
    return hashlib.sha256(('\n'.join(lines) + '\n').encode('ascii')).hexdigest()


def tree_hash(root, under=None):
    return digest_of(entries(root, under))


def read_file(root, rel, limit=CAT_LIMIT):
    """Read one regular file below `root`, every component opened with O_NOFOLLOW."""
    *directories, leaf = _components(rel)
    fd = _open_under(root, '/'.join(directories))
    try:
        try:
            file_fd = os.open(leaf, FILE_FLAGS, dir_fd=fd)
        except OSError as exc:
            raise TreeHashError(f'cannot open {ascii(rel)}: {exc.strerror}') from exc
    finally:
        os.close(fd)
    try:
        info = os.fstat(file_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise TreeHashError(f'expected a regular file of at most {limit} bytes: {ascii(rel)}')
        data = b''
        while len(data) <= limit and (block := os.read(file_fd, BLOCK)):
            data += block
        if len(data) > limit:
            raise TreeHashError(f'file grew past {limit} bytes: {ascii(rel)}')
        return data
    finally:
        os.close(file_fd)


USAGE = 'usage: treehash.py [--entries] [--under REL] ROOT | treehash.py --cat ROOT REL'


def main(argv):
    args = list(argv)
    try:
        if len(args) == 3 and args[0] == '--cat':
            sys.stdout.buffer.write(read_file(args[1], args[2]))
            sys.stdout.buffer.flush()
            return 0
        listing, under = False, None
        while args and args[0] in ('--entries', '--under'):
            flag = args.pop(0)
            if flag == '--entries':
                listing = True
            elif args:
                under = args.pop(0)
            else:
                print(USAGE, file=sys.stderr)
                return 2
        if len(args) != 1 or args[0].startswith('--'):
            print(USAGE, file=sys.stderr)
            return 2
        lines = entries(args[0], under)
        if listing:
            sys.stdout.write('\n'.join(lines) + '\n')
        else:
            print(digest_of(lines))
        return 0
    except (TreeHashError, OSError) as exc:
        print(f'FAIL {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
