"""Build and recheck private, read-only bind inputs for measured roles."""

from contextlib import contextmanager, nullcontext
from hashlib import sha256
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory

from core_coverage import open_directory
from sonar_checkout import FILE_COUNT_LIMIT, FILE_LIMIT, PATH_PART, TREE_LIMIT
from sonar_exec import PublishError


def stamp(info):
    # The private :Z bind can change ctime during SELinux relabeling.
    return info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size, info.st_mtime_ns


def expected_inputs(files):
    directories = set()
    digests = {}
    total = 0
    for name, data in files.items():
        if type(name) is not str:
            raise PublishError('Generic proof stage has an invalid path')
        parts = name.split('/')
        if len(parts) > 16 or any(not PATH_PART.fullmatch(part) or part.lower() in ('.', '..', '.git') for part in parts):
            raise PublishError('Generic proof stage has an invalid path')
        if type(data) is not bytes or len(data) > FILE_LIMIT:
            raise PublishError('Generic proof stage has an invalid payload')
        directories.update('/'.join(parts[:index]) for index in range(1, len(parts)))
        total += len(data)
        if len(digests) + len(directories) + 1 > FILE_COUNT_LIMIT or total > TREE_LIMIT:
            raise PublishError('Generic proof stage exceeds its capacity')
        digests[name] = (len(data), sha256(data).digest())
    if not digests or directories.intersection(digests):
        raise PublishError('Generic proof stage inventory is inconsistent')
    return directories, digests


def inspect_input(directory, filename, expected):
    fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    with os.fdopen(fd, 'rb') as stream:
        first = os.fstat(fd)
        size, digest = expected
        if (not stat.S_ISREG(first.st_mode) or stat.S_IMODE(first.st_mode) != 0o600
                or first.st_uid != os.getuid() or first.st_nlink != 1 or first.st_size != size):
            raise PublishError('Generic proof stage contains an unsafe input')
        data = stream.read(size + 1)
        named = os.stat(filename, dir_fd=directory, follow_symlinks=False)
        current = stamp(os.fstat(fd))
        if len(data) != size or sha256(data).digest() != digest or current != stamp(first) or current != stamp(named):
            raise PublishError('Generic proof stage input changed')
    return current


def private_directory(fd):
    info = os.fstat(fd)
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise PublishError('Generic proof stage directory is not private')
    return info


def inspect_stage(directory, path, directories, digests, observed):
    with os.scandir(directory) as entries:
        for entry in entries:
            name = path + entry.name
            if name in directories:
                child = open_directory(entry.name, directory, 'generic proof directory')
                try:
                    info = private_directory(child)
                    inspect_stage(child, name + '/', directories, digests, observed)
                    named = entry.stat(follow_symlinks=False)
                    if not os.path.samestat(info, named):
                        raise PublishError('Generic proof stage directory changed')
                    observed[name] = stamp(info)
                finally:
                    os.close(child)
            elif name in digests:
                observed[name] = inspect_input(directory, entry.name, digests[name])
            else:
                raise PublishError('Generic proof stage contains an unexpected entry')


def stage_snapshot(fd, path, directories, digests):
    root = private_directory(fd)
    observed = {}
    # Open a fresh directory description so enumeration sees writes since admission.
    census = open_directory('.', fd, 'generic proof census')
    try:
        if stamp(root) != stamp(private_directory(census)):
            raise PublishError('Generic proof stage directory changed')
        inspect_stage(census, '', directories, digests, observed)
    finally:
        os.close(census)
    if observed.keys() != directories | digests.keys() or not os.path.samestat(root, path.lstat()):
        raise PublishError('Generic proof stage inventory changed')
    return stamp(root), observed


@contextmanager
def staged_inputs(scratch, files, *, operation=nullcontext):
    try:
        with TemporaryDirectory(prefix='coverage-inputs-', dir=scratch) as temporary:
            root = Path(temporary)
            fd = None
            try:
                with operation():
                    directories, digests = expected_inputs(files)
                    fd = open_directory(root, None, 'generic proof root')
                    private_directory(fd)
                    for name in sorted(directories):
                        os.mkdir(name, mode=0o700, dir_fd=fd)
                    for name, data in files.items():
                        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
                        descriptor = os.open(name, flags, 0o600, dir_fd=fd)
                        with os.fdopen(descriptor, 'wb') as stream:
                            stream.write(data)
                    before = stage_snapshot(fd, root, directories, digests)
                yield root
                with operation():
                    if stage_snapshot(fd, root, directories, digests) != before:
                        raise PublishError('Generic proof stage changed during measurement')
            finally:
                if fd is not None:
                    os.close(fd)
    except (OSError, ValueError) as error:
        raise PublishError('Generic proof stage could not be verified') from error
