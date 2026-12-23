"""PR-235 audit P3-2: nothing in the suite touches the account's persistent directory or home.

The suite is not allowed to write into the account's real `~/.local/share/oc-sandbox-dashboard`, whose path comes from the password database (a scratch HOME does not move it). This module
makes a FAKE account home with a sentinel copy of that directory (marker, images.json, a Node root, run/, scratch/, sessions/, build/), points the password-database lookup every module of the
lane uses (`pwd.getpwuid`) at it from the moment it is imported (discovery imports every test module before the first test runs) until the last test of the run, and checks at the end, in the
last test (this module sorts after every other), that not one name, size, mode, content or modification time in it changed, the home directory's own included.

Before the fix, `test_box_hardening.test_a_timed_out_host_command_is_killed_with_its_children` built a host command without a scratch home and `conf_path` wrote the two
`containers*.conf` copies (and moved the directory's modification time) into the directory it found there; with `default_persistent()` refused under the kill switch that cannot happen."""

import atexit
import hashlib
import os
import pathlib
import pwd
import shutil
import sys
import tempfile
import unittest

from tools.dashboard import box

FAKE_HOME = tempfile.mkdtemp(prefix='fake-account-home-')
atexit.register(shutil.rmtree, FAKE_HOME, True)          # made at import (discovery), so removed on every path: when the suite ends, when no test of this module runs, when a run is cut short
PERSISTENT = os.path.join(FAKE_HOME, '.local', 'share', 'oc-sandbox-dashboard')
SENTINEL_FILES = {'marker': b'sentinel\n', 'images.json': b'{}\n', 'installs/node/26.13.1/bin/node': b'#!node\n', 'run/keep': b'x', 'scratch/keep': b'x', 'sessions/keep': b'x',
                  'build/keep': b'x'}
for _name, _data in SENTINEL_FILES.items():
    _path = os.path.join(PERSISTENT, _name)
    os.makedirs(os.path.dirname(_path), exist_ok=True)
    with open(_path, 'wb') as _stream:
        _stream.write(_data)
os.chmod(PERSISTENT, 0o700)
_REAL = pwd.getpwuid(os.getuid())
_FAKE_ENTRY = pwd.struct_passwd((_REAL.pw_name, _REAL.pw_passwd, _REAL.pw_uid, _REAL.pw_gid, _REAL.pw_gecos, FAKE_HOME, _REAL.pw_shell))
_REAL_GETPWUID = pwd.getpwuid


def _lookup(uid):
    return _FAKE_ENTRY if uid == os.getuid() else _REAL_GETPWUID(uid)


def snapshot():
    """Every name below the fake home with its mode, size, modification time and content hash, and the home's own: what 'nothing changed' means."""
    seen = {}
    for base, directories, files in os.walk(FAKE_HOME):
        for name in directories + files:
            path = os.path.join(base, name)
            info = os.lstat(path)
            digest = hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest() if os.path.isfile(path) and not os.path.islink(path) else ''
            seen[os.path.relpath(path, FAKE_HOME)] = (info.st_mode, info.st_size, info.st_mtime_ns, digest)
    info = os.lstat(FAKE_HOME)
    seen['.'] = (info.st_mode, 0, info.st_mtime_ns, '')
    return seen


BEFORE = snapshot()

# The fake home catches what resolves the account's home AFTER this module was imported. A module that looked the home up at its own import (test_podman_guard's HOME) holds the real one, so
# a second net: an audit hook that records every write below the real account home's persistent directory and every creation or removal directly in the real home (the entry that moved
# the home directory's modification time in the audit's run was a `tempfile.TemporaryDirectory(dir=HOME)` of test_podman_guard). `box.account_home` itself is read at import.
REAL_HOME = os.path.realpath(_REAL.pw_dir)
REAL_PERSISTENT = os.path.join(REAL_HOME, '.local', 'share', 'oc-sandbox-dashboard')
WRITES = []
WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
CHANGES = ('os.mkdir', 'os.rmdir', 'os.remove', 'os.rename', 'os.symlink', 'os.link', 'os.truncate', 'shutil.rmtree', 'os.mkfifo')
active = [True]


def _where(item, fd):
    """`item` as an absolute path: a relative name is resolved against the directory descriptor it was given with, when there is one."""
    if not isinstance(item, (str, bytes)):
        return None
    path = os.fsdecode(item)
    if path.startswith('/'):
        return os.path.normpath(path)
    if isinstance(fd, int) and fd >= 0:
        try:
            return os.path.normpath(os.path.join(os.readlink(f'/proc/self/fd/{fd}'), path))
        except OSError:
            return None
    return None


def judge(event, args):
    """What the audit hook records: a write below the real persistent directory, or a change directly in the real home."""
    if not active[0]:
        return
    paths = []
    if event == 'open' and len(args) >= 3 and isinstance(args[2], int) and args[2] & WRITE_FLAGS:
        paths.append(_where(args[0], -1))
    elif event == 'os.rename' and len(args) >= 4:
        paths += [_where(args[0], args[2]), _where(args[1], args[3])]
    elif event in CHANGES and args:
        paths.append(_where(args[0], args[-1] if event in ('os.mkdir', 'os.rmdir', 'os.remove') else -1))
    for path in paths:
        if path and (path == REAL_PERSISTENT or path.startswith(REAL_PERSISTENT + '/') or os.path.dirname(path) == REAL_HOME):
            WRITES.append((event, path))


sys.addaudithook(lambda event, args: judge(event, args))
pwd.getpwuid = _lookup                                      # the lookup box.py, gate.py, toolchain.py, lock_review.py and svelte_docs.py all call: the account's home is now the sentinel


def tearDownModule():
    pwd.getpwuid = _REAL_GETPWUID
    active[0] = False
    shutil.rmtree(FAKE_HOME, ignore_errors=True)          # after the last test of this module: nothing looks the account up through it any more


class AccountHomeSentinel(unittest.TestCase):
    def test_the_lookup_every_module_uses_names_the_sentinel_home(self):
        self.assertEqual(box.account_home(), FAKE_HOME)
        self.assertEqual(pwd.getpwuid(os.getuid()).pw_dir, FAKE_HOME)

    def test_the_persistent_directory_is_refused_under_the_kill_switch_and_nothing_is_written(self):
        with self.assertRaises(box.PodmanRefused):
            box.default_persistent()
        for kind in ('run', 'build'):
            self.assertTrue(box.conf_path(kind).startswith(str(box.REPO_ROOT)))
        self.assertEqual(snapshot(), BEFORE)

    def test_the_hook_sees_a_creation_in_the_real_home_and_a_write_in_its_persistent_directory(self):
        before = list(WRITES)
        judge('os.mkdir', (os.path.join(REAL_HOME, 'x'), 0o700, -1))
        judge('os.rmdir', (os.path.join(REAL_HOME, 'x'), -1))
        judge('open', (os.path.join(REAL_PERSISTENT, 'containers.conf'), None, os.O_WRONLY | os.O_CREAT))
        judge('open', (os.path.join(REAL_PERSISTENT, 'containers.conf'), None, os.O_RDONLY))      # a read is not a write
        judge('os.mkdir', (os.path.join(REAL_HOME, 'sub', 'x'), 0o700, -1))                         # deeper than the home itself: not judged
        recorded = WRITES[len(before):]
        del WRITES[len(before):]
        self.assertEqual([event for event, _ in recorded], ['os.mkdir', 'os.rmdir', 'open'])

    def test_zzy_nothing_was_written_into_the_real_home_or_its_persistent_directory(self):
        self.assertEqual(WRITES, [], 'the suite wrote into the account\'s real persistent directory or created or removed an entry directly in its real home')

    def test_zzz_nothing_in_the_fake_account_home_changed_during_the_suite(self):
        after = snapshot()
        changed = sorted(name for name in set(BEFORE) | set(after) if BEFORE.get(name) != after.get(name))
        self.assertEqual(changed, [], 'the suite wrote into the account\'s home or persistent directory')


if __name__ == '__main__':
    unittest.main()
