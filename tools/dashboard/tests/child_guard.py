"""The guard against a test leaving a child process behind. It lives apart from tests/__init__.py so that file stays what the Podman-safety
scan exempts it as: the code that sets the latch. This module starts no process and writes no environment; it reads /proc and reaps
finished children. tests/__init__.py calls `guarded_suite` from its `load_tests`."""
import os
import time
import unittest

# ---- No test may leave a child process behind ------------------------------------------------------------------------------------------
# The whole suite runs in ONE process, and supervisor.supervise() refuses to start while that process has any child, live or an unreaped
# zombie ("CI supervisor already has children"). A child left behind by one test therefore breaks unrelated, later tests (found 2026-11-30:
# 3 failures and 19 errors in test_toolchain_round2 and round3, far from where the child came from).
#
# After every test the process's direct children are compared with those it had before. Children are read from the child list of every
# thread of this process (a child belongs to the thread that started it).
#   - A child that is still running a few seconds after the test is a leak: it is recorded against the test, with its command line.
#   - A child that has finished and was never reaped is reaped here, so the tests after it are not poisoned. It is also a leak, UNLESS this
#     process is PID 1: the test container runs python3 itself as PID 1, so it is the init of its PID namespace and the kernel hands it every
#     orphan. `git commit`, `merge` and `fetch` start `git maintenance run --auto --detach`, a daemon whose parent exits at once; when it ends
#     it is a zombie child of the test process, which as init has to reap it (a child of the test, started and not waited for, is
#     indistinguishable from it there and is reaped too: only a leak that is still running is seen).
# After the last test of each module a check named for that module fails if any test of it left a child, naming the test and the child.
# The check is added by `guarded_suite` below, which load_tests in tests/__init__.py calls (`unittest discover` and tests/run.py reach it).
# It starts no process.

_IS_INIT = os.getpid() == 1
_SETTLE = 3.0          # seconds a child that has not ended yet is given before it counts as left behind (a detached git ends in milliseconds)
_KNOWN_CHILDREN = set()          # direct children already there, or already recorded: a leak is recorded once, at its test
_LEAKS = {}          # module name -> [(test id, description of a child it left)]


def _direct_children():
    found = set()
    try:
        tasks = os.listdir('/proc/self/task')
    except OSError:
        return found
    for task in tasks:
        try:
            with open(f'/proc/self/task/{task}/children', encoding='ascii') as stream:
                found.update(int(pid) for pid in stream.read().split())
        except (OSError, ValueError):
            pass          # the thread ended while we looked
    return found


def _state(pid):
    try:
        with open(f'/proc/{pid}/stat', encoding='utf-8', errors='replace') as stream:
            return stream.read().rpartition(')')[2].split()[0]
    except (OSError, IndexError):
        return None


def _describe(pid):
    state = _state(pid)
    try:
        with open(f'/proc/{pid}/cmdline', 'rb') as stream:
            command = stream.read().replace(b'\0', b' ').decode('utf-8', 'replace').strip()
    except OSError:
        command = ''
    if state is None:
        return f'child {pid} (gone before it could be described)'
    return f'child {pid} state {state}' + (' (finished, never reaped)' if state == 'Z' else ' (still running)') + (f': {command}' if command else '')


def _reap(pid):
    try:
        os.waitpid(pid, os.WNOHANG)          # only a finished child is reaped
    except ChildProcessError:
        pass


def _note_new_children(module_name, what):
    deadline = time.monotonic() + _SETTLE
    while True:
        running = [pid for pid in _direct_children() - _KNOWN_CHILDREN if _state(pid) not in (None, 'Z')]
        if not running or time.monotonic() >= deadline:
            break
        time.sleep(0.02)
    for pid in sorted(_direct_children()):
        new = pid not in _KNOWN_CHILDREN
        zombie = _state(pid) == 'Z'
        if new and not (zombie and _IS_INIT):
            _LEAKS.setdefault(module_name, []).append((what, _describe(pid)))
        _KNOWN_CHILDREN.add(pid)
        if zombie:
            _reap(pid)
    _KNOWN_CHILDREN.intersection_update(_direct_children())


def _watched(test, module_name):
    run = test.run

    def run_and_look(*args, **kwargs):
        try:
            return run(*args, **kwargs)
        finally:
            _note_new_children(module_name, test.id())
    test.run = run_and_look          # TestCase.__call__ runs `self.run`, so the instance attribute is what a suite calls


class _NoChildLeftBehind(unittest.TestCase):
    def __init__(self, module_name):
        super().__init__('runTest')
        self.module_name = module_name

    def id(self):
        return f'{self.module_name}.no_child_process_left_behind'

    def __str__(self):
        return f'no_child_process_left_behind ({self.module_name})'

    def runTest(self):
        _note_new_children(self.module_name, 'a fixture of the module (setUpModule, setUpClass or a cleanup)')
        leaks = _LEAKS.pop(self.module_name, [])
        if leaks:
            self.fail(f'{self.module_name} left {len(leaks)} child process(es) behind. supervisor.supervise() refuses to start while the process has '
                      'any child, so every later test that supervises a command fails with "CI supervisor already has children". Reap each '
                      'child (wait for it, or kill and wait) in tearDown or addCleanup, also when the test fails:\n  '
                      + '\n  '.join(f'{what}: {child}' for what, child in leaks))


def _leaves(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _leaves(item)
        else:
            yield item


def guarded_suite(loader, pattern, package_name, here):
    """The suite `unittest discover` runs for the package `package_name` found in directory `here`: every module's tests, each followed by its check."""
    _KNOWN_CHILDREN.update(_direct_children())
    discovered = loader.discover(here, pattern or 'test_*.py', top_level_dir=os.path.dirname(os.path.dirname(os.path.dirname(here))))
    suite = unittest.TestSuite()          # not `standard_tests`: it holds the check class above, built with the wrong module name
    for module_suite in discovered:
        leaves = list(_leaves(module_suite)) if isinstance(module_suite, unittest.TestSuite) else [module_suite]
        owner = type(leaves[0]).__module__ if leaves else ''
        if owner.startswith(package_name + '.'):
            module_name = owner.rpartition('.')[2]
            for test in leaves:
                _watched(test, module_name)
            suite.addTest(unittest.TestSuite([module_suite, _NoChildLeftBehind(module_name)]))
        else:
            suite.addTest(module_suite)          # an import failure or a test-less module: nothing to attach a check to
    return suite
