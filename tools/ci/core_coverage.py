#!/usr/bin/env python3
"""Measure statement and branch coverage of the offline Python cores and the measured packages."""

import ast
from fnmatch import fnmatchcase
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from xml.etree import ElementTree


ROOT = Path(__file__).resolve().parents[2]
WHEEL = (
    'https://files.pythonhosted.org/packages/5f/04/'
    '642c1d8a448ae5ea1369eac8495740a79eb4e581a9fb0cbdce56bbf56da1/'
    'coverage-7.11.0-py3-none-any.whl'
)
WHEEL_HASH = '4b7589765348d78fb4e5fb6ea35d07564e387da2fc5efff62e0222971f155f68'
COVERAGE_ENTRY = '''
from pathlib import Path
import sys

import coverage

if not Path(coverage.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()):
    raise SystemExit('Coverage.py must load from the private virtual environment')

from coverage.cmdline import main

if sys.argv[1] == 'run':
    sys.path.append(str(Path.cwd()))

raise SystemExit(main())
'''
CORES = {
    'oc_bridge_merge.py': 'bridge_merge_core.py',
    'oc_controller.py': 'test_controller_core.py',
}
# Packages measured in full, with the suites that exercise them. Every Python file under each
# directory must be in the report, and each must reach 100% of its statements and branches.
# Remove the package from `sonar.coverage.exclusions` (tools/ci/sonar-project.properties) in the
# same change that adds it here.
PACKAGES = {
    'oc_claude': (
        'test_claude_named_text_protocol.py',
        'test_claude_text_turn.py',
        'test_claude_named_text_launcher.py',
        'test_claude_text_fixture.py',
        'test_claude_native_holder.py',
        'test_claude_offline_upstream.py',
    ),
}
# The inventory reads only regular files, never through a link, within fixed bounds. The consumer's
# checkout is already a bounded regular-file tree; coverage_check.py reads an ordinary checkout.
INVENTORY_ENTRY_LIMIT = 5_000
INVENTORY_BYTE_LIMIT = 32_000_000
SUITES = tuple(dict.fromkeys([*CORES.values(), *(suite for suites in PACKAGES.values() for suite in suites)]))
INCLUDE = (*CORES, *(f'{package}/*' for package in PACKAGES))


def within(name):
    """True for a repository-relative path that the include list measures."""
    return any(fnmatchcase(name, pattern) for pattern in INCLUDE)


def statement_free(source, name):
    """True for a module that is empty or holds only a docstring, which Coverage.py reports with no lines."""
    body = ast.parse(source, filename=name).body
    return not body or (len(body) == 1 and isinstance(body[0], ast.Expr)
                        and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str))


def read_bounded(item, name, budget, directory):
    """Read a regular file in an open directory, without following a link, refusing more than `budget` bytes."""
    descriptor = os.open(item, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    with os.fdopen(descriptor, 'rb') as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError(f'Measured path {name} is not a regular file')
        source = handle.read(budget + 1)
    if len(source) > budget:
        raise ValueError('Measured packages exceed the inventory byte limit')
    return source


def _raise(error):
    raise error


class Inventory:
    """One entry and byte budget shared by every measured package."""

    def __init__(self):
        self.entries = self.bytes = 0

    def count(self, entries):
        self.entries += entries
        if self.entries > INVENTORY_ENTRY_LIMIT:
            raise ValueError('Measured packages exceed the inventory entry limit')

    def read(self, item, name, directory):
        source = read_bounded(item, name, INVENTORY_BYTE_LIMIT - self.bytes, directory)
        self.bytes += len(source)
        return source


def package_sources(root, package, inventory):
    """Yield `(name, source)` for every `.py` file under one measured package, in a stable order.

    The walk holds each directory open and checks and reads its entries through that descriptor,
    so a parent swapped for a link cannot redirect a read. It yields nothing for a package that
    does not exist, and refuses a linked or non-directory package, any link or special file
    inside it, and an inventory beyond the shared limits.
    """
    top = root / package
    if top.is_symlink() or (top.exists() and not top.is_dir()):
        raise ValueError(f'Measured package {package} is not a directory')
    if not top.exists():
        return
    for directory, folders, files, descriptor in os.fwalk(top, onerror=_raise, follow_symlinks=False):
        folders.sort()
        inventory.count(len(folders) + len(files))
        for item in (*folders, *files):
            mode = os.stat(item, dir_fd=descriptor, follow_symlinks=False).st_mode
            if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                raise ValueError(f'Measured path {Path(directory, item).relative_to(root).as_posix()} '
                                 'is not a regular file')
        for item in sorted(name for name in files if name.endswith('.py')):
            name = Path(directory, item).relative_to(root).as_posix()
            yield name, inventory.read(item, name, descriptor)


def measured_files(root):
    """The files a report must hold: those with coverable lines, and the statement-free ones.

    Refuses a link anywhere in a measured package, including the package itself, and an inventory
    beyond the fixed entry and byte limits, which all packages share. A package that does not
    exist contributes no file.
    """
    required, empty = set(CORES), set()
    inventory = Inventory()
    for package in PACKAGES:
        for name, source in package_sources(root, package, inventory):
            (empty if statement_free(source, name) else required).add(name)
    return required, empty


def install_coverage(scratch):
    subprocess.run([sys.executable, '-Im', 'venv', str(scratch / 'venv')],
                   cwd=scratch, check=True, timeout=60)
    python = str(scratch / 'venv/bin/python')
    requirements = scratch / 'requirements.txt'
    requirements.write_text(f'{WHEEL} --hash=sha256:{WHEEL_HASH}\n', encoding='ascii')
    subprocess.run(
        [python, '-Im', 'pip', '--isolated', '--disable-pip-version-check', 'install',
         '--no-index', '--no-cache-dir', '--no-deps', '--require-hashes',
         '--only-binary=:all:', '-r', str(requirements)],
        cwd=scratch, env={**os.environ, 'PIP_CONFIG_FILE': os.devnull}, check=True, timeout=120,
    )
    return python


def report_coverage(json_report, xml_report, root=ROOT):
    files = json.loads(json_report.read_text(encoding='utf-8'))['files']
    xml_files = [entry.attrib['filename'] for entry in ElementTree.parse(xml_report).iter('class')]
    required, empty = measured_files(root)
    measured = {name for name, info in files.items() if info['summary']['num_statements']}
    if (measured != required or not set(files) - measured <= empty
            or sorted(xml_files) != sorted(files)):
        missing = ', '.join(sorted(required - measured)) or 'none'
        raise ValueError('coverage reports must contain exactly the measured files with '
                         f'repository-relative paths (missing or without statements: {missing})')
    incomplete = []
    for name in sorted(measured):
        summary = files[name]['summary']
        statements, branches = summary['num_statements'], summary['num_branches']
        if name in CORES and not branches:
            raise ValueError(f'expected both statements and branches in coverage data for {name}')
        print(f"{name}: {summary['covered_lines']}/{statements} statements, "
              f"{summary['covered_branches']}/{branches} branches")
        if name not in CORES and (summary['missing_lines'] or summary['missing_branches']):
            incomplete.append(name)
    if incomplete:
        raise ValueError('measured packages must be fully covered: ' + ', '.join(incomplete))


def main():
    with TemporaryDirectory(prefix='oc-core-coverage-') as directory:
        scratch = Path(directory).resolve()
        python = install_coverage(scratch)
        config = scratch / 'coverage.ini'
        config.write_text('[run]\nbranch = true\nrelative_files = true\ninclude =\n    '
                          + '\n    '.join(INCLUDE) + '\n', encoding='ascii')
        env = {name: value for name, value in os.environ.items() if not name.startswith('COVERAGE_')}
        env.update(COVERAGE_RCFILE=str(config), COVERAGE_FILE=str(scratch / '.coverage'))

        def coverage(*args):
            subprocess.run([python, '-IB', '-c', COVERAGE_ENTRY, *args],
                           cwd=ROOT, env=env, check=True, timeout=60)

        for suite in SUITES:
            coverage('run', '--append', '-m', 'unittest', 'discover', '-s', 'tests', '-p', suite)
        json_report = scratch / 'coverage.json'
        xml_report = scratch / 'coverage.xml'
        coverage('json', '-o', str(json_report))
        coverage('xml', '-o', str(xml_report))
        report_coverage(json_report, xml_report)


if __name__ == '__main__':
    main()
