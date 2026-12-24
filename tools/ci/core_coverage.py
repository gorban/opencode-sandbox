#!/usr/bin/env python3
"""Measure statement and branch coverage of the offline Python cores and the measured packages."""

import ast
from contextlib import ExitStack
import errno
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
# Root entry points must reach 100%, like the files in measured packages.
ROOT_ENTRY_POINTS_SUITE = 'test_root_entry_points.py'
ROOT_SCRIPTS = {
    'oc-bridge-unit.py': 'test_bridge_unit_and_setup_lock.py',
    'oc-bridge.py': 'test_bridge_script.py',
    'oc-launch-recovery.py': 'test_launch_recovery_and_opencode_run.py',
    'oc-openai-session.py': ROOT_ENTRY_POINTS_SUITE,
    'oc-openai.py': ROOT_ENTRY_POINTS_SUITE,
    'oc-opencode-run.py': 'test_launch_recovery_and_opencode_run.py',
    'oc-opencode-supervisor.py': 'test_opencode_supervisor.py',
    'oc-opencode-update.py': 'test_opencode_update.py',
    'oc-orchestrate.py': ROOT_ENTRY_POINTS_SUITE,
    'oc-setup-lock.py': 'test_bridge_unit_and_setup_lock.py',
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
        'test_claude_t2c_multi_provider_e2e.py',
        'test_claude_t2c_egress_bridge.py',
        'test_claude_t2c_profiles_and_cli.py',
    ),
    'oc_providers': (
        'test_provider_catalog.py',
        'test_provider_config.py',
        'test_provider_contracts.py',
        'test_provider_profile_sets.py',
        'test_prepared_provider_route.py',
        'test_relay_launch_identity.py',
        'test_relay_launch_observation.py',
        'test_standing_approval.py',
        'test_standing_policy.py',
        'test_ordinary_discovery_reader.py',
        'test_exposure_accounting.py',
    ),
    'oc_google': (
        'test_google_module_edges.py',
        'test_google_account_binding.py',
        'test_google_auth_offer.py',
        'test_google_connect.py',
        'test_google_enrollment.py',
        'test_google_enrollment_session.py',
        'test_google_load_projection.py',
        'test_google_metadata_destination.py',
        'test_google_metadata_ingress.py',
        'test_google_metadata_workflow.py',
        'test_google_native_artifacts.py',
        'test_google_native_browser.py',
        'test_google_native_cli_verifier.py',
        'test_google_native_enrollment_acp.py',
        'test_google_native_namespace.py',
        'test_google_native_peer.py',
        'test_google_native_proxy.py',
        'test_google_native_service.py',
        'test_google_native_transport.py',
        'test_google_oauth_exchange.py',
        'test_google_offline_acp.py',
        'test_google_registration.py',
        'test_google_text_adapter.py',
        'test_google_text_relay.py',
    ),
    'oc_workflow': (
        'test_oc_workflow_module_edges.py',
        'test_oc_workflow_schema_plan.py',
        'test_oc_workflow_store.py',
        'test_oc_workflow_staging.py',
        'test_oc_workflow_engine.py',
        'test_oc_workflow_restart.py',
        'test_oc_workflow_builtin_pipeline.py',
        'test_oc_workflow_probe.py',
        'test_oc_workflow_inbox.py',
        'test_oc_workflow_wave1c.py',
        'test_oc_workflow_controller_adapter.py',
        'test_oc_workflow_supervision_schema.py',
        'test_oc_workflow_supervision_policy.py',
        'test_oc_workflow_supervision_throttler.py',
        'test_oc_workflow_supervision_runtime.py',
    ),
    'oc_orchestrator': (
        'test_orchestrator_module_edges.py',
        'test_orchestrator_text.py',
    ),
    'oc_openai': (
        'test_openai_admission_edges.py',
        'test_openai_canary_edges.py',
        'test_openai_connection_edges.py',
        'test_openai_managed_edges.py',
        'test_openai_owner_edges.py',
        'test_openai_session_edges.py',
        'test_google_text_relay.py',
        'test_mixed_provider_launch.py',
        'test_openai_canary.py',
        'test_openai_cli.py',
        'test_openai_cli_launcher.py',
        'test_openai_connection.py',
        'test_openai_connection_job.py',
        'test_openai_connection_transport.py',
        'test_openai_exposure.py',
        'test_openai_live.py',
        'test_openai_profile_backend.py',
        'test_openai_profiles.py',
        'test_openai_proof_harness.py',
        'test_openai_recovery.py',
        'test_openai_scoped_exposure.py',
        'test_openai_session_admission.py',
        'test_openai_session_broker.py',
        'test_openai_session_leases.py',
        'test_openai_session_protocol.py',
        'test_openai_shell_e2e_harness.py',
        'test_openai_worker.py',
    ),
    'oc_egress': (
        'test_oc_egress_policy.py',
        'test_oc_egress_host_view.py',
        'test_oc_egress_relay.py',
        'test_oc_egress_seccomp_launcher.py',
    ),
    'oc_remote': (
        'test_remote_ssh.py',
        'test_remote_bundle_preflight.py',
        'test_remote_worker.py',
        'test_remote_transfer.py',
        'test_remote_session.py',
    ),
    'tools': (
        'test_ci_module_edges.py',
        'test_ci.py',
        'test_ci_supervisor.py',
        'test_ci_toolchain.py',
        'test_host_tools.py',
        'test_lockcmp.py',
        'test_nss_trust.py',
        'test_oc_dns.py',
        'test_oc_net.py',
        'test_sonar_ci.py',
        'test_sonar_publisher.py',
        'test_supply_chain_pins.py',
    ),
}
# Suites that a measured package keeps beside its own code, as (package directory, start directory,
# file pattern). Each is discovered from the start directory with the repository root as the
# top-level directory, in one run, so the suites share a process as their package's README runs
# them. It runs only when its start directory exists, as a package that does not exist contributes
# no file; once the directory exists, a pattern that matches no file is refused. A new test file in
# the directory is run without a change here: a pull request that adds a module and its test cannot
# wait for this harness to list the new file. The files under a start directory are tests, so no
# report holds them and `within` does not name them. List the start directory in
# `sonar.coverage.exclusions` in this change, and add it to `sonar.tests` when the directory
# first exists in the repository.
# The container runs the root suites on the Python of `sonar_sandbox.PYTHON` and a package's own
# suites on `sonar_sandbox.PYTHON_OWN`: Coverage.py measures branches through sys.monitoring only
# from Python 3.14, and the pure-Python tracer of an older Python loses its tracing for the rest
# of the process when a test provokes a RecursionError. Each file is measured by exactly one of
# the two, so no number of the root packages depends on the newer Python.
OWN_SUITES = (
    ('tools/dashboard', 'tools/dashboard/tests', 'test_*.py'),
)
OWN_SUITE_TIMEOUT = 3600
# The inventory reads only regular files, never through a link, within fixed bounds. The consumer's
# checkout is already a bounded regular-file tree; coverage_check.py reads an ordinary checkout.
INVENTORY_ENTRY_LIMIT = 5_000
INVENTORY_BYTE_LIMIT = 32_000_000
SUITES = tuple(dict.fromkeys([
    *CORES.values(), *ROOT_SCRIPTS.values(),
    *(suite for suites in PACKAGES.values() for suite in suites),
]))
INCLUDE = (*CORES, *ROOT_SCRIPTS, *(f'{package}/*' for package in PACKAGES))
OMIT = tuple(f'{start}/*' for _, start, _ in OWN_SUITES)
OWN_INCLUDE = tuple(f'{package}/*' for package, _, _ in OWN_SUITES)
TEST_DIRECTORIES = frozenset(start for _, start, _ in OWN_SUITES)


def within(name):
    """True for a repository-relative path that the include list measures and no omit pattern drops."""
    return (any(fnmatchcase(name, pattern) for pattern in INCLUDE)
            and not any(fnmatchcase(name, pattern) for pattern in OMIT))


def reported_by(group, name):
    """True when the container of `group` ('root' or 'own') may report this repository-relative file.

    The root container reports what the include list measures, except the packages of the own
    suites; the own container reports only those packages, never their test directories. The
    report of a container is refused for any other file, whatever its data file holds.
    """
    own = any(fnmatchcase(name, pattern) for pattern in OWN_INCLUDE)
    return within(name) and own if group == 'own' else within(name) and not own


def _call_argument(call, position, keyword):
    return call.args[position] if len(call.args) > position else next(
        (item.value for item in call.keywords if item.arg == keyword), None)


def _call_literal(call, position, keyword):
    value = _call_argument(call, position, keyword)
    return value.value if isinstance(value, ast.Constant) and isinstance(value.value, str) else None


def _relative_name(imported, base, level):
    if base is None or level > len(base.split('.')):
        return '.' + imported.lstrip('.')
    return '.'.join([*base.split('.')[:len(base.split('.')) - level + 1], imported.lstrip('.')]).rstrip('.')


def _import_module_name(call, imported, package):
    if not imported.startswith('.'):
        return imported
    base = _call_literal(call, 1, 'package')
    scope = _call_argument(call, 1, 'package')
    if base is None and isinstance(scope, ast.Name) and scope.id == '__package__':
        base = '.'.join(package)
    level = len(imported) - len(imported.lstrip('.'))
    return _relative_name(imported, base, level)


def _dunder_name(call, imported, package):
    depth = _call_argument(call, 4, 'level')
    if depth is None or (isinstance(depth, ast.Constant) and type(depth.value) is int and depth.value == 0):
        return imported
    if not (isinstance(depth, ast.Constant) and type(depth.value) is int and depth.value > 0):
        return '.' + imported
    scope = _call_argument(call, 1, 'globals')
    local_scope = (isinstance(scope, ast.Call) and isinstance(scope.func, ast.Name)
                   and scope.func.id == 'globals' and not scope.args and not scope.keywords)
    return _relative_name(imported, '.'.join(package) if local_scope else None, depth.value)


def _call_imports(call, package):
    function = getattr(call.func, 'id', None) or getattr(call.func, 'attr', None)
    if function not in ('import_module', '__import__'):
        return []
    imported = _call_literal(call, 0, 'name')
    if imported is None:
        return []
    if function == 'import_module':
        return [_import_module_name(call, imported, package)]
    imported = _dunder_name(call, imported, package)
    fromlist = _call_argument(call, 3, 'fromlist')
    if not isinstance(fromlist, (ast.List, ast.Tuple, ast.Set)):
        return [imported]
    return [imported, *(f'{imported}.{item.value}' for item in fromlist.elts
                        if isinstance(item, ast.Constant) and isinstance(item.value, str))]


def imported_names(tree, name):
    """The dotted module names that a module imports statically or by a literal `importlib` call.

    `name` is the module's repository-relative path, which resolves a relative import. For
    `from a import b` both `a` and `a.b` are named, since `b` may be a module.
    """
    package = name.split('/')[:-1]
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = package[:max(len(package) - node.level + 1, 0)] if node.level else []
            module = [*base, *(node.module.split('.') if node.module else [])]
            found.append('.'.join(module))
            found.extend('.'.join([*module, alias.name]) for alias in node.names)
        elif isinstance(node, ast.Call):
            found.extend(_call_imports(node, package))
    return found


def refuse_test_imports(source, name):
    """Refuse a measured module that imports code from a package's own test directory.

    That code is omitted from every report and from Sonar's sources, so logic moved there would
    count for nothing while the measured module reached 100% through it. The check is static: a
    name built at run time is not seen, and stands out in review.
    """
    dotted = ['tests', *(start.replace('/', '.') for start in TEST_DIRECTORIES)]
    for imported in imported_names(ast.parse(source, filename=name), name):
        if imported.startswith('.') or any(imported == prefix or imported.startswith(prefix + '.') for prefix in dotted):
            raise ValueError(f'Measured file {name} imports {imported}, which is in a test directory '
                             'that no report or analysis holds')


def statement_free(source, name):
    """True for a module that is empty or holds only a docstring, which Coverage.py reports with no lines."""
    body = ast.parse(source, filename=name).body
    return not body or (len(body) == 1 and isinstance(body[0], ast.Expr)
                        and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str))


def read_bounded(item, name, budget, directory):
    """Read a regular file in an open directory, without following a link, refusing more than `budget` bytes."""
    with ExitStack() as cleanup:
        descriptor = os.open(
            item, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory,
        )
        cleanup.callback(os.close, descriptor)
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError(f'Measured path {name} is not a regular file')
        handle = cleanup.enter_context(os.fdopen(descriptor, 'rb', closefd=False))
        source = handle.read(budget + 1)
    if len(source) > budget:
        raise ValueError('Measured packages exceed the inventory byte limit')
    return source


DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class Inventory:
    """One entry and byte budget shared by every measured package."""

    def __init__(self):
        self.entries = self.bytes = 0

    def count(self, entries):
        self.entries += entries
        if self.entries > INVENTORY_ENTRY_LIMIT:
            raise ValueError('Measured packages exceed the inventory entry limit')

    def listing(self, directory, path):
        """Sorted subdirectories and Python files of one open directory.

        Each entry is charged to the budget as it streams in, before it is kept, so one very wide
        directory is refused at the limit rather than listed whole. Anything but a directory or a
        regular file, links included, is refused.
        """
        folders, sources = [], []
        with os.scandir(directory) as entries:
            for entry in entries:
                self.count(1)
                mode = entry.stat(follow_symlinks=False).st_mode
                if stat.S_ISDIR(mode):
                    folders.append(entry.name)
                elif not stat.S_ISREG(mode):
                    raise ValueError(f'Measured path {path}/{entry.name} is not a regular file')
                elif entry.name.endswith('.py'):
                    sources.append(entry.name)
        return sorted(folders), sorted(sources)

    def read(self, item, name, directory):
        source = read_bounded(item, name, INVENTORY_BYTE_LIMIT - self.bytes, directory)
        self.bytes += len(source)
        return source


def open_directory(item, parent, what):
    """Open one directory entry relative to an open parent, never through a link."""
    try:
        return os.open(item, DIRECTORY_FLAGS, dir_fd=parent)
    except OSError as error:
        if isinstance(error, NotADirectoryError) or error.errno == errno.ELOOP:
            raise ValueError(f'Measured {what} is not a directory') from error
        raise


def directory_sources(directory, path, inventory):
    """Yield `(name, source)` for the Python files under one open directory, depth first."""
    folders, sources = inventory.listing(directory, path)
    for item in sources:
        name = f'{path}/{item}'
        yield name, inventory.read(item, name, directory)
    for folder in folders:
        if f'{path}/{folder}' in TEST_DIRECTORIES:
            continue
        child = open_directory(folder, directory, f'path {path}/{folder}')
        try:
            yield from directory_sources(child, f'{path}/{folder}', inventory)
        finally:
            os.close(child)


def package_sources(root, package, inventory):
    """Yield `(name, source)` for every `.py` file under one measured package, in a stable order.

    `root` is the open checkout directory. The package is opened relative to it as one component,
    and every directory below through its open parent, so no path is resolved again after a check.
    It yields nothing for a package that does not exist, and refuses a linked or non-directory
    package, any link or special file inside it, and an inventory beyond the shared limits. The
    package's own test directories are tests, not measured code, and are not walked.
    """
    try:
        top = open_directory(package, root, f'package {package}')
    except FileNotFoundError:
        return
    try:
        yield from directory_sources(top, package, inventory)
    finally:
        os.close(top)


def measured_files(root):
    """The files a report must hold: those with coverable lines, and the statement-free ones.

    Refuses links at measured paths and an inventory beyond the shared entry or byte limit.
    An absent root script or package contributes no file. The two cores are always required.
    """
    required, empty = set(CORES), set()
    inventory = Inventory()
    checkout = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for name in (*CORES, *ROOT_SCRIPTS):
            try:
                source = inventory.read(name, name, checkout)
            except FileNotFoundError:
                continue
            inventory.count(1)
            refuse_test_imports(source, name)
            if name in ROOT_SCRIPTS:
                (empty if statement_free(source, name) else required).add(name)
        for package in PACKAGES:
            for name, source in package_sources(checkout, package, inventory):
                refuse_test_imports(source, name)
                (empty if statement_free(source, name) else required).add(name)
    finally:
        os.close(checkout)
    return required, empty


def open_below(root, path):
    """Open a directory below the open `root`, one component at a time, never through a link.

    Returns None when a component does not exist.
    """
    held = os.dup(root)
    try:
        for part in path.split('/'):
            child = open_directory(part, held, f'path {path}')
            os.close(held)
            held = child
    except FileNotFoundError:
        os.close(held)
        return None
    except BaseException:
        os.close(held)
        raise
    return held


def _inspect_suite_directory(directory, path, start, pattern, inventory):
    folders, sources = inventory.listing(directory, path)
    found = False
    for item in sources:
        inventory.read(item, f'{path}/{item}', directory)
        matches = fnmatchcase(item, pattern)
        stem = Path(item).stem
        if matches and (not stem.isascii() or not stem.isidentifier()):
            raise ValueError(f'The suite file {path}/{item} is not a discoverable test module')
        found |= matches
    for folder in folders:
        child = open_directory(folder, directory, f'path {path}/{folder}')
        try:
            found |= _inspect_suite_directory(child, f'{path}/{folder}', start, pattern, inventory)
        finally:
            os.close(child)
    if found and path != start and '__init__.py' not in sources:
        raise ValueError(f'The suite directory {path} has tests but is not a discoverable package')
    return found


def suite_jobs(root):
    """The discovery runs of a measurement, in order, as (start directory, top-level directory, pattern).

    Every root suite is run from `tests`, as it always was. A suite that a package keeps beside its
    code is added only when its start directory exists in the tree, and it must match at least one
    test file there: a package that is present must not pass with its suites silently not run.
    Every entry under the directory is checked through open descriptors, including nested entries.
    A nested test needs an __init__.py in each containing folder so unittest discovers it.
    Test module names are restricted to ASCII identifiers to avoid version-dependent skips.
    """
    jobs = [('tests', 'tests', suite) for suite in SUITES]
    checkout = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for _, start, pattern in OWN_SUITES:
            directory = open_below(checkout, start)
            if directory is None:
                continue
            try:
                matched = _inspect_suite_directory(directory, start, start, pattern, Inventory())
            finally:
                os.close(directory)
            if not matched:
                raise ValueError(f'The suite directory {start} has no file matching {pattern}')
            jobs.append((start, '.', pattern))
    finally:
        os.close(checkout)
    return jobs


def coverage_config(group=None):
    """The Coverage.py settings of a measurement: branches, repository-relative paths, the measured scope.

    `group` is None for one process that measures everything (the local run), 'root' for the
    container that runs the root suites, which leaves the packages of the own suites to 'own'.
    """
    include, omit = INCLUDE, OMIT
    if group == 'root':
        omit = (*OMIT, *OWN_INCLUDE)
    elif group == 'own':
        include = OWN_INCLUDE
    return ('[run]\nbranch = true\nrelative_files = true\ninclude =\n    ' + '\n    '.join(include)
            + '\nomit =\n    ' + '\n    '.join(omit) + '\n')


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
        if summary['missing_lines'] or summary['missing_branches']:
            incomplete.append(name)
    if incomplete:
        raise ValueError('measured files must be fully covered: ' + ', '.join(incomplete))


def main():
    with TemporaryDirectory(prefix='oc-core-coverage-') as directory:
        scratch = Path(directory).resolve()
        python = install_coverage(scratch)
        config = scratch / 'coverage.ini'
        config.write_text(coverage_config(), encoding='ascii')
        env = {name: value for name, value in os.environ.items() if not name.startswith('COVERAGE_')}
        env.update(COVERAGE_RCFILE=str(config), COVERAGE_FILE=str(scratch / '.coverage'))

        def coverage(*args, timeout=60):
            subprocess.run([python, '-IB', '-c', COVERAGE_ENTRY, *args],
                           cwd=ROOT, env=env, check=True, timeout=timeout)

        for start, top, pattern in suite_jobs(ROOT):
            coverage('run', '--append', '-m', 'unittest', 'discover', '-s', start, '-t', top, '-p', pattern,
                     timeout=60 if start == 'tests' else OWN_SUITE_TIMEOUT)
        json_report = scratch / 'coverage.json'
        xml_report = scratch / 'coverage.xml'
        coverage('json', '-o', str(json_report))
        coverage('xml', '-o', str(xml_report))
        report_coverage(json_report, xml_report)


if __name__ == '__main__':
    main()
