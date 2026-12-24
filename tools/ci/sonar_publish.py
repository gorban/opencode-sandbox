"""Attended SonarCloud publisher. Launch from the reviewed Git object."""

import argparse
from getpass import getpass, GetPassWarning
from hashlib import sha256
import json
import os
from pathlib import Path
import pwd
import re
import resource
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import warnings


MODULES = ('core_coverage', 'sonar_exec', 'sonar_checkout', 'sonar_cloud', 'sonar_http',
           'sonar_coverage', 'sonar_sandbox', 'sonar_state', 'sonar_c', 'sonar_go', 'sonar_js',
           'sonar_r5_python_copy', 'sonar_r5_roles', 'sonar_r5_source', 'sonar_r5_stage')
SHA = re.compile(r'[0-9a-f]{40}')
PUBLISHER_FILES = ('.sonarcloud.properties', *(f'tools/ci/{module}.py' for module in MODULES))
PUBLISHER_SETTINGS = 'tools/ci/sonar-project.properties'
PUBLISHER_ASSETS = (
    'tests/coverage/c_native_namespace.py',
    'tests/coverage/native_namespace_model.c',
    'tests/go-tls-coverage/go_tls_test.go',
    'tests/js-generator-coverage/coverage-edges.test.mjs',
    'tests/js-generator-coverage/expected-fixture-paths.txt',
    'tests/js-generator-coverage/fixture-generation.test.mjs',
    'tests/js-generator-coverage/pack.mjs',
)
SCANNER_SETTINGS_NAME = 'sonar-project.properties'
GIT = ('/usr/bin/git', '--no-pager', '--literal-pathspecs', '-c', 'core.hooksPath=/dev/null',
       '-c', 'core.fsmonitor=false')
GIT_ENV = {'PATH': '/usr/bin:/bin', 'HOME': '/nonexistent', 'LANG': 'C', 'GIT_CONFIG_NOSYSTEM': '1',
           'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_NO_REPLACE_OBJECTS': '1', 'GIT_TERMINAL_PROMPT': '0'}
CHECKOUT_READS = {
    'root': ('rev-parse', '--show-toplevel'),
    'common-dir': ('rev-parse', '--path-format=absolute', '--git-common-dir'),
    'git-dir': ('rev-parse', '--path-format=absolute', '--git-dir'),
    'config': ('config', '--no-includes', '--name-only', '--list'),
    'replacements': ('for-each-ref', 'refs/replace'),
    'head': ('rev-parse', 'HEAD'),
    'status': ('status', '--porcelain=v1', '--untracked-files=all', '--ignore-submodules=none'),
}


def trusted_git(repo, operation):
    command = CHECKOUT_READS.get(operation)
    if command is None:
        raise ValueError('Unsupported publisher checkout operation')
    return subprocess.check_output(
        [*GIT, *command], cwd=repo, env=GIT_ENV, stderr=subprocess.DEVNULL, timeout=15,
    )


def publisher_blob(repo, revision, path):
    if not SHA.fullmatch(revision) or path not in PUBLISHER_FILES:
        raise ValueError('Publisher blob requires a reviewed commit and inventory path')
    entries = subprocess.check_output(
        [*GIT, 'ls-tree', '-z', revision, '--', path],
        cwd=repo, env=GIT_ENV, stderr=subprocess.DEVNULL, timeout=15,
    )
    entry = re.fullmatch(rb'100(?:644|755) blob ([0-9a-f]{40})\t([^\0]+)\0', entries)
    if not entry or entry[2] != path.encode('ascii'):
        raise ValueError('Publisher inventory entry must be a single regular Git blob')
    return subprocess.check_output(
        [*GIT, 'cat-file', 'blob', entry[1].decode('ascii')],
        cwd=repo, env=GIT_ENV, stderr=subprocess.DEVNULL, timeout=15,
    )


def bounded_publisher_blob(repo, revision, path, budget):
    from sonar_exec import PublishError, capture

    if not SHA.fullmatch(revision) or path not in (*PUBLISHER_ASSETS, PUBLISHER_SETTINGS):
        raise PublishError('Publisher asset is outside the reviewed Git inventory')
    status, entry, errors = capture([*GIT, 'ls-tree', '-l', '-z', revision, '--', path],
                                    cwd=repo, env=GIT_ENV, timeout=15, limit=4096)
    match = re.fullmatch(rb'100644 blob ([0-9a-f]{40}) +([1-9][0-9]{0,7})\t([^\0]+)\0', entry)
    if status or errors or not match or match[3] != path.encode('ascii') or int(match[2]) > budget:
        raise PublishError('Publisher asset is not one bounded mode-100644 Git blob')
    size = int(match[2])
    status, data, errors = capture([*GIT, 'cat-file', 'blob', match[1].decode('ascii')],
                                   cwd=repo, env=GIT_ENV, timeout=15, limit=size)
    if status or errors or len(data) != size:
        raise PublishError('Publisher asset bytes do not match the admitted Git blob size')
    return data


def trusted_directory(path, home):
    if not path.is_relative_to(home):
        raise ValueError('Use a trusted publisher checkout under your host home')
    sandbox = (home / 'opencode-sandbox').resolve()
    if path.is_relative_to(sandbox):
        raise ValueError('The publisher checkout must be outside the sandbox home')
    # The path and its parents up to and including home: the ancestors under home form a prefix.
    for item in (path, *(parent for parent in path.parents if parent.is_relative_to(home))):
        info = item.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError('Publisher checkout or Git directory is not owner-controlled')


def trusted_checkout(repo, sha, home):
    trusted_directory(repo, home)
    if Path(os.fsdecode(trusted_git(repo, 'root').strip())).resolve() != repo:
        raise ValueError('Pass the root of the trusted publisher checkout')
    for operation in ('common-dir', 'git-dir'):
        directory = Path(os.fsdecode(trusted_git(repo, operation).strip())).resolve()
        trusted_directory(directory, home)
        for entry in ('info/grafts', 'objects/info/alternates', 'objects/info/http-alternates', 'shallow'):
            if os.path.lexists(directory / entry):
                raise ValueError('Trusted checkout uses unsupported Git object indirection')
    config = trusted_git(repo, 'config').lower().splitlines()
    if any(key.startswith((b'include.', b'includeif.', b'filter.')) for key in config):
        raise ValueError('Trusted checkout uses an external Git configuration or filter')
    if trusted_git(repo, 'replacements'):
        raise ValueError('Trusted checkout contains Git object replacements')
    if trusted_git(repo, 'head').decode().strip() != sha:
        raise ValueError('Trusted checkout HEAD differs from the reviewed publisher commit')
    if trusted_git(repo, 'status'):
        raise ValueError('Trusted publisher checkout must be clean')


def stage_modules(code, opts):
    for module in MODULES:
        data = publisher_blob(opts.checkout, opts.publisher, f'tools/ci/{module}.py')
        (code / f'{module}.py').write_bytes(data)
    sys.path.insert(0, str(code))
    from sonar_coverage import GENERIC_COHORTS

    if GENERIC_COHORTS:
        return None
    config = publisher_blob(opts.checkout, opts.publisher, '.sonarcloud.properties')
    return config + b'\nsonar.sca.enabled=false\nsonar.scm.exclusions.disabled=true\n'


def token_from_terminal():
    value = None
    try:
        try:
            with open('/dev/tty', 'w', encoding='utf-8') as tty, warnings.catch_warnings():
                if not tty.isatty():
                    raise OSError('Not a terminal')
                warnings.simplefilter('error', GetPassWarning)
                value = getpass('SonarCloud analysis-only token (hidden): ', stream=tty)
        except (OSError, EOFError, GetPassWarning) as error:
            raise ValueError('A local terminal with hidden input is required') from error
        if type(value) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{25,128}', value):
            raise ValueError('Unexpected token format')
        return value.encode('ascii')
    finally:
        del value


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--checkout', required=True, type=Path)
    parser.add_argument('--publisher', required=True, help='full reviewed commit of the trusted publisher checkout')
    parser.add_argument('--head', required=True, help='exact reviewed main or PR head SHA')
    parser.add_argument('--base', help='exact reviewed main SHA for a PR')
    parser.add_argument('--pr', type=int, help='upstream pull request number')
    parser.add_argument('--prepare-only', action='store_true', help='measure in isolation without a scanner or token')
    opts = parser.parse_args(argv)
    if opts.pr is None:
        if opts.base is not None:
            parser.error('--base requires --pr')
        opts.base = opts.head
    elif opts.pr < 1 or opts.base is None:
        parser.error('--pr requires a positive number and an approved --base')
    if any(not SHA.fullmatch(sha) for sha in (opts.publisher, opts.head, opts.base)):
        parser.error('Use full lowercase commit SHAs')
    opts.checkout = opts.checkout.resolve(strict=True)
    return opts


def scanner_properties(revision, cloud, *, generic=False):
    from sonar_sandbox import scanner_properties as properties

    return properties(revision, cloud, generic=generic)


def verify_baseline(cloud, checkout, revision, state, identity, policy, *, exact_scope=None):
    import core_coverage as wheel
    import sonar_coverage as coverage
    from sonar_exec import PublishError
    from sonar_state import read_baseline

    old = read_baseline(*state)
    current = cloud.latest_main()
    if (old['identity'] != identity or old['policy'] != policy or old['head'] != revision.base
            or current[:2] != (old['result']['analysis'], revision.base)):
        raise PublishError('Current main or publisher policy differs from the attested baseline')
    baseline = checkout.Revision(revision.base, revision.base)
    metrics = old['result']['measures']
    if not set(wheel.CORES) <= set(metrics) or not coverage.baseline_scope(metrics, exact_scope):
        raise PublishError('The main baseline does not contain the measured files')
    cloud.verify_metrics(baseline, metrics, set(metrics))
    if cloud.latest_main() != current:
        raise PublishError('The main analysis changed during verification')


def verify_admission(opts, revision, checkout, cloud, state, identity, policy=None, *, exact_scope=None):
    from sonar_exec import PublishError

    if checkout.resolve(cloud.github, opts.head, opts.base, opts.pr) != revision:
        raise PublishError('GitHub approval no longer matches the exact submission')
    automatic, current = cloud.mode_policy()
    if automatic or (policy is not None and current != policy):
        raise PublishError('Automatic Analysis is enabled or the gate policy changed')
    if revision.number:
        verify_baseline(cloud, checkout, revision, state, identity, current, exact_scope=exact_scope)
    return current


def active_configuration(opts, coverage):
    from sonar_exec import PublishError

    if set(PUBLISHER_ASSETS) != coverage.generic_asset_digests().keys():
        raise PublishError('The attended publisher has no reviewed asset inventory for these cohorts')

    def read(path, budget):
        return bounded_publisher_blob(opts.checkout, opts.publisher, path, budget)

    assets = coverage.capture_generic_assets(read)
    return read(PUBLISHER_SETTINGS, 65_536), assets


def active_report_fields(source, git_env, merge_base, revision, report, python_digest):
    import sonar_coverage as coverage
    from sonar_exec import PublishError

    if not report.generic_xml or sha256(report.generic_xml).hexdigest() == python_digest:
        raise PublishError('The generic report is missing or matches the Python report')
    return {'generic_report_sha256': sha256(report.generic_xml).hexdigest(),
            'new_coverable': coverage.new_coverable(source, git_env, merge_base, revision, report.xml, report.generic_xml)}


def stage_reports(scan, report, config, receipt):
    import sonar_coverage as coverage
    import sonar_sandbox as sandbox

    scan.mkdir(mode=0o700)
    (scan / 'coverage.xml').write_bytes(report.xml)
    (scan / SCANNER_SETTINGS_NAME).write_bytes(config)
    if 'generic_report_sha256' not in receipt:
        return None, None
    (scan / coverage.GENERIC_REPORT).write_bytes(report.generic_xml)
    hashes = {'coverage.xml': receipt['report_sha256'], coverage.GENERIC_REPORT: receipt['generic_report_sha256'],
              SCANNER_SETTINGS_NAME: receipt['identity']['properties']}
    return hashes, sandbox.scanner_inputs(scan, hashes)


def publish(opts, root, state, config):
    import core_coverage as wheel
    import sonar_checkout as checkout
    import sonar_cloud as cloud
    import sonar_coverage as coverage
    import sonar_sandbox as sandbox
    from sonar_exec import PublishError
    from sonar_state import record_baseline

    generic = bool(coverage.GENERIC_COHORTS)
    assets = None
    if generic:
        config, assets = active_configuration(opts, coverage)
    revision = checkout.resolve(cloud.github, opts.head, opts.base, opts.pr)
    identity = sandbox.coverage_identity('publisher', opts.publisher, config)
    exact_scope = wheel.measured_files(opts.checkout)[0] if generic and revision.base == opts.publisher else None
    if not opts.prepare_only:
        policy = verify_admission(opts, revision, checkout, cloud, state, identity, exact_scope=exact_scope)
    source, git_env, merge_base = checkout.checkout(root, revision)
    if (source / SCANNER_SETTINGS_NAME).exists():
        raise PublishError('The analyzed tree has its own sonar-project.properties')
    try:
        measured = wheel.measured_files(source)
    except (OSError, RecursionError, SyntaxError, ValueError) as error:
        raise PublishError(f'Could not list the measured files: {error}') from error
    print(f'Measuring coverage for {revision.head} without credentials.', flush=True)
    if generic:
        measurement = root / sandbox.MEASUREMENT_SCRATCH
        measurement.mkdir(mode=0o700)
        report = sandbox.measure_checkout(source, measurement / 'tooling', measurement / sandbox.MEASURE_STORE,
                                          measured, assets=assets, trusted_settings=config,
                                          scanner_inputs=(root / 'scan',))
    else:
        report = sandbox.measure_checkout(source, root / 'measure', root / sandbox.MEASURE_STORE, measured, assets=assets)
    required = checkout.changed_cores(source, git_env, merge_base, revision, report.metrics)
    receipt = {'identity': identity, 'head': revision.head, 'base': revision.base, 'pr': revision.number,
               'head_repository': revision.repository, 'merge_base': merge_base,
               'report_sha256': sha256(report.xml).hexdigest()}
    if generic:
        receipt.update(active_report_fields(source, git_env, merge_base, revision, report, receipt['report_sha256']))
    if opts.prepare_only:
        print(json.dumps({**receipt, 'phase': 'prepared', 'expected_measures': report.metrics}, sort_keys=True))
        return 0

    scan = root / 'scan'
    hashes, staged = stage_reports(scan, report, config, receipt)
    token = None
    try:
        with sandbox.private_store(root / sandbox.SCAN_STORE) as store:
            store.require('pull', '--quiet', sandbox.SCANNER, timeout=300)
            verify_admission(opts, revision, checkout, cloud, state, identity, policy, exact_scope=exact_scope)
            print(f'Ready to publish {revision.head} to SonarCloud.', flush=True)
            token = token_from_terminal()
            verify_admission(opts, revision, checkout, cloud, state, identity, policy, exact_scope=exact_scope)
            previous_check_id = cloud.native_check_id(revision) if revision.number else None
            since = cloud.now()
            if generic and sandbox.scanner_inputs(scan, hashes) != staged:
                raise PublishError('The prepared scanner input identities changed')
            result = sandbox.scanner(store, source, scan, scanner_properties(revision, cloud, generic=generic), token)
        outcome = cloud.confirm(revision, result, since, report.metrics, required, previous_check_id,
                                receipt.get('new_coverable'), ce_credential=token)
    finally:
        del token
    verify_admission(opts, revision, checkout, cloud, state, identity, policy, exact_scope=exact_scope)
    receipt.update(policy=policy, result=outcome, phase='published', previous_check_id=previous_check_id)
    if revision.number is None:
        record_baseline(*state, receipt)
    print(json.dumps(receipt, sort_keys=True))
    return int(outcome['gate'] != 'OK')


def run(opts, home):
    with tempfile.TemporaryDirectory(prefix='.oc-sonar-code-', dir=home) as temporary:
        config = stage_modules(Path(temporary), opts)
        import sonar_sandbox as sandbox
        from sonar_state import state_directory

        with state_directory(home) as state:
            root = Path(tempfile.mkdtemp(prefix='run-', dir=state[0]))
            try:
                return publish(opts, root, state, config)
            finally:
                if sandbox.retained_store(root) or sandbox.retained_store(root / sandbox.MEASUREMENT_SCRATCH):
                    print(f'Private Podman cleanup needs attention at {root}', file=sys.stderr)
                else:
                    shutil.rmtree(root)


def stop(signum, _frame):
    raise KeyboardInterrupt(f'Interrupted by signal {signum}')


def require_host():
    if (os.getuid() == 0 or os.environ.get('CONTAINER_ID') or not Path('/usr/bin/podman').is_file()
            or Path('/run/.containerenv').exists() or Path('/.dockerenv').exists()):
        raise ValueError('Run from a Linux host terminal as an unprivileged rootless Podman user')


def main():
    if sys.argv[0] != '-' or not sys.flags.isolated:
        raise ValueError('Launch the reviewed publisher Git object using Python isolated stdin mode')
    require_host()
    os.environ.clear()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    signal.signal(signal.SIGHUP, stop)
    signal.signal(signal.SIGTERM, stop)
    opts = parse_args(sys.argv[1:])
    home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
    trusted_checkout(opts.checkout, opts.publisher, home)
    return run(opts, home)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print('Sonar publisher interrupted.', file=sys.stderr)
        raise SystemExit(130) from None
    except (RuntimeError, ValueError) as error:
        print(f'Sonar publisher failed: {error}', file=sys.stderr)
        raise SystemExit(1) from None
    except (OSError, subprocess.SubprocessError, KeyError, TypeError) as error:
        print(f'Sonar publisher failed: {type(error).__name__}', file=sys.stderr)
        raise SystemExit(1) from None
