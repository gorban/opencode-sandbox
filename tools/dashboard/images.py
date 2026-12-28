#!/usr/bin/env python3
"""Build, record and verify the dashboard's own container images (decision 4 of the Gate 1 design).

Two images, both from `ubuntu:24.04` pinned by index digest, with apt from one dated snapshot:
`userspace` (Node is mounted, not installed; it needs libatomic1) and `browsers` (Playwright's
dependencies and browsers). `build` checks the result against the locks, records the local image ID and a
full-rootfs tree hash in `images.json` inside the validated persistent directory, and every box runs by
that ID (`--pull=never`, never a tag). `verify` mounts the image read-only under `podman unshare`, hashes
the whole mounted tree with treehash.py and compares. Nothing from an image is ever executed on the host.

Podman is reached only through a host runner supplied by the caller (box.py, which owns the one argv
builder): `host.podman(args, timeout=, stdin=, cwd=)` and `host.tree_hash(mode, mount, *extra, timeout=)`.

CLI without Podman: build-args KIND | check-record KIND FILE | lock-check
"""

import argparse
import collections
import email.utils
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import sys
import tempfile
import threading
import time

_REPO = Path(__file__).resolve().parents[2]
if str(_REPO) not in sys.path:
    sys.path.append(str(_REPO))

from tools.dashboard import toolchain  # noqa: E402
from tools.dashboard.toolchain import CheckError  # noqa: E402

KINDS = ('userspace', 'browsers')
PODMAN = '/usr/bin/podman'
NETWORK_NONE = '--network=none'
BUILD_ARG_FLAG = '--build-arg'
HostResult = collections.namedtuple('HostResult', 'status stdout stderr cleanup_targets', defaults=((),))

IMAGES_LOCK = 'images.lock'
PLAYWRIGHT_LOCK = 'playwright-image.lock'
IMAGES_JSON = 'images.json'
WHAT_IMAGE_ID = 'image id'
WHAT_TREE_HASH = 'tree hash'
LOCK_PATH = _REPO / 'tools' / 'dashboard' / IMAGES_LOCK
PLAYWRIGHT_LOCK_PATH = _REPO / 'apps' / 'dashboard' / PLAYWRIGHT_LOCK
APP_MODULES = _REPO / 'apps' / 'dashboard' / 'node_modules'
CONTAINERFILES = {kind: _REPO / 'tools' / 'dashboard' / 'images' / f'Containerfile.{kind}' for kind in KINDS}
BUILD_RECORD = 'usr/share/oc-dashboard/build-record'
DPKG_STATUS = 'var/lib/dpkg/status'
KEYRING = '/usr/share/keyrings/ubuntu-archive-keyring.gpg'
POCKETS = ('noble', 'noble-updates', 'noble-security')
MOVING_POCKETS = ('noble-updates', 'noble-security')
DATE_WINDOW_SECONDS = 2 * 24 * 3600
INSTALLED_BROWSERS = ('chromium', 'chromium-headless-shell', 'ffmpeg', 'webkit')
UNLOCKED = '0' * 64
LOCK_LIMIT = 16 * 1024
JSON_LIMIT = 4 * 1024 * 1024
CONTAINERFILE_LIMIT = 64 * 1024
CANARY_ADDRESS = '169.254.1.2'          # the address the Containerfile's own canary RUN probes (a rule of the Containerfile, checked by rule_problems); no build here starts the listener it needs

HEX64 = re.compile(r'[0-9a-f]{64}')
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
SNAPSHOT = re.compile(r'[0-9]{8}T[0-9]{6}Z')
VERSION = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+')


class ImageMissing(CheckError):
    """The local image record is absent or does not match the lock: build (or rebuild) it."""


def build_command(kind):
    return f'/usr/bin/python3 -I -B tools/dashboard/box.py image build {kind}'


def tag_for(kind):
    return f'localhost/oc-dashboard-{kind}:local'


# ---------------------------------------------------------------------------------------------
# Strict readers for the lock files and the local record

def _unique_pairs(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise CheckError('Duplicate key in a JSON document')
    return value


def _reject_constant(name):
    raise CheckError(f'Unexpected JSON constant {name}')


def load_json(data, what):
    try:
        return json.loads(data.decode('utf-8'), object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)
    except ValueError as exc:                        # (UnicodeDecodeError and json.JSONDecodeError are ValueErrors)
        raise CheckError(f'{what} is not valid JSON: {exc}') from exc


def _keys(value, names, what):
    if not isinstance(value, dict) or set(value) != set(names):
        raise CheckError(f'{what} must be an object with exactly the keys {sorted(names)}')
    return value


def _text(value, pattern, what):
    if type(value) is not str or not pattern.fullmatch(value):
        raise CheckError(f'{what} is malformed')
    return value


def _inrelease(value, what):
    _keys(value, POCKETS, what)
    return {pocket: _text(value[pocket], HEX64, f'{what}.{pocket}') for pocket in POCKETS}


def parse_images_lock(data):
    lock = load_json(data, IMAGES_LOCK)
    _keys(lock, ('schema', 'base', 'userspace'), IMAGES_LOCK)
    if lock['schema'] != 1 or type(lock['schema']) is not int:
        raise CheckError('images.lock has an unknown schema')
    base = _keys(lock['base'], ('image', 'index_digest'), 'images.lock base')
    if base['image'] != 'docker.io/library/ubuntu':
        raise CheckError('images.lock base image must be docker.io/library/ubuntu')
    _text(base['index_digest'], DIGEST, 'images.lock base index_digest')
    userspace = _keys(lock['userspace'], ('snapshot', 'package_set_sha256', 'inrelease'), 'images.lock userspace')
    _text(userspace['snapshot'], SNAPSHOT, 'images.lock snapshot')
    _text(userspace['package_set_sha256'], HEX64, 'images.lock package_set_sha256')
    _inrelease(userspace['inrelease'], 'images.lock inrelease')
    return lock


def read_images_lock(path=None):
    return parse_images_lock(toolchain.config_bytes(Path(path) if path else LOCK_PATH, LOCK_LIMIT))


def read_playwright_lock(data):
    """The data lock of the browsers image (PR 2 writes it; no image ID, only reproducible content)."""
    lock = load_json(data, PLAYWRIGHT_LOCK)
    _keys(lock, ('schema', 'snapshot', 'inrelease', 'playwright_version', 'package_set_sha256',
                 'browser_tree_sha256', 'note'), PLAYWRIGHT_LOCK)
    if lock['schema'] != 1 or type(lock['schema']) is not int:
        raise CheckError('playwright-image.lock has an unknown schema')
    _text(lock['snapshot'], SNAPSHOT, 'playwright-image.lock snapshot')
    _inrelease(lock['inrelease'], 'playwright-image.lock inrelease')
    _text(lock['playwright_version'], VERSION, 'playwright-image.lock playwright_version')
    _text(lock['package_set_sha256'], HEX64, 'playwright-image.lock package_set_sha256')
    _text(lock['browser_tree_sha256'], HEX64, 'playwright-image.lock browser_tree_sha256')
    if type(lock['note']) is not str or len(lock['note']) > 500:
        raise CheckError('playwright-image.lock note is malformed')
    return lock


def read_playwright_lock_file(path=None):
    target = Path(path) if path else PLAYWRIGHT_LOCK_PATH
    if not os.path.lexists(target):
        raise CheckError(f'No {target.name}: browsers are not locked yet')
    return read_playwright_lock(toolchain.config_bytes(target, LOCK_LIMIT))


def lock_values(kind, lock=None, playwright_lock=None):
    """The apt and package-set values an image of `kind` must show, from the right lock."""
    if kind == 'userspace':
        return dict((lock or read_images_lock())['userspace'])
    values = playwright_lock or read_playwright_lock_file()
    return {key: values[key] for key in ('snapshot', 'package_set_sha256', 'inrelease')}


def base_reference(lock=None):
    base = (lock or read_images_lock())['base']
    return f"{base['image']}@{base['index_digest']}"


def build_args(kind, lock=None, playwright_lock=None):
    """`--build-arg` words for `docker build` / `podman build`, every value from the lock."""
    values = lock_values(kind, lock, playwright_lock)
    pairs = [('SNAPSHOT', values['snapshot']),
             ('INRELEASE_NOBLE', values['inrelease']['noble']),
             ('INRELEASE_NOBLE_UPDATES', values['inrelease']['noble-updates']),
             ('INRELEASE_NOBLE_SECURITY', values['inrelease']['noble-security']),
             ('PACKAGE_SET_SHA256', 'unlocked' if values['package_set_sha256'] == UNLOCKED else values['package_set_sha256'])]
    if kind == 'browsers':
        pairs.append(('PLAYWRIGHT_VERSION', (playwright_lock or read_playwright_lock_file())['playwright_version']))
    words = []
    for key, value in pairs:
        words += [BUILD_ARG_FLAG, f'{key}={value}']
    return words


# ---------------------------------------------------------------------------------------------
# The Containerfile rules

def instructions(text):
    """Split a Containerfile into (keyword, whole instruction text); heredoc bodies stay with their RUN."""
    result, lines, index = [], text.split('\n'), 0
    while index < len(lines):
        line = lines[index]
        index += 1
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        whole = line
        while whole.endswith('\\') and index < len(lines):
            whole = whole[:-1] + ' ' + lines[index].strip()
            index += 1
        for word in re.findall(r"<<-?['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", whole):
            body = []
            while index < len(lines) and lines[index].strip() != word:
                body.append(lines[index])
                index += 1
            index += 1
            whole += '\n' + '\n'.join(body)
        result.append((whole.split(None, 1)[0].upper(), whole))
    return result


APT_SOURCE_BLOCK = """printf '%s\\n' \\
    'Types: deb' \\
    "URIs: https://snapshot.ubuntu.com/ubuntu/${SNAPSHOT}/" \\
    'Suites: noble noble-updates noble-security' \\
    'Components: main universe' \\
    'Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg' \\
    > /etc/apt/sources.list.d/snapshot.sources"""
APT_PATHS = ['/etc/apt/sources.list', '/etc/apt/sources.list.d/*', '/etc/apt/sources.list.d/snapshot.sources']
ALLOWED_APT_GET = frozenset({
    'apt-get -o Acquire::https::Verify-Peer=false -o Acquire::Languages=none update',
    'apt-get -o Acquire::https::Verify-Peer=false install -y --no-install-recommends ca-certificates',
    'apt-get install -y --no-install-recommends libatomic1',
    'apt-get clean',
})
ALLOWED_ENV = {
    'userspace': 'ENV DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8',
    'browsers': 'ENV DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 PLAYWRIGHT_BROWSERS_PATH=/ms-playwright',
}
ALLOWED_KEYWORDS = {'userspace': frozenset({'FROM', 'ARG', 'ENV', 'RUN', 'LABEL'}),
                    'browsers': frozenset({'FROM', 'ARG', 'ENV', 'RUN', 'LABEL', 'COPY'})}
ALLOWED_COPY = ('COPY node /node', 'COPY pw /pw')
INSTALLER_MOUNT = '--mount=type=bind,from=src,source=/,target=/ctx,ro'
FORBIDDEN_WORDS = (
    'trusted', 'allow-insecure', 'allowinsecure', 'allow-weak', 'allowweak', 'allow-downgrade', 'allowdowngrade',
    '--allow-', 'allowunauth', 'unauthenticated', 'check-valid', 'check-date', 'apt-key', 'http://', 'curl', 'wget',
    'verify-host', 'allowtls', 'pin-priority', 'apt_config', 'dir::', 'apt.conf', 'preferences', 'trusted.gpg',
    'ld_preload', '--insecure', 'add-apt-repository', 'aptitude', 'dpkg -i', 'dpkg --install', 'debconf-set',
)
PARSER_DIRECTIVE = re.compile(r'^\s*#\s*(syntax|escape|check)\s*=', re.IGNORECASE | re.MULTILINE)
DIGEST_REFERENCE = re.compile(r'\S+@sha256:[0-9a-f]{64}')
# sha256 of the exact bytes of each Containerfile: the rules below explain a refusal, this pin is the backstop
# that makes any edit (a changed check body, a reordered step, a new option) a reviewed change to this table.
CONTAINERFILE_SHA256 = {'userspace': 'a6f39e29a28601bc34dedcf5b517e6a57e85787e8dc1173d37c38a98ffb25823',
                        'browsers': 'afa251d32f9bb1f5d1736f0f10a70611252e4db329b3307c3bdde842f75c23a7'}


def code_lines(text):
    return [line for line in text.split('\n') if not line.lstrip().startswith('#')]


def _from_problems(kind, steps, code, lock, problems):
    expected = base_reference(lock)
    froms = [whole.split()[1:] for keyword, whole in steps if keyword == 'FROM']
    allowed = [[expected]] + ([['scratch', 'AS', 'src']] if kind == 'browsers' else [])
    if sorted(map(tuple, froms)) != sorted(map(tuple, allowed)):
        problems.append(f'FROM lines must be exactly {allowed} (base by digest, never a tag); found {froms}')
    stages = {whole.split()[3] for keyword, whole in steps if keyword == 'FROM' and len(whole.split()) == 4}
    for source in re.findall(r'(?:--mount=[^\s]*?\bfrom=|--from=)([^\s,]+)', code):
        if source not in stages and not DIGEST_REFERENCE.fullmatch(source):
            problems.append(f'from={source} is neither a stage of this file nor a digest-pinned image')


def _run_flag_problem(kind, whole):
    flags = re.findall(r'^RUN\s+((?:--\S+\s+)*)', whole)
    flags = flags[0].split() if flags else []
    if flags and not (kind == 'browsers' and flags == [INSTALLER_MOUNT] and 'install --with-deps' in whole):
        return f'RUN flags are not allowed here: {flags}'
    return None


def _step_text_problems(kind, keyword, whole, problems):
    if keyword not in ALLOWED_KEYWORDS[kind]:
        problems.append(f'{keyword} is not allowed')
    if keyword == 'COPY' and whole.strip() not in ALLOWED_COPY:
        problems.append(f'COPY is limited to {ALLOWED_COPY}: {whole.strip()!r}')
    if keyword == 'ENV' and whole.strip() != ALLOWED_ENV[kind]:
        problems.append(f'ENV must be exactly {ALLOWED_ENV[kind]!r}')
    if keyword == 'LABEL' and whole.strip() != f'LABEL oc-dashboard-image={kind}':
        problems.append(f'LABEL must be exactly oc-dashboard-image={kind}')


def _step_problems(kind, steps, problems):
    for keyword, whole in steps:
        _step_text_problems(kind, keyword, whole, problems)
        if keyword == 'RUN':
            problem = _run_flag_problem(kind, whole)
            if problem:
                problems.append(problem)


def _apt_problems(code, lines, problems):
    if sorted(re.findall(r'/etc/apt[^\s\'"]*', code)) != sorted(APT_PATHS):
        problems.append(f'only these apt paths may appear, once each: {APT_PATHS}')
    if code.count(APT_SOURCE_BLOCK) != 1:
        problems.append('the apt source must be written by the one fixed printf block (five lines, snapshot URI, base keyring)')
    if code.count('Verify-Peer') != 2 or code.count('-o Acquire::https::Verify-Peer=false ') != 2 or code.count('Acquire::') != 3:
        problems.append('the options of apt-get are closed: two Verify-Peer=false (first update and ca-certificates install) '
                        'and Acquire::Languages=none')
    for line in lines:
        match = re.search(r'\bapt-get\b.*$', line)
        if match and match.group(0).strip() not in ALLOWED_APT_GET:
            problems.append(f'apt-get is limited to {sorted(ALLOWED_APT_GET)}: {match.group(0).strip()!r}')
    for match in re.finditer(r'(?<![\w/.-])(apt|dpkg)\s+\S+', code):
        if match.group(0) not in ('dpkg --verify',):
            problems.append(f'{match.group(0)!r} is not allowed')


def _apt_run_problems(runs, cert, problems):
    """The one RUN that installs ca-certificates: update, the three InRelease checks, install, the Date window, and the canary RUN before it."""
    step = runs[cert[0]]
    update = step.find('apt-get -o Acquire::https::Verify-Peer=false -o Acquire::Languages=none update')
    install = step.find('apt-get -o Acquire::https::Verify-Peer=false install')
    checks = [step.find(f'check {pocket} "$') for pocket in POCKETS]
    if min(checks + [update, install]) < 0:
        problems.append('the apt RUN must update, check all three InRelease hashes and then install')
    elif update >= min(checks) or max(checks) >= install:
        problems.append('the three InRelease checks must come after the first update and before the first install')
    if 'Date:' not in step or '172800' not in step:
        problems.append('the apt RUN does not check the Date of the moving pockets against the two-day window')
    canary = [position for position, whole in enumerate(runs) if CANARY_ADDRESS in whole]
    if len(canary) != 1 or canary[0] >= cert[0]:
        problems.append(f'a RUN with the {CANARY_ADDRESS} canary must come before the apt RUN')


def _verify_peer_problems(runs, problems):
    cert = [position for position, whole in enumerate(runs) if re.search(r'install\b.*\bca-certificates', whole, re.S)]
    peer_runs = [position for position, whole in enumerate(runs) if 'Verify-Peer' in whole]
    if len(cert) != 1 or peer_runs != cert:
        problems.append('Verify-Peer=false may appear only in the one RUN that installs ca-certificates')
    if cert:
        _apt_run_problems(runs, cert, problems)


def _error_exit_problems(lines, steps, problems):
    for position, line in enumerate(lines):
        if '>&2' in line:
            following = next((later.strip() for later in lines[position + 1:] if later.strip()), '')
            if following != 'exit 1':
                problems.append(f'a check that reports an error must stop the build with `exit 1` right after: {line.strip()[:60]!r}')
    for keyword, whole in steps:
        if keyword == 'RUN' and '<<' in whole and 'set -euo pipefail' not in whole.split('\n')[:4]:
            problems.append('a RUN script must start with set -euo pipefail')


def _arg_problems(kind, steps, problems):
    names = ('SNAPSHOT', 'INRELEASE_NOBLE', 'INRELEASE_NOBLE_UPDATES', 'INRELEASE_NOBLE_SECURITY',
             'PACKAGE_SET_SHA256', 'NETWORK_CANARY', 'CANARY_PORT', 'CANARY_NONCE') + (('PLAYWRIGHT_VERSION',) if kind == 'browsers' else ())
    for name in names:
        if not any(keyword == 'ARG' and whole.split('=')[0].split()[1] == name for keyword, whole in steps):
            problems.append(f'missing ARG {name}')


def _browsers_problems(runs, code, problems):
    installs = [whole for whole in runs if 'install --with-deps' in whole]
    if len(installs) != 1 or INSTALLER_MOUNT not in installs[0]:
        problems.append('Playwright must be installed by one RUN that bind-mounts only the src stage read-only')
    if 'playwright_version=' not in code:
        problems.append('the build record does not name the Playwright version')


def rule_problems(kind, text, lock=None):
    """Every rule the Containerfile must satisfy by itself; the list is empty when it does."""
    problems = []
    lines = code_lines(text)
    code = '\n'.join(lines)
    steps = instructions(text)
    if PARSER_DIRECTIVE.search(text):
        problems.append('a parser directive (syntax, escape or check) is not allowed: it can pull a frontend image by tag')
    _from_problems(kind, steps, code, lock, problems)
    lowered = code.lower()
    for word in FORBIDDEN_WORDS:
        if word in lowered:
            problems.append(f'forbidden text {word!r}')
    _step_problems(kind, steps, problems)
    if kind == 'browsers' and [w.strip() for k, w in steps if k == 'COPY'] != list(ALLOWED_COPY):
        problems.append('the src stage must contain exactly the two COPY lines')
    runs = [whole for keyword, whole in steps if keyword == 'RUN']
    _apt_problems(code, lines, problems)
    _verify_peer_problems(runs, problems)
    _error_exit_problems(lines, steps, problems)
    if code.count('if [ "$NETWORK_CANARY" = required ]; then') != 1 or '/proc/net/route' not in code or '127.0.0.1' not in code:
        problems.append('the canary must run when NETWORK_CANARY=required and probe 169.254.1.2, the gateway and 127.0.0.1')
    _arg_problems(kind, steps, problems)
    if 'libatomic1' not in code:
        problems.append('the image must install libatomic1 (Node 26 needs libatomic.so.1)')
    if kind == 'browsers':
        _browsers_problems(runs, code, problems)
    for needle in ('/usr/share/oc-dashboard/build-record', 'package_set_sha256=', 'dpkg --verify', '/usr/share/oc-dashboard/unowned'):
        if needle not in code:
            problems.append(f'the build record step is missing {needle!r}')
    return problems


def containerfile_problems(kind, text, lock=None):
    """The rules above plus the byte pin of the committed file."""
    problems = rule_problems(kind, text, lock)
    if hashlib.sha256(text.encode('utf-8')).hexdigest() != CONTAINERFILE_SHA256[kind]:
        problems.append(f'the file differs from the reviewed bytes pinned in images.py (CONTAINERFILE_SHA256[{kind!r}])')
    return problems


def read_containerfile(kind, lock=None):
    path = CONTAINERFILES[kind]
    data = toolchain.config_bytes(path, CONTAINERFILE_LIMIT)
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise CheckError(f'{path.name} is not UTF-8') from exc
    problems = containerfile_problems(kind, text, lock)
    if problems:
        raise CheckError(f'{path.name} breaks its rules: ' + '; '.join(problems))
    return data


# ---------------------------------------------------------------------------------------------
# The build record inside an image and the package set

RECORD_KEYS = ('snapshot', 'inrelease.noble', 'date.noble', 'inrelease.noble-updates', 'date.noble-updates',
               'inrelease.noble-security', 'date.noble-security', 'package_set_sha256', 'package_count')


def parse_build_record(kind, text):
    wanted = RECORD_KEYS + (('playwright_version',) if kind == 'browsers' else ())
    pairs = []
    for line in text.split('\n'):
        if line:
            key, separator, value = line.partition('=')
            if not separator:
                raise CheckError(f'Malformed build record line {ascii(line[:80])}')
            pairs.append((key, value))
    record = dict(pairs)
    if len(record) != len(pairs) or set(record) != set(wanted):
        raise CheckError(f'The build record must have exactly the keys {sorted(wanted)}')
    return record


def check_snapshot_cutoff(snapshot, review_day):
    """The cooldown rule for apt: the snapshot is at or before 00:00Z of the review day minus 7 days."""
    from datetime import datetime, timedelta, timezone
    try:
        day = datetime.strptime(review_day, '%Y-%m-%d').replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise CheckError(f'Bad review day {ascii(review_day)}; expected YYYY-MM-DD') from exc
    before = day - timedelta(days=7)
    if snapshot_seconds(snapshot) > before.timestamp():
        raise CheckError(f'Snapshot {snapshot} is later than {before:%Y%m%dT%H%M%SZ}, the cutoff for review day '
                         f'{review_day} (7-day cooldown)')


def date_seconds(value):
    try:
        moment = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError) as exc:
        raise CheckError(f'Unparseable InRelease Date {ascii(value)}') from exc
    if moment.tzinfo is None:
        raise CheckError(f'InRelease Date has no time zone: {ascii(value)}')
    return moment.timestamp()


def snapshot_seconds(snapshot):
    from datetime import datetime, timezone
    return datetime.strptime(snapshot, '%Y%m%dT%H%M%SZ').replace(tzinfo=timezone.utc).timestamp()


def check_build_record(kind, text, values, playwright_version=None, *, initialize=False):
    """Compare the record an image's own build wrote with the lock; returns the parsed record."""
    record = parse_build_record(kind, text)
    problems = []
    if record['snapshot'] != values['snapshot']:
        problems.append('snapshot differs from the lock')
    for pocket in POCKETS:
        _text(record[f'inrelease.{pocket}'], HEX64, f'build record inrelease.{pocket}')
        if record[f'inrelease.{pocket}'] != values['inrelease'][pocket]:
            problems.append(f'the InRelease hash of {pocket} differs from the lock')
    limit = snapshot_seconds(values['snapshot'])
    for pocket in MOVING_POCKETS:
        seen = date_seconds(record[f'date.{pocket}'])
        if seen > limit or seen < limit - DATE_WINDOW_SECONDS:
            problems.append(f'the Date of {pocket} lies outside the two days before the snapshot')
    _text(record['package_set_sha256'], HEX64, 'build record package_set_sha256')
    if not (initialize and values['package_set_sha256'] == UNLOCKED) and record['package_set_sha256'] != values['package_set_sha256']:
        problems.append('the package-set hash differs from the lock')
    if not record['package_count'].isdigit():
        problems.append('package_count is not a number')
    if kind == 'browsers' and playwright_version is not None and record['playwright_version'] != playwright_version:
        problems.append('the Playwright version differs from the lock')
    if problems:
        raise CheckError('The image does not match its lock: ' + '; '.join(problems))
    return record


def package_set_hash(status_bytes):
    """sha256 of `dpkg-query -W -f='${Package} ${Version} ${Architecture}\\n' | LC_ALL=C sort`, from the status file."""
    lines = []
    for paragraph in status_bytes.decode('utf-8').split('\n\n'):
        fields = {}
        for line in paragraph.split('\n'):
            if line and not line[0].isspace() and ':' in line:
                name, _, value = line.partition(':')
                fields.setdefault(name, value.strip())
        if 'Package' not in fields:
            continue
        if fields.get('Status', '').endswith('not-installed'):
            continue
        lines.append(f"{fields['Package']} {fields.get('Version', '')} {fields.get('Architecture', '')}".encode())
    digest = hashlib.sha256()
    for line in sorted(lines):
        digest.update(line + b'\n')
    return digest.hexdigest()


def expected_browser_dirs(browsers_json):
    """Directory names under /ms-playwright that the locked browsers.json requires."""
    document = load_json(browsers_json, 'browsers.json')
    entries = document.get('browsers') if isinstance(document, dict) else None
    if not isinstance(entries, list):
        raise CheckError('browsers.json has no browsers list')
    names = {}
    for entry in entries:
        if isinstance(entry, dict) and isinstance(entry.get('name'), str):
            names[entry['name']] = entry.get('revision')
    wanted = set()
    for name in INSTALLED_BROWSERS:
        revision = names.get(name)
        if type(revision) is not str or not revision.isdigit():
            raise CheckError(f'browsers.json has no revision for {name}')
        wanted.add(f"{name.replace('-', '_')}-{revision}")
    return wanted


def browser_dirs(lines):
    found = set()
    for line in lines:
        path, _ = json.loads(line)[:2]
        parts = path.split('/')
        if len(parts) == 2 and parts[0] == 'ms-playwright' and not parts[1].startswith('.'):
            found.add(parts[1])
    return found


def check_browser_dirs(lines, browsers_json):
    wanted, found = expected_browser_dirs(browsers_json), browser_dirs(lines)
    if wanted != found:
        raise CheckError('The browsers under /ms-playwright do not equal the locked browsers.json revisions '
                         f'(missing {sorted(wanted - found)}, unexpected {sorted(found - wanted)}); rebuild the image')


# ---------------------------------------------------------------------------------------------
# images.json (local, self-attested) and its entry listings

RECORD_FIELDS = ('id', 'tree_hash', 'config_sha256', 'snapshot', 'package_set_sha256', 'inrelease')
BROWSER_FIELDS = ('browser_tree_sha256', 'playwright_version')


def images_json_path(directory):
    return Path(directory) / IMAGES_JSON


def read_images_json(directory):
    try:
        data = toolchain.config_bytes(images_json_path(directory), JSON_LIMIT)
    except CheckError as exc:
        raise ImageMissing(f'No images.json ({exc}). Run: {build_command("userspace")}') from exc
    document = load_json(data, IMAGES_JSON)
    _keys(document, ('schema', 'images'), IMAGES_JSON)
    if type(document['schema']) is not int or document['schema'] != 1 or not isinstance(document['images'], dict) \
            or set(document['images']) - set(KINDS):
        raise CheckError('images.json has an unexpected shape')
    for kind, record in document['images'].items():
        fields = RECORD_FIELDS + (BROWSER_FIELDS if kind == 'browsers' else ())
        _keys(record, fields, f'images.json {kind}')
        _text(record['id'], HEX64, 'images.json id')
        _text(record['tree_hash'], HEX64, 'images.json tree_hash')
        _text(record['config_sha256'], HEX64, 'images.json config_sha256')
        _text(record['snapshot'], SNAPSHOT, 'images.json snapshot')
        _text(record['package_set_sha256'], HEX64, 'images.json package_set_sha256')
        _inrelease(record['inrelease'], 'images.json inrelease')
        if kind == 'browsers':
            _text(record['browser_tree_sha256'], HEX64, 'images.json browser_tree_sha256')
            _text(record['playwright_version'], VERSION, 'images.json playwright_version')
    return document


def local_record(kind, directory=None, lock=None, playwright_lock=None):
    """The recorded image for `kind`, which must still equal the lock. No Podman is touched."""
    if kind not in KINDS:
        raise CheckError(f'Unknown image kind {ascii(kind)}')
    hint = f'Run: {build_command(kind)}'
    if directory is None:
        try:
            directory = toolchain.persistent_dir()
        except CheckError as exc:
            raise ImageMissing(f'{exc}; then {hint}') from exc
    document = read_images_json(directory)
    record = document['images'].get(kind)
    if record is None:
        raise ImageMissing(f'images.json has no {kind} image. {hint}')
    try:
        values = lock_values(kind, lock, playwright_lock)
    except CheckError as exc:
        raise ImageMissing(f'{exc}. {hint}') from exc
    differences = [name for name in ('snapshot', 'package_set_sha256', 'inrelease') if record[name] != values[name]]
    if kind == 'browsers':
        plock = playwright_lock or read_playwright_lock_file()
        if record['browser_tree_sha256'] != plock['browser_tree_sha256']:
            differences.append('browser_tree_sha256')
        if record['playwright_version'] != plock['playwright_version']:
            differences.append('playwright_version')
    if differences:
        raise ImageMissing(f'images.json {kind} does not match the lock ({", ".join(differences)}). {hint}')
    return record


def image_id(kind, **options):
    return local_record(kind, **options)['id']


def _lock_file(directory):
    fd = os.open(Path(directory) / 'images.json.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def write_record(directory, kind, record, entry_lines):
    """Add or replace one image's record (atomic, under a file lock) and keep its entry listing beside it."""
    directory = Path(directory)
    fd = _lock_file(directory)
    try:
        try:
            document = read_images_json(directory)
        except ImageMissing:
            document = {'schema': 1, 'images': {}}
        listings = directory / 'images'
        listings.mkdir(mode=0o700, exist_ok=True)
        compressed = gzip.compress(('\n'.join(entry_lines) + '\n').encode('ascii'), mtime=0)
        toolchain.write_atomic(listings / f"{record['id']}.entries.gz", compressed)
        previous = document['images'].get(kind)
        document['images'][kind] = record
        toolchain.write_atomic(images_json_path(directory),
                               (json.dumps(document, sort_keys=True, indent=1) + '\n').encode())
        if previous and previous['id'] != record['id']:
            (listings / f"{previous['id']}.entries.gz").unlink(missing_ok=True)
    finally:
        os.close(fd)


def read_entries(directory, image_id_value):
    try:
        data = toolchain.config_bytes(Path(directory) / 'images' / f'{image_id_value}.entries.gz', JSON_LIMIT * 8)
        return gzip.decompress(data).decode('ascii').split('\n')[:-1]
    except (CheckError, OSError, EOFError, UnicodeDecodeError):
        return None


def entry_difference(recorded, observed, limit=10):
    """Name the paths that differ between two canonical entry listings."""
    old = {json.loads(line)[0]: line for line in recorded}
    new = {json.loads(line)[0]: line for line in observed}
    names = ([f'+{path}' for path in sorted(new.keys() - old.keys())] + [f'-{path}' for path in sorted(old.keys() - new.keys())] +
             [f'~{path}' for path in sorted(old.keys() & new.keys()) if old[path] != new[path]])
    shown = ', '.join(ascii(name) for name in names[:limit])
    return shown + (f' and {len(names) - limit} more' if len(names) > limit else '')


# ---------------------------------------------------------------------------------------------
# Talking to Podman through the host runner

def host_ok(result, what):
    if result.status != 0:
        tail = (result.stderr or b'')[-1500:].decode('utf-8', 'replace')
        tail = ascii(tail) if tail else ''
        raise CheckError(f'{what} failed (status {result.status}) {tail}'.strip())
    return result.stdout


def single_line(output, what):
    text = output.decode('utf-8', 'replace').strip()
    if not text or '\n' in text or any(ord(ch) < 32 for ch in text):
        raise CheckError(f'{what} did not print exactly one line')
    return text


def inspect_id(host, reference):
    result = host.podman(['image', 'inspect', '--format', '{{.Id}}', reference], timeout=60)
    if result.status != 0:
        return None
    return _text(single_line(result.stdout, 'podman image inspect').removeprefix('sha256:'), HEX64, WHAT_IMAGE_ID)


def mount_image(host, image_id_value):
    _text(image_id_value, HEX64, WHAT_IMAGE_ID)
    output = host_ok(host.podman(['unshare', PODMAN, 'image', 'mount', image_id_value], timeout=180), 'podman image mount')
    path = single_line(output, 'podman image mount')
    if not path.startswith('/'):
        raise CheckError('podman image mount printed a relative path')
    return path


def unmount_image(host, image_id_value):
    host.podman(['unshare', PODMAN, 'image', 'unmount', image_id_value], timeout=120)


def hash_mounted(host, mount, *, under=None):
    mode = f'--under {under}' if under else ''
    output = host_ok(host.tree_hash(mode, mount, timeout=1800), WHAT_TREE_HASH)
    return _text(single_line(output, WHAT_TREE_HASH), HEX64, WHAT_TREE_HASH)


def entries_mounted(host, mount):
    output = host_ok(host.tree_hash('--entries', mount, timeout=1800), 'tree listing')
    lines = output.decode('ascii').split('\n')
    if not lines or lines[-1] != '':
        raise CheckError('The tree listing is truncated')
    return lines[:-1]


def cat_mounted(host, mount, relative):
    return host_ok(host.tree_hash('--cat', mount, relative, timeout=300), f'reading {relative}')


def config_hash(host, image_id_value):
    """sha256 of the canonical JSON of the image config (Env, Entrypoint, Cmd, User, WorkingDir, Volumes, Labels)."""
    _text(image_id_value, HEX64, WHAT_IMAGE_ID)
    output = host_ok(host.podman(['image', 'inspect', '--format', '{{json .Config}}', image_id_value], timeout=60),
                     'podman image inspect of the config')
    config = load_json(output, 'the image config')
    if not isinstance(config, dict):
        raise CheckError('The image config is not an object')
    return hashlib.sha256(json.dumps(config, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def digest_of(lines):
    return hashlib.sha256(('\n'.join(lines) + '\n').encode('ascii')).hexdigest()


# ---------------------------------------------------------------------------------------------
# verify

def verify(kind, *, host, directory=None, lock=None, playwright_lock=None):
    """Mount the recorded image read-only and hash the whole tree against images.json."""
    record = local_record(kind, directory, lock, playwright_lock)
    tagged = inspect_id(host, tag_for(kind))
    if tagged is not None and tagged != record['id']:
        raise CheckError(f'The tag {tag_for(kind)} names {tagged[:12]}, not the recorded image {record["id"][:12]}; '
                         f'boxes run by ID only. Rebuild with: {build_command(kind)}')
    if config_hash(host, record['id']) != record['config_sha256']:
        raise CheckError(f'The {kind} image config (entrypoint, environment, user, working directory, labels) '
                         f'does not match images.json. Rebuild with: {build_command(kind)}')
    mount = mount_image(host, record['id'])
    try:
        observed = hash_mounted(host, mount)
        if observed != record['tree_hash']:
            detail = ''
            listing = read_entries(directory or toolchain.persistent_dir(), record['id'])
            if listing is not None:
                detail = ': ' + entry_difference(listing, entries_mounted(host, mount))
            raise CheckError(f'The {kind} image tree does not match images.json{detail}. '
                             f'Rebuild with: {build_command(kind)}')
    finally:
        unmount_image(host, record['id'])
    return record


# ---------------------------------------------------------------------------------------------
# build

def build_argv(kind, *, containerfile, context, tag, lock=None, playwright_lock=None, iidfile=None,
               network=NETWORK_NONE, proxy_args=(), canary_args=()):
    """The `podman build` arguments (without the podman path). Defaults to `--network=none`; when launched by
    `box.py image build`, `network` is `--network=ns:<recorded-build-shim>` and `proxy_args` points only at the
    shim's loopback port inside that `--network=none` namespace."""
    # `--layers=false`: no intermediate image per instruction. Podman's default keeps one, and a build that fails midway (the canary, a lock
    # mismatch) leaves them all with no image to remove them through. The tree and the config the checks compare are those of a layered build; the
    # image ID differs (nothing pins one: images.lock holds none, images.json records the ID of the build it came from).
    return ['build', '--pull=never', '--no-cache', '--layers=false', network, '--no-hosts', '--http-proxy=false',
            *(['--iidfile', str(iidfile)] if iidfile else []),
            '--label', f'oc-dashboard-image={kind}', '--tag', tag, '--file', str(containerfile),
            *build_args(kind, lock, playwright_lock), *proxy_args, *canary_args, str(context)]


# ---------------------------------------------------------------------------------------------
# The canary: a listener on the host that the build box must not be able to reach

CANARY_LISTENER = r"""
import os, socket, sys, time
directory, port, nonce, address, limit = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], float(sys.argv[5])

def say(name, text, mode='w'):
    with open(os.path.join(directory, name), mode) as stream:
        stream.write(text)

def fail(text):
    say('error', text)
    raise SystemExit(1)

if address == 'auto':
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(('192.0.2.1', 9))
        address = probe.getsockname()[0]
    except OSError as exc:
        fail('cannot find the host address: ' + str(exc))
    finally:
        probe.close()
servers = []
for host in sorted({'127.0.0.1', address}):
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind((host, port))
        server.listen(8)
    except OSError as exc:
        fail('cannot listen on ' + host + ':' + str(port) + ': ' + str(exc))
    server.settimeout(0.1)
    servers.append(server)
say('ready', address)

def serve(server):
    # Take one connection that is waiting; record it and send the nonce. False when none is waiting. A failure to record it is not caught: the listener exits non-zero.
    try:
        connection, peer = server.accept()
    except OSError:
        return False
    say('hits', server.getsockname()[0] + ' <- ' + peer[0] + '\n', 'a')
    try:
        connection.sendall(nonce.encode() + b'\n')
    except OSError:
        pass
    connection.close()
    return True

end = time.monotonic() + limit
while time.monotonic() < end and not os.path.exists(os.path.join(directory, 'stop')):
    for server in servers:
        serve(server)
# told to stop (or out of time): a connection already queued on a socket is still a connection to the host. One last non-blocking pass over every socket, bounded.
for server in servers:
    server.settimeout(0)
    for _ in range(1000):
        if not serve(server):
            break
"""


class ListenerRun:
    """What one attempt to start the listener did: its thread, the answer of the host runner and the exception it raised. Each attempt has its own
    (the thread's closure holds it), so a slow thread of an earlier attempt can never write into the next attempt's outcome."""

    def __init__(self):
        self.thread = self.result = self.failure = None
        self.started = time.monotonic()
        self.alive_at_stop = None          # set by finish(): was the listener still running when it was told to stop?
        self.alive_after_join = None       # set by finish(), right after the join: still running JOIN_WAIT after the stop? (lost() reads this, never the thread again)


class CanaryListener:
    """A listener that sends a random nonce to whoever connects, on the host's loopback and on its own address.

    The build box must not reach it through the host-mapped address, the gateway or 127.0.0.1. Runs as
    `podman unshare /usr/bin/python3 -I -B -c CANARY_LISTENER <words>` through the host runner's
    `canary_listener(code, words, timeout=)` method (the host network namespace is unchanged by `unshare`; the
    runner must refuse any code but CANARY_LISTENER). box.py's run canary may reuse it:
    `with images.CanaryListener(host, dir) as c:` then `c.port`, `c.nonce`, `c.hits()`.

    Kept for the egress relay's canary (docs/prds/prd_l1.md; no build starts it now: a build has no network, so there is nothing for it to test). The listener's
    life is part of what such a check proves. With no listener the canary passes on refusals and timeouts, and the host-side log records nothing: a check that
    ran while the listener was gone proved nothing. So `require_running(seconds)` (asked before each step) and `lost()` (asked after the last) say whether the
    listener was running the whole time, and a caller must fail closed when it was not: the listener's runner raised or returned non-zero after `ready` or after
    the stop, the process exited, it was still running JOIN_WAIT after the stop, or its `limit` ran out. `limit` must cover every step.
    """

    START_WAIT = 20          # seconds to wait for `ready`
    JOIN_WAIT = 30           # seconds to wait for the thread after `stop`

    def __init__(self, host, parent, *, address='auto', limit=1500):
        self.host, self.parent, self.address, self.limit = host, Path(parent), address, limit
        self.directory = self.port = self.nonce = None
        self.attempt = None
        self.stopped = False

    @property
    def thread(self):
        return self.attempt.thread if self.attempt else None

    @property
    def result(self):
        return self.attempt.result if self.attempt else None

    @property
    def failure(self):
        return self.attempt.failure if self.attempt else None

    def _launch(self):
        self.port = 20000 + secrets.randbelow(40000)
        self.nonce = secrets.token_hex(16)
        self.stopped = False
        attempt = self.attempt = ListenerRun()
        self.directory = Path(tempfile.mkdtemp(prefix='canary-', dir=self.parent))
        words = [str(self.directory), str(self.port), self.nonce, self.address, str(self.limit)]
        launch = getattr(self.host, 'canary_listener', None)
        if launch is None:
            raise CheckError('The host runner has no canary_listener method; box.py must provide it (see images.md)')

        def run():
            try:
                attempt.result = launch(CANARY_LISTENER, words, timeout=self.limit + 60)
            except Exception as exc:              # the host runner's refusal (box.PodmanRefused) or any other: named by __enter__ or lost(), never lost in a thread's traceback
                attempt.failure = exc

        attempt.thread = threading.Thread(target=run, daemon=True)
        attempt.thread.start()
        deadline = time.monotonic() + self.START_WAIT
        while time.monotonic() < deadline:
            if (self.directory / 'ready').exists():
                return True
            if not attempt.thread.is_alive():
                break
            time.sleep(0.05)
        return False

    def _why_it_did_not_start(self):
        error = self.directory / 'error'
        if error.exists():
            return error.read_text()
        if self.failure is not None:
            return str(self.failure)
        return self.result.stderr[-300:].decode('utf-8', 'replace') if self.result else 'no answer'

    def __enter__(self):
        self.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        for _attempt in range(3):
            if self._launch():
                return self
            reason = self._why_it_did_not_start()
            self.finish()
            if 'cannot listen' not in reason:
                raise CheckError(f'The canary listener could not start: {ascii(reason)}')
        raise CheckError('The canary listener could not find a free port')

    def hits(self):
        path = self.directory / 'hits'
        return path.read_text().splitlines() if path.exists() else []

    def _how(self, attempt):
        """How the listener's process ended, as words; None when it ended cleanly (no failure of the runner, an answer with status 0)."""
        if attempt.failure is not None:
            return f'its runner failed: {ascii(str(attempt.failure))}'
        if attempt.result is None:
            return 'it ended without an answer'
        if attempt.result.status != 0:
            return f'it exited with status {attempt.result.status}: {ascii((attempt.result.stderr or b"")[-300:].decode("utf-8", "replace"))}'
        return None

    def lost(self):
        """None while the listener is running, and after `finish` only when it was running when told to stop AND then ended cleanly: the thread is no
        longer alive, no failure, an answer with status 0. Anything else is the text of the error: it stopped by itself before it was told to, it
        did not end within JOIN_WAIT of the stop, its runner failed (also after the stop), or it exited non-zero (a failure to record a connection
        among them): what it recorded cannot be trusted then, and the host-side half of the check proves nothing."""
        attempt = self.attempt
        if attempt is None or attempt.thread is None:
            return None
        thread = attempt.thread
        if attempt.alive_at_stop is None and thread.is_alive():
            return None                                   # running, not yet told to stop
        if attempt.alive_at_stop is None or not attempt.alive_at_stop:
            how = self._how(attempt) or f'it exited (its limit of {self.limit} s ran out, or it stopped on its own)'
            return ('The canary listener stopped before the build ended (' + how + '): the build ran with no listener on the host, so the network check '
                    'is blind and nothing proves the build box could not reach the host')
        if attempt.alive_after_join is not False:         # the value recorded by finish() (not yet recorded: still stopping, so not clean): a listener that stalled and ended later is still the one that stalled
            how = f'it was still running {self.JOIN_WAIT} s after it was told to stop'
        else:
            how = self._how(attempt)                      # it had ended when the join returned: its failure and its answer were final then
        if how is None:
            return None
        return ('The canary listener did not end cleanly when it was told to stop (' + how + '): what it recorded cannot be trusted, so nothing proves the '
                'build box could not reach the host')

    def require_running(self, seconds):
        """Before a build that may take `seconds`: the listener is running and its limit outlasts the build."""
        problem = self.lost()
        if problem:
            raise CheckError(problem)
        remaining = self.attempt.started + self.limit - time.monotonic()
        if remaining < seconds:
            raise CheckError(f'The canary listener would run out of time before this build ends ({int(remaining)} s of its {self.limit} s are left, '
                             f'the build may take {seconds} s): the check would be blind for the end of it')

    def finish(self):
        """Stop the listener and return what connected to it. Whether it was still running when told to stop is kept (`lost`)."""
        if self.directory is None:
            return []
        attempt = self.attempt
        if not self.stopped:
            self.stopped = True
            if attempt is not None and attempt.thread is not None:
                attempt.alive_at_stop = attempt.thread.is_alive()           # before `stop`: after it, an ended thread says nothing
            (self.directory / 'stop').touch()
            if attempt is not None and attempt.thread is not None:
                attempt.thread.join(timeout=self.JOIN_WAIT)
                attempt.alive_after_join = attempt.thread.is_alive()           # recorded once: what happens to the listener after this cannot change the verdict
        return self.hits()

    def __exit__(self, *_exc):
        self.finish()
        shutil.rmtree(self.directory, ignore_errors=True)
        return False


BUILD_TIMEOUT = 3600           # seconds one `podman build` may take (build_one)


class Created:
    """Images made by this run, removed again unless the run succeeds."""

    def __init__(self, host):
        self.host, self.ids, self.tags, self.cleanup_targets, self.failed_cleanup = host, [], [], [], []

    def remove(self, ids=None):
        if ids is None:
            remaining = []
            for target in self.cleanup_targets:
                removed = False
                try:
                    result = self.host.podman(['rmi', target], timeout=300)
                    removed = getattr(result, 'status', 1) == 0
                except Exception:
                    removed = False
                if not removed:
                    remaining.append(target)
            self.cleanup_targets = remaining
            self.failed_cleanup = list(remaining)
        for image in list(ids if ids is not None else self.ids):
            try:
                # never --force: Podman then refuses while another name or a container holds the image, and the host
                # runner removes only an image this process built
                self.host.podman(['rmi', image], timeout=300)
            except Exception:                      # a refused removal leaves the image; the build's own error matters
                pass
            if image in self.ids:
                self.ids.remove(image)


def build_one(kind, host, *, context, containerfile, lock, playwright_lock, created,
              build_network=NETWORK_NONE, build_proxy_args=(), canary_args=()):
    from tools.dashboard import box
    box.refuse_when_stopped()
    token = secrets.token_hex(6)
    tag = f"{tag_for(kind).rsplit(':', 1)[0]}:build-{token}"
    created.tags.append(tag)
    # the image ID of this build comes from a fresh per-attempt --iidfile inside the 0o700 build context;
    # the Podman guard owns and retires that attempt's IID file only after proving directory and file custody
    iidfile = context / f'build-{token}.iid'
    try:
        result = host.podman(build_argv(kind, containerfile=containerfile, context=context, tag=tag, lock=lock,
                                        playwright_lock=playwright_lock, iidfile=iidfile,
                                        network=build_network, proxy_args=build_proxy_args, canary_args=canary_args),
                             timeout=BUILD_TIMEOUT, cwd=str(context))
    except BaseException as exc:
        cleanup_targets = getattr(exc, 'cleanup_targets', ())
        if cleanup_targets:
            created.cleanup_targets.extend(cleanup_targets)
        raise
    if result.status != 0:
        created.cleanup_targets.extend(getattr(result, 'cleanup_targets', ()) or (tag,))
    host_ok(result, f'podman build of the {kind} image')
    identifier = inspect_id(host, tag)
    if identifier is None:
        raise CheckError('The built image has no ID')
    if identifier in SEEN_IMAGE_IDS:
        # The guard accepts any ID this process has built, so a tag moved onto an earlier build's image would pass `confirm_built_id`. Real
        # builds (--no-cache, a build timestamp in the image) never give the same ID twice, so a repeat is a tag that names another build's image
        raise CheckError(f'The tag {tag} names the image {identifier[:12]}, which an earlier build of this run already made: it is not this '
                         "build's image (the image this build made, if any, is left for you to remove with `podman rmi`)")
    confirm_built_id(host, identifier, tag)
    SEEN_IMAGE_IDS.add(identifier)
    created.ids.append(identifier)
    return identifier, tag


# Every image ID a build of this process has confirmed. The host runner's own registry holds the IDs of the whole process, which is why the check
# below cannot tell this build's image from an earlier build's; this set is what makes a second build prove it made a second image.
SEEN_IMAGE_IDS = set()


def confirm_built_id(host, identifier, tag):
    """The tag names an image some build of this process wrote to its --iidfile, not whatever the random tag was moved to meanwhile.

    The host runner reads the build's --iidfile itself, records that ID as made by this process and removes the file, so this module never
    sees it; what it can ask is whether `identifier` (what the tag names now) is among the IDs the runner recorded for the whole process.
    `podman tag ID TAG` of the build's own tag is judged by exactly that (an ID the process did not build is refused) and changes nothing
    when it is allowed. That is NOT "this build's image": an earlier build's ID passes it too, so `build_one` also refuses an ID that
    `SEEN_IMAGE_IDS` already holds (two builds in one run must give two IDs).
    """
    from tools.dashboard import box
    try:
        host_ok(host.podman(['tag', identifier, tag], timeout=60), 'podman tag of the built image onto its own build tag')
    except box.BoxError as exc:
        raise CheckError(f'The tag {tag} names {identifier[:12]}, which is not the image this build wrote to its --iidfile: {exc}') from exc


# Files that no package owns and that a clean image legitimately has (measured on the real userspace image).
# Anything else outside /ms-playwright (a planted /etc/ld.so.preload, an extra .so under /usr) fails the build.
UNOWNED_PREFIXES = ('/var/lib/dpkg/', '/etc/ssl/certs/', '/etc/alternatives/', '/etc/systemd/system/',
                    '/var/lib/systemd/deb-systemd-helper-enabled/', '/var/lib/pam/', '/home/ubuntu/', '/root/', '/run/')
UNOWNED_EXACT = frozenset('''/etc/.pwd.lock /etc/apt/apt.conf.d/docker-autoremove-suggests /etc/apt/apt.conf.d/docker-clean
/etc/apt/apt.conf.d/docker-disable-periodic-update /etc/apt/apt.conf.d/docker-gzip-indexes
/etc/apt/apt.conf.d/docker-no-languages /etc/apt/sources.list.d/snapshot.sources /etc/ca-certificates.conf
/etc/cloud/build.info /etc/default/locale /etc/dpkg/dpkg.cfg.d/docker-apt-speedup /etc/dpkg/dpkg.cfg.d/excludes
/etc/dpkg/origins/default /etc/environment /etc/fstab /etc/group /etc/group- /etc/gshadow /etc/gshadow- /etc/hostname
/etc/hosts /etc/ld.so.cache /etc/machine-id /etc/networks /etc/nsswitch.conf /etc/pam.d/common-account
/etc/pam.d/common-auth /etc/pam.d/common-password /etc/pam.d/common-session /etc/pam.d/common-session-noninteractive
/etc/passwd /etc/passwd- /etc/profile /etc/rcS.d/S01procps /etc/resolv.conf /etc/security/opasswd /etc/shadow
/etc/shadow- /etc/shells /etc/subgid /etc/subgid- /etc/subuid /etc/subuid- /etc/update-motd.d/60-unminimize
/usr/bin/awk /usr/bin/man /usr/bin/nawk /usr/bin/pager /usr/bin/which /usr/local/man /usr/sbin/initctl
/usr/sbin/policy-rc.d /usr/sbin/rmt /usr/share/info/dir /var/lib/shells.state /var/spool/mail'''.split())
# The browsers image adds what Playwright's dependencies generate (fonts, glib and gdk caches, MIME and icon
# databases). These prefixes are a first guess to be confirmed or narrowed by the first real browsers build.
BROWSER_UNOWNED_PREFIXES = ('/etc/fonts/', '/usr/share/fonts/', '/usr/share/glib-2.0/schemas/', '/usr/share/mime/',
                            '/usr/share/icons/', '/usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0/',
                            '/usr/lib/x86_64-linux-gnu/gio/modules/', '/usr/lib/x86_64-linux-gnu/gconv/', '/etc/xdg/',
                            '/etc/X11/', '/etc/gss/')
# Paths allowed to differ between the two builds of the browsers image (none known until a real build shows some).
VOLATILE_PATHS = frozenset()
UNOWNED_LIST = 'usr/share/oc-dashboard/unowned'


def unowned_problems(kind, text):
    """Names in the in-build list of files that no package owns, outside the closed allowance."""
    prefixes = UNOWNED_PREFIXES + (BROWSER_UNOWNED_PREFIXES if kind == 'browsers' else ())
    bad = []
    for line in text.split('\n'):
        if line and line not in UNOWNED_EXACT and not line.startswith(prefixes):
            bad.append(line)
    return bad


def listing_difference(first, second, volatile=VOLATILE_PATHS):
    """Paths whose entry differs between two canonical listings, ignoring the closed volatile list."""
    one = {json.loads(line)[0]: line for line in first}
    two = {json.loads(line)[0]: line for line in second}
    return sorted(path for path in set(one) | set(two) if one.get(path) != two.get(path) and path not in volatile)


def _unowned_check(kind, unowned):
    extra = unowned_problems(kind, unowned)
    if extra:
        raise CheckError('Files that no package owns, outside the closed allowance: ' +
                         ', '.join(ascii(name) for name in extra[:10]) + (' ...' if len(extra) > 10 else ''))


def examine(kind, host, identifier, values, *, playwright_version=None, browsers_json=None, initialize=False):
    """Mount a built image and read everything that matters from it, without running anything in it."""
    mount = mount_image(host, identifier)
    try:
        record_text = cat_mounted(host, mount, BUILD_RECORD).decode('utf-8')
        record = check_build_record(kind, record_text, values, playwright_version, initialize=initialize)
        status = cat_mounted(host, mount, DPKG_STATUS)
        if package_set_hash(status) != record['package_set_sha256']:
            raise CheckError('The package set read from the dpkg status file differs from the one the build recorded')
        _unowned_check(kind, cat_mounted(host, mount, UNOWNED_LIST).decode('utf-8', 'replace'))
        lines = entries_mounted(host, mount)
        result = {'record': record, 'lines': lines, 'tree_hash': digest_of(lines),
                  'config_sha256': config_hash(host, identifier)}
        if kind == 'browsers':
            if browsers_json is not None:
                check_browser_dirs(lines, browsers_json)
            result['browser_tree_sha256'] = hash_mounted(host, mount, under='ms-playwright')
        return result
    finally:
        unmount_image(host, identifier)


def make_context(base_directory):
    directory = Path(base_directory) / 'build'
    directory.mkdir(mode=0o700, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix='image-', dir=directory))


COPY_LIMIT = 2 * 1024 * 1024 * 1024
COPY_DEPTH = 64


def _copy_subdirectory(source_fd, name, target, path, info, allowed_links, budget, depth):
    child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=source_fd)
    try:
        again = os.fstat(child)
        if (again.st_dev, again.st_ino) != (info.st_dev, info.st_ino):
            raise CheckError(f'A directory was replaced during the copy: {ascii(path)}')
        target.mkdir(mode=0o700)
        _copy_directory(child, target, path + '/', allowed_links, budget, depth + 1)
        target.chmod(stat.S_IMODE(info.st_mode))
    finally:
        os.close(child)


def _copy_regular_file(source_fd, name, target, path, info, budget):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=source_fd)
    try:
        again = os.fstat(fd)
        if not stat.S_ISREG(again.st_mode) or (again.st_dev, again.st_ino) != (info.st_dev, info.st_ino):
            raise CheckError(f'A file stopped being a regular file during the copy: {ascii(path)}')
        with open(target, 'xb') as out:
            while block := os.read(fd, 1024 * 1024):
                budget[0] -= len(block)
                if budget[0] < 0:
                    raise CheckError('A tree to copy is larger than the copy limit')
                out.write(block)
    finally:
        os.close(fd)
    target.chmod(stat.S_IMODE(info.st_mode))


def _copy_directory(source_fd, destination, prefix, allowed_links, budget, depth):
    if depth > COPY_DEPTH:
        raise CheckError(f'A tree to copy is deeper than {COPY_DEPTH} levels: {ascii(prefix)}')
    for name in sorted(os.listdir(source_fd)):
        path = prefix + name
        info = os.stat(name, dir_fd=source_fd, follow_symlinks=False)
        kind = stat.S_IFMT(info.st_mode)
        target = destination / name
        if kind == stat.S_IFDIR:
            _copy_subdirectory(source_fd, name, target, path, info, allowed_links, budget, depth)
        elif kind == stat.S_IFREG:
            _copy_regular_file(source_fd, name, target, path, info, budget)
        elif kind == stat.S_IFLNK:
            link = os.fsdecode(os.readlink(name, dir_fd=source_fd))
            if path not in allowed_links or not toolchain._safe_link(path, link):
                raise CheckError(f'A link is not allowed in a tree to copy: {ascii(path)}')
            os.symlink(link, target)
        else:
            raise CheckError(f'A device, FIFO or socket is not allowed in a tree to copy: {ascii(path)}')


def copy_checked(source, destination, *, allowed_links=()):
    """Copy a tree of regular files and directories without following any link.

    Only the symlinks named in `allowed_links` (paths relative to `source`, targets inside it) are copied; a device,
    FIFO, socket or any other link is refused, and the source root itself must not be a link.
    """
    try:
        fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise CheckError(f'Cannot copy {ascii(str(source))}: {exc.strerror}') from exc
    try:
        destination = Path(destination)
        destination.mkdir(mode=0o700, parents=True)
        _copy_directory(fd, destination, '', tuple(allowed_links), [COPY_LIMIT], 0)
        destination.chmod(stat.S_IMODE(os.fstat(fd).st_mode))
    finally:
        os.close(fd)


def inventory_entries(document, package):
    """The entries of one package in the install inventory (gate.py tree-inventory --manifest-out), relative to it."""
    if not isinstance(document, dict) or document.get('version') != 1 or not isinstance(document.get('entries'), list):
        raise CheckError('The install inventory has an unexpected shape')
    prefix = f'node_modules/{package}/'
    found = {}
    for entry in document['entries']:
        if isinstance(entry, dict) and isinstance(entry.get('path'), str) and entry['path'].startswith(prefix):
            found[entry['path'][len(prefix):]] = entry
    return found


def inventory_problems(copied, document, package):
    """Differences between a copied package and the install inventory: the copy must equal what S2 verified."""
    expected = inventory_entries(document, package)
    fd = os.open(copied, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        actual = toolchain.walk_tree(fd, hash_files=True)
    finally:
        os.close(fd)
    problems = []
    for path in sorted(set(expected) | set(actual)):
        want, have = expected.get(path), actual.get(path)
        if want is None:
            problems.append(f'{ascii(path)} is not in the inventory')
        elif have is None:
            problems.append(f'{ascii(path)} is missing from the copy')
        elif want.get('type') != have['type'] or (have['type'] == 'file' and (
                want.get('sha256') != have['sha256'] or want.get('size') != have['size'])):
            problems.append(f'{ascii(path)} differs from the inventory')
    return problems


def read_inventory(directory):
    """The install tree manifest S2's install wrapper wrote next to the Node directory."""
    path = Path(directory) / 'app-tree.manifest.json'
    if not os.path.lexists(path):
        raise CheckError(f'No install inventory ({path.name}); run the install wrapper before building the browsers image')
    return load_json(toolchain.config_bytes(path, 64 * 1024 * 1024), 'the install inventory')


def prepare_browsers_context(context, *, directory, modules, inventory):
    """The context of the browsers build: the verified Node root and the locked playwright packages.

    Every copy is compared with what it was copied from the verified record: the Node root with its manifest,
    each package with the install inventory.
    """
    node_root = toolchain.node_dir('full')
    copy_checked(node_root, context / 'node', allowed_links=toolchain.NODE_SYMLINKS)
    fd = os.open(context / 'node', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        problems = toolchain.compare_tree(toolchain.read_manifest(directory), toolchain.walk_tree(fd, hash_files=True),
                                          hashed=True)
    finally:
        os.close(fd)
    if problems:
        raise CheckError('The Node copy for the build differs from its manifest: ' + '; '.join(problems[:5]))
    for package in ('playwright', 'playwright-core'):
        target = context / 'pw' / 'node_modules' / package
        copy_checked(Path(modules) / package, target)
        problems = inventory_problems(target, inventory, package)
        if problems:
            raise CheckError(f'The copy of {package} differs from the install inventory: ' + '; '.join(problems[:5]))


def playwright_version_of(modules):
    data = toolchain.config_bytes(Path(modules) / 'playwright' / 'package.json', 256 * 1024)
    value = load_json(data, 'playwright/package.json').get('version')
    return _text(value, VERSION, 'the playwright package version')


def _browsers_inputs(directory, lock, playwright_lock, browsers_json, modules, initialize, inventory):
    """The browsers build's own inputs (the app's modules, the install inventory, the data lock, browsers.json) and the lock values it is judged by."""
    modules = Path(modules) if modules else APP_MODULES
    if inventory is None:
        inventory = read_inventory(directory)
    effective = playwright_lock
    if effective is None and not initialize:
        effective = read_playwright_lock_file()
    version = playwright_version_of(modules)
    if effective is not None and effective['playwright_version'] != version:
        raise CheckError(f'The locked Playwright is {version} but playwright-image.lock says '
                         f"{effective['playwright_version']}; update the lock")
    if browsers_json is None:
        browsers_json = toolchain.config_bytes(modules / 'playwright-core' / 'browsers.json', 1024 * 1024)
    expected_browser_dirs(browsers_json)
    arguments = effective or {'snapshot': lock['userspace']['snapshot'], 'package_set_sha256': UNLOCKED,
                              'inrelease': lock['userspace']['inrelease'], 'playwright_version': version,
                              'browser_tree_sha256': UNLOCKED, 'note': ''}
    return {'modules': modules, 'inventory': inventory, 'effective': effective, 'version': version, 'browsers_json': browsers_json,
            'arguments': arguments, 'values': lock_values('browsers', lock, arguments)}


def _equal_builds(first, other):
    """The second build of the browsers image must be the first one again, outside nothing: tree, package set, listing and config."""
    if other.get('browser_tree_sha256') != first.get('browser_tree_sha256'):
        raise CheckError('Two builds of the browsers image gave different browser tree hashes '
                         f"({first['browser_tree_sha256'][:12]} and {other['browser_tree_sha256'][:12]}); "
                         'no lock was written')
    if other['record']['package_set_sha256'] != first['record']['package_set_sha256']:
        raise CheckError('Two builds gave different package sets; no lock was written')
    differing = listing_difference(first['lines'], other['lines'])
    if differing:
        raise CheckError('Two builds of the browsers image differ outside the browser tree: ' +
                         ', '.join(ascii(path) for path in differing[:10]) + '; no lock was written')
    if other['config_sha256'] != first['config_sha256']:
        raise CheckError('Two builds gave different image configs; no lock was written')


def _build_record(kind, first, version):
    record = {'id': first['id'], 'tree_hash': first['tree_hash'], 'config_sha256': first['config_sha256'],
              'snapshot': first['record']['snapshot'], 'package_set_sha256': first['record']['package_set_sha256'],
              'inrelease': {pocket: first['record'][f'inrelease.{pocket}'] for pocket in POCKETS}}
    if kind == 'browsers':
        record.update(browser_tree_sha256=first['browser_tree_sha256'], playwright_version=version)
    return record


BuildEgress = collections.namedtuple('BuildEgress', 'network proxy_args canary', defaults=(NETWORK_NONE, (), False))


def _build_and_examine(kind, host, context, containerfile, lock, arguments, values, version, browsers_json, initialize, builds, created,
                       egress=None):
    egress = egress or BuildEgress()
    attempts = builds or (2 if kind == 'browsers' else 1)
    results = []
    if egress.canary:
        limit = attempts * BUILD_TIMEOUT + 600
        with CanaryListener(host, context, limit=limit) as listener:
            if any(arg.endswith(f':{listener.port}') for arg in egress.proxy_args):
                raise CheckError(f'Host canary listener port {listener.port} collided with build egress shim port')
            canary_args = (BUILD_ARG_FLAG, 'NETWORK_CANARY=required', BUILD_ARG_FLAG, f'CANARY_PORT={listener.port}',
                           BUILD_ARG_FLAG, f'CANARY_NONCE={listener.nonce}')
            for _attempt in range(attempts):
                listener.require_running(BUILD_TIMEOUT)
                identifier, _tag = build_one(kind, host, context=context, containerfile=containerfile, lock=lock,
                                             playwright_lock=arguments, created=created,
                                             build_network=egress.network, build_proxy_args=egress.proxy_args,
                                             canary_args=canary_args)
                outcome = examine(kind, host, identifier, values, playwright_version=version,
                                  browsers_json=browsers_json, initialize=initialize)
                outcome['id'] = identifier
                results.append(outcome)
            hits = listener.finish()
            lost = listener.lost()
            if lost is not None:
                raise CheckError(lost)
            if hits:
                raise CheckError(f'The build box reached the host canary listener ({len(hits)} connection(s))')
        return results
    for _attempt in range(attempts):
        identifier, _tag = build_one(kind, host, context=context, containerfile=containerfile, lock=lock,
                                     playwright_lock=arguments, created=created,
                                     build_network=egress.network, build_proxy_args=egress.proxy_args)
        outcome = examine(kind, host, identifier, values, playwright_version=version,
                          browsers_json=browsers_json, initialize=initialize)
        outcome['id'] = identifier
        results.append(outcome)
    return results


def build(kind, *, host, directory=None, lock=None, playwright_lock=None, browsers_json=None, modules=None,
          initialize=False, builds=None, inventory=None, egress=None):
    """Build `kind` (default `--network=none`; or through a recorded confined `oc_egress` build shim netns when
    launched by `box.py image build`), check it against its lock, record it in images.json and return the record."""
    from tools.dashboard import box
    if kind not in KINDS:
        raise CheckError(f'Unknown image kind {ascii(kind)}')
    lock = lock or read_images_lock()
    if directory:
        directory = Path(directory)
    else:
        directory = toolchain.persistent_dir(create=True)
        toolchain.ensure_marker(directory)
    containerfile_bytes = read_containerfile(kind, lock)
    inputs, effective, version, arguments = None, playwright_lock, None, None
    if kind == 'browsers':
        inputs = _browsers_inputs(directory, lock, playwright_lock, browsers_json, modules, initialize, inventory)
        effective, version, arguments, values = inputs['effective'], inputs['version'], inputs['arguments'], inputs['values']
        browsers_json = inputs['browsers_json']
    else:
        values = lock_values(kind, lock)
    try:
        read_images_json(directory)                  # an images.json that is there must be a valid one before anything is built
    except ImageMissing:
        pass
    # `podman build` applies the host's mounts.conf to every RUN step just as `podman create` does, so a mounts.conf that adds a mount the argv
    # does not name stops the build here, before any Podman call (S2's check: no process, no Podman call of its own; raises box.BoxError)
    box.check_mounts_conf()
    created = Created(host)
    context = make_context(directory)
    containerfile = context.parent / (context.name + '.Containerfile')
    try:
        containerfile.write_bytes(containerfile_bytes)
        os.chmod(containerfile, 0o600)
        if inputs is not None:
            prepare_browsers_context(context, directory=directory, modules=inputs['modules'], inventory=inputs['inventory'])
        results = _build_and_examine(kind, host, context, containerfile, lock, arguments, values, version, browsers_json, initialize, builds, created,
                                     egress=egress)
        first = results[0]
        for other in results[1:]:
            _equal_builds(first, other)
        if kind == 'browsers' and effective is not None and first['browser_tree_sha256'] != effective['browser_tree_sha256']:
            raise CheckError('The browser tree hash differs from playwright-image.lock '
                             f"({first['browser_tree_sha256'][:12]} against {effective['browser_tree_sha256'][:12]})")
        created.remove([result['id'] for result in results[1:] if result['id'] != first['id']])
        record = _build_record(kind, first, version)
        box.refuse_when_stopped()                    # from here on the image is published: a later signal lets it finish
        host_ok(host.podman(['tag', first['id'], tag_for(kind)], timeout=60), 'podman tag')
        for tag in created.tags:
            host.podman(['rmi', tag], timeout=60)
        write_record(directory, kind, record, first['lines'])
        created.ids.clear()
        # The image the record named before is not removed here: it was built by an earlier process, and the host runner
        # removes only images (and tags) a build of its own process made. The tag has moved to the new image; the old one
        # stays until the operator removes it: `podman rmi <id>`.
        return record
    except BaseException:
        created.remove()
        if created.failed_cleanup:
            sys.stderr.write(
                'images.py: warning: failed to retire build cleanup targets: '
                + ', '.join(created.failed_cleanup) + '\n'
            )
        raise
    finally:
        shutil.rmtree(context, ignore_errors=True)
        containerfile.unlink(missing_ok=True)
        containerfile.with_suffix('.iid').unlink(missing_ok=True)


# ---------------------------------------------------------------------------------------------
# Command line (no Podman)

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest='command', required=True)
    args_command = commands.add_parser('build-args')
    args_command.add_argument('kind', choices=KINDS)
    record_command = commands.add_parser('check-record')
    record_command.add_argument('kind', choices=KINDS)
    record_command.add_argument('file', type=Path)
    lock_command = commands.add_parser('lock-check')
    lock_command.add_argument('--review-day', help='YYYY-MM-DD; also applies the 7-day cooldown to the snapshot')
    args = parser.parse_args(argv)
    try:
        toolchain.refuse_sandbox_paths(_REPO, __file__, os.getcwd(), getattr(args, 'file', None))
        if args.command == 'build-args':
            print(' '.join(build_args(args.kind)))
        elif args.command == 'check-record':
            lock = read_images_lock()
            plock = read_playwright_lock_file() if args.kind == 'browsers' else None
            text = toolchain.config_bytes(args.file, 64 * 1024).decode('utf-8')
            check_build_record(args.kind, text, lock_values(args.kind, lock, plock),
                               plock['playwright_version'] if plock else None)
            print(f'OK {args.kind} build record matches the lock')
        else:
            lock = read_images_lock()
            for kind in KINDS:
                read_containerfile(kind, lock)
            if args.review_day:
                check_snapshot_cutoff(lock['userspace']['snapshot'], args.review_day)
            print('OK images.lock and the Containerfiles agree')
    except CheckError as exc:
        print(f'FAIL {exc}')
        return exc.status
    except (OSError, UnicodeDecodeError) as exc:
        print(f'ERROR {getattr(exc, "strerror", None) or exc}')
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
