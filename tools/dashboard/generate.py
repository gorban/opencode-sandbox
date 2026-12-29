#!/usr/bin/python3 -I -B
"""Generator for apps/dashboard (Gate 1 r11, step 2 and Appendix B).

Run as `/usr/bin/python3 -I -B tools/dashboard/generate.py <command>`:

  run           acquire the two pinned tarballs (sv 1.7.1 and @sveltejs/sv-utils 1.1.4), check their hashes before
                extraction, and run `sv create` in a box with no network and an empty work directory. `--cache-only`
                reads both artifacts from the fixed private local cache. Check the
                output and the tree, and either write apps/dashboard and GENERATOR.manifest (first run: the generator
                runs twice and the trees must be equal) or compare with the committed manifest (later runs: every
                difference is reported, nothing is normalised). The sv argv is a constant of this file.
  commit-check  the generator output is committed exactly as the manifest says (fails closed).
  record        print the legacy GENERATOR.md preview (the recorded command sequence and pins).
  register      print the DEVIATIONS.md skeleton (the register gate.py reads), optionally filled from an app directory.

Exit 0 pass, 1 policy violation (differences printed), 2 could not check (no Podman, no image, no network). Standard
library only; nothing is imported from tools/ci. The generator runs only inside the box of tools/dashboard/box.py
(`--network=none`, `--read-only`, no host mount but the empty work directory, the verified generator and the pinned
Node); nothing in this file runs npm, a package script or a package runner.
"""

import argparse
import hashlib
import io
import json
import os
import pathlib
import re
import shlex
import shutil
import stat
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.append(str(REPO_ROOT))

# ---------------------------------------------------------------------------------------
# Pins (hashes from the registry; the SRI value is the control, sha256 is a second record)
# ---------------------------------------------------------------------------------------

REGISTRY_HOST = 'registry.npmjs.org'
USER_AGENT = 'dashboard-generator/1'
SV_VERSION = '1.7.1'      # read by `ast` (toolchain.read_constant) from this file by svelte_docs and gate.py: this module therefore
                          # holds no re.compile, getattr or other name the reader refuses (test_generate SourceProperties)
SV_TAG = 'sv@1.7.1'
SV_TAG_COMMIT = '9348502bdfa29b1f1fe5269a07900c48616abd46'
SV_URL = 'https://registry.npmjs.org/sv/-/sv-1.7.1.tgz'
SV_SRI = 'sha512-6+IJhXA/4dZooCB1RxZgXsQ5S+J+++dUzkhlQ1PgUxU14rj2TdVhDjyLO+pU651vU5wFN2hppdrMZaBC+hMZmA=='
SV_SHA256 = '968d0022d9aa31aeaf80a347157d0caae3f60cfd8144ee670f3f65bf400d3a2d'
SV_SIZE = 707645
UTILS_VERSION = '1.1.4'
UTILS_URL = 'https://registry.npmjs.org/@sveltejs/sv-utils/-/sv-utils-1.1.4.tgz'
UTILS_SRI = 'sha512-cso0ZY/Qu1LdJPN8EcKQv3pBkIOfYprSWWLp7AyQ4iLbHYzbqwFakIK+ip/o5w7IIqoSf2qYw7ZgNGu68nHc5g=='
UTILS_SHA256 = 'd241db0b8206befc41e7fdda79364226749c7a6773cb2fd0e92491740b4b068d'
UTILS_SIZE = 300706
TARBALL_CAP = 4 * 1024 * 1024
NODE_LTS = 'Lithium'
UMASK_TEXT = 'umask 022'

TARBALLS = (
    {'name': 'sv', 'version': SV_VERSION, 'url': SV_URL, 'sri': SV_SRI, 'sha256': SV_SHA256, 'size': SV_SIZE,
     'dest': ('node_modules', 'sv'), 'file': 'sv-1.7.1.tgz'},
    {'name': '@sveltejs/sv-utils', 'version': UTILS_VERSION, 'url': UTILS_URL, 'sri': UTILS_SRI, 'sha256': UTILS_SHA256,
     'size': UTILS_SIZE, 'dest': ('node_modules', '@sveltejs', 'sv-utils'), 'file': 'sv-utils-1.1.4.tgz'},
)

GENERATOR_MANIFEST = 'GENERATOR.manifest'
GENERATOR_MD = 'GENERATOR.md'
GENERATOR_CACHE = 'generator-cache'
GENERATOR_RUN_COMMAND = '/usr/bin/python3 -I -B tools/dashboard/generate.py run'
CACHE_ONLY_OPTION = '--cache-only'
PUBLICATION_MARKER = '.oc-dashboard-generation-incomplete'
PACKAGE_JSON = 'package.json'
VITE_CONFIG = 'vite.config.ts'
NPMRC = '.npmrc'
PRETTIER_NOTE = 'formatted by the project prettier in the box'
NO_INSTALL_NOTE = '`--no-install` skips sv formatter'

# The one argv of `sv create` (the node and bin.mjs words are the launcher's business). Any other argv is refused first.
TARGET = 'apps/dashboard'
ARGV = (
    'create', TARGET, '--template', 'minimal', '--types', 'ts', '--no-install', '--package-manager', 'npm',
    '--add', 'eslint', 'prettier', 'vitest=usages:unit,component', 'playwright=demo:no', 'sveltekit-adapter=adapter:static',
    'ai-tools=ide:claude-code+delivery:tools+tools:mcp,svelte-code-writer,svelte-core-bestpractices,svelte-file-editor'
    '+mcpSetup:local+agentsMd:yes+optInSkills:none',
)
ARGV_TEXT = 'node gen/sv/dist/bin.mjs ' + shlex.join(ARGV)

# Appendix B: the 38 generated paths of sv 1.7.1 (relative to apps/dashboard).
EXPECTED_PATHS = tuple(sorted((
    '.claude/CLAUDE.md', '.claude/agents/svelte-file-editor.md', '.claude/skills/svelte-code-writer/SKILL.md',
    '.claude/skills/svelte-core-bestpractices/SKILL.md',
    *('.claude/skills/svelte-core-bestpractices/references/%s.md' % n for n in (
        'attach', 'await-expressions', 'bind', 'each', 'hydratable', 'inspect', 'render', 'snippet', 'svelte-reactivity')),
    '.gitignore', '.mcp.json', NPMRC, '.prettierignore', '.vscode/extensions.json', 'AGENTS.md', 'README.md',
    'eslint.config.js', PACKAGE_JSON, 'playwright.config.ts', 'prettier.config.js',
    'src/app.d.ts', 'src/app.html', 'src/lib/assets/favicon.svg', 'src/lib/index.ts',
    'src/lib/vitest-examples/Welcome.svelte', 'src/lib/vitest-examples/Welcome.svelte.spec.ts',
    'src/lib/vitest-examples/greet.spec.ts', 'src/lib/vitest-examples/greet.ts',
    'src/routes/+layout.svelte', 'src/routes/+page.svelte', 'src/routes/page.svelte.e2e.ts',
    'static/robots.txt', 'tsconfig.json', VITE_CONFIG,
), key=lambda p: p.encode()))

RECORD_FILES = (GENERATOR_MANIFEST, GENERATOR_MD, 'DEVIATIONS.md')
PRESEED_PREFIXES = ('src/lib/contract/', 'src/lib/fixtures/')
PRESEED_ANCESTORS = ('src', 'src/lib', 'src/lib/contract', 'src/lib/fixtures')
PRESEED_MAX_ENTRIES = 2000
PRESEED_MAX_DEPTH = 32
PRESEED_MAX_TOTAL_BYTES = 32 * 1024 * 1024
PRESEED_PART_CHARS = r'[A-Za-z0-9._-]+'
PRESEED_FORBIDDEN_DIR_PATTERN = r'(?i)node_modules'
PRESEED_FORBIDDEN_BASE_PATTERN = (
    r'(?i)(?:package\.(?:json|yaml|json5)|package-lock\.json|npm-shrinkwrap\.json|'
    r'pnpm-(?:lock\.yaml|workspace\.yaml)|yarn\.lock|bunfig\.toml|'
    r'deno\.(?:lock|jsonc?))'
)
ANCESTOR_FORBIDDEN = (PACKAGE_JSON, 'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb',
                      'deno.lock', 'pnpm-workspace.yaml', NPMRC, 'node_modules')     # bun.lock* is matched by prefix in the launcher
OUTPUT_REQUIRED = ('Project created',
                   'Successfully setup add-ons: eslint, prettier, vitest, playwright, sveltekit-adapter, ai-tools',
                   "You're all set!")
OUTPUT_FORBIDDEN = ('Operation cancelled', 'Operation failed', 'Exiting.', 'Directory not empty', 'Verifications not met',
                    'Resolving', 'Formatting modified files', 'Running ')

MAX_ENTRIES = 400
MAX_FILE = 4 * 1024 * 1024
MAX_UNPACKED = 32 * 1024 * 1024
MAX_MEMBERS = 4000
RUN_TIMEOUT = 60                # the --timeout value box.py allows
WALL_TIMEOUT = 120
OUTPUT_CAP = 4 * 1024 * 1024

# The in-box launcher. A constant of this file: written into the generator mount, never fetched. It makes the
# in-box assertions of r11 step 2 (Node version and LTS name, no prettier reachable from the target, sv-utils
# resolved inside the verified generator directory, the environment), then runs sv's bin.mjs from /work with the
# argv it was given (the box grammar has no `-w /work`).
LAUNCHER_TEMPLATE = r"""
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';

const fail = (message) => {
  process.stderr.write('OC-GEN-FAIL ' + message + '\n');
  process.exit(3);
};
if (process.versions.node !== '@@NODE@@') fail('node version ' + process.versions.node);
if (process.release.lts !== '@@LTS@@') fail('node lts ' + process.release.lts);
const target = '/work/@@TARGET@@/x.js';
// step 3: no ancestor of the target (the work directory and the root of this box) holds a manifest, a lock, an .npmrc or node_modules
for (let dir = '/work'; ; dir = path.dirname(dir)) {
  for (const name of fs.readdirSync(dir)) {
    if (@@ANCESTORS@@.includes(name) || name.startsWith('bun.lock')) fail('an ancestor of the target holds ' + dir + '/' + name);
  }
  if (dir === '/') break;
}
let found = null;
try {
  found = createRequire(target).resolve('prettier');
} catch (error) {
  if (error.code !== 'MODULE_NOT_FOUND') fail('prettier probe ' + error.code);
}
if (found !== null) fail('prettier is resolvable from the target: ' + found);
const utils = import.meta.resolve('@sveltejs/sv-utils');
if (!utils.startsWith('file:///opt/gen/node_modules/@sveltejs/sv-utils/')) fail('sv-utils resolves to ' + utils);
if (process.env.HOME !== '@@HOME@@' || process.env.PATH !== '@@PATH@@') fail('HOME or PATH');
for (const dir of process.env.PATH.split(':')) {
  for (const tool of ['prettier', 'yarn', 'pnpm', 'bun', 'deno']) {
    if (fs.existsSync(dir + '/' + tool)) fail(tool + ' is on PATH in ' + dir);
  }
}
for (const name of Object.keys(process.env)) {
  if (/^(NODE_|npm_|FORCE_COLOR$|NO_COLOR$|CI$|TERM$)/.test(name) || /^(npm|NPM)_/.test(name)) fail('environment ' + name);
}
if (process.stdin.isTTY || process.stdout.isTTY) fail('a terminal is attached');
process.stdout.write('OC-GEN node=' + process.versions.node + ' lts=' + process.release.lts + '\n');
process.chdir('/work');
process.argv = [process.argv[0], '/opt/gen/node_modules/sv/dist/bin.mjs', ...process.argv.slice(2)];
await import('/opt/gen/node_modules/sv/dist/bin.mjs');
"""

LAUNCHER_LINE_PATTERN = r'^OC-GEN node=([0-9.]+) lts=([A-Za-z]+)$'     # used with re.M; patterns are strings (see the note at SV_VERSION)


class GenError(Exception):
    """A rule of the generator was broken: exit 1 with the message."""


class CannotCheck(Exception):
    """The generator could not run (no Podman, no image, no network): exit 2."""


def launcher_text(node_version, env=None):
    env = env if env is not None else {'HOME': '/nonexistent', 'PATH': '/opt/gen/bin'}
    return (LAUNCHER_TEMPLATE.replace('@@NODE@@', node_version).replace('@@LTS@@', NODE_LTS)
            .replace('@@TARGET@@', TARGET).replace('@@HOME@@', env['HOME']).replace('@@PATH@@', env['PATH'])
            .replace('@@ANCESTORS@@', json.dumps(list(ANCESTOR_FORBIDDEN))).lstrip('\n'))


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def sri_of(data):
    import base64
    return 'sha512-' + base64.b64encode(hashlib.sha512(data).digest()).decode()


# ---------------------------------------------------------------------------------------
# Fetch and extract the generator (sha512 before extraction; members under package/, regular files only)
# ---------------------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_fetch(url, cap=TARBALL_CAP):
    """One https GET of a fixed registry URL: no environment proxies, no credentials, no redirects, size cap."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != 'https' or parts.hostname != REGISTRY_HOST or parts.username or parts.port or parts.query:
        raise GenError('refused URL')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    req = urllib.request.Request(url, headers={'User-Agent': USER_AGENT})
    try:
        with opener.open(req, timeout=60) as resp:
            data = resp.read(cap + 1)
    except (OSError, ValueError) as exc:              # URLError is an OSError
        try:
            exc.close()                               # an HTTPError holds the response: release it, only its type is kept
        except AttributeError:
            pass                                      # the other errors hold nothing
        raise CannotCheck('cannot fetch %s: %s' % (url, type(exc).__name__))
    if len(data) > cap:
        raise GenError('tarball over %d bytes: %s' % (cap, url))
    return data


def verified_tarballs(fetch=http_fetch, cache=None):
    """[(spec, bytes)] for both tarballs, each checked against its pinned SRI before anything touches it."""
    out = []
    for spec in TARBALLS:
        data = _cached_tarball(cache, spec)
        if data is None:
            data = fetch(spec['url'])
        _verify_tarball(spec, data)
        out.append((spec, data))
    return out


def _verify_tarball(spec, data):
    if sri_of(data) != spec['sri']:
        raise GenError('%s %s: sha512 integrity differs from the pin; nothing was extracted' % (spec['name'], spec['version']))
    if sha256_hex(data) != spec['sha256']:
        raise GenError('%s %s: sha256 differs from the recorded value' % (spec['name'], spec['version']))


def _cached_tarball(cache, spec):
    """The bytes of the cached copy of a tarball, or None when the cache has no regular file for it (a link is never read)."""
    if cache is None:
        return None
    path = pathlib.Path(cache) / spec['file']
    if not path.is_file() or path.is_symlink():
        return None
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(fd, 'rb', closefd=False) as fh:
            data = fh.read(TARBALL_CAP + 1)
    finally:
        os.close(fd)
    if len(data) > TARBALL_CAP:
        raise GenError('cached tarball too large: ' + spec['file'])
    return data


def _fixed_cache_root():
    from tools.dashboard import box, toolchain
    root = box.default_persistent()
    validated = toolchain.persistent_dir()
    if not isinstance(root, str) or not pathlib.Path(root).is_absolute() or '\0' in root:
        raise CannotCheck('invalid account dashboard persistent directory')
    if not isinstance(validated, pathlib.Path) or os.path.normpath(root) != os.path.normpath(str(validated)):
        raise CannotCheck('dashboard persistent directory disagrees with the validated account root')
    # Keep the validator's path components intact when checking and opening the root.
    validated_root = str(validated)
    box.refuse_in_sandbox(os.path.join(validated_root, GENERATOR_CACHE))
    return validated_root


def _require_private_cache_dir(fd, name):
    info = os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise CannotCheck(name + ' must be a directory owned by the current user with mode 0700')


def _close_cache_fd(fd):
    if fd is not None:
        os.close(fd)


def _read_fixed_tarball(cache_fd, spec):
    name = spec['file']
    fd = None
    try:
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=cache_fd)
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise CannotCheck('cached tarball is not a regular file: ' + name)
            # Read without buffer prefetch, including when a raw read returns short.
            data = bytearray()
            limit = TARBALL_CAP + 1
            with os.fdopen(fd, 'rb', 0, closefd=False) as fh:
                while len(data) < limit:
                    chunk = fh.read(limit - len(data))
                    if chunk is None:
                        raise BlockingIOError('read would block')
                    if not chunk:
                        break
                    data.extend(chunk)
        finally:
            _close_cache_fd(fd)
    except OSError as exc:
        raise CannotCheck('cannot read cached tarball %s: %s' % (name, exc.strerror or str(exc))) from exc
    if len(data) > TARBALL_CAP:
        raise GenError('cached tarball too large: ' + name)
    data = bytes(data)
    _verify_tarball(spec, data)
    return spec, data


def _read_fixed_cache(root):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    root_fd = None
    try:
        root_fd = os.open(root, flags)
        _require_private_cache_dir(root_fd, 'dashboard persistent directory')
        cache_fd = None
        try:
            cache_fd = os.open(GENERATOR_CACHE, flags, dir_fd=root_fd)
            _require_private_cache_dir(cache_fd, GENERATOR_CACHE)
            # Both pinned leaves are relative to this same open directory, even if its name is replaced.
            return [_read_fixed_tarball(cache_fd, spec) for spec in TARBALLS]
        finally:
            _close_cache_fd(cache_fd)
    finally:
        _close_cache_fd(root_fd)


def _verified_fixed_cache():
    from tools.dashboard import box, toolchain
    try:
        root = _fixed_cache_root()
        with box.generator_cache_signal_mask():
            return _read_fixed_cache(root)
    except (box.BoxError, toolchain.CheckError, KeyError, OSError) as exc:
        raise CannotCheck('cannot admit the fixed generator cache: %s' % exc) from exc


def safe_members(data):
    """The members of a gzip tarball that may be extracted, as (relative path parts, is_dir, bytes|None). Raises GenError."""
    members = []
    seen = set()
    total = 0
    try:
        tar = tarfile.open(fileobj=io.BytesIO(data), mode='r:gz')
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise GenError('not a gzip tarball: %s' % type(exc).__name__)
    with tar:
        try:
            infos = tar.getmembers()
        except (tarfile.TarError, OSError, EOFError) as exc:
            raise GenError('unreadable tarball: %s' % type(exc).__name__)
        if len(infos) > MAX_MEMBERS:
            raise GenError('too many members')
        for info in infos:
            rel = _member_path(info)
            if rel is None:
                continue
            if rel in seen:
                raise GenError('duplicate member %s' % ascii(info.name))
            seen.add(rel)
            if info.isdir():
                members.append((rel, True, None))
                continue
            _check_regular_member(info)
            total += info.size
            if total > MAX_UNPACKED:
                raise GenError('unpacked size over %d bytes' % MAX_UNPACKED)
            members.append((rel, False, _read_member(tar, info)))
    return members


def _member_path(info):
    """The path parts of a member below package/; None for the package directory itself; GenError for any other bad name."""
    name = info.name
    if not name or name.startswith('/') or '\\' in name or '\0' in name or name in ('package', 'package/'):
        if name in ('package', 'package/') and info.isdir():
            return None
        raise GenError('bad member name %s' % ascii(name))
    parts = name.split('/')
    if parts[0] != 'package' or any(p in ('', '.', '..') for p in parts):
        raise GenError('member outside package/: %s' % ascii(name))
    return tuple(parts[1:])


def _check_regular_member(info):
    """A member that is not a directory is a regular, non-sparse file of at most MAX_FILE bytes."""
    if not info.isreg() or info.issparse():
        raise GenError('member %s is not a regular file or directory' % ascii(info.name))
    if info.size > MAX_FILE:
        raise GenError('member too large: %s' % ascii(info.name))


def _read_member(tar, info):
    """The bytes of one regular member; a member that is shorter or longer than its header says is refused."""
    fh = tar.extractfile(info)
    body = fh.read(info.size + 1) if fh is not None else b''
    if len(body) != info.size:
        raise GenError('member %s is truncated' % ascii(info.name))
    return body


def extract_to(members, dest):
    """Write the members under dest (a fresh directory): every directory 0755, every file 0644, never through a link."""
    os.makedirs(dest, mode=0o755, exist_ok=False)
    os.chmod(dest, 0o755)
    for rel, is_dir, body in sorted(members, key=lambda m: (len(m[0]), m[0])):
        path = os.path.join(dest, *rel)
        parent = os.path.dirname(path)
        if not os.path.isdir(parent) or os.path.islink(parent):
            os.makedirs(parent, mode=0o755, exist_ok=True)
        if is_dir:
            if not os.path.isdir(path):
                os.mkdir(path, 0o755)
            continue
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
        with os.fdopen(fd, 'wb') as fh:
            fh.write(body)
            os.fchmod(fh.fileno(), 0o644)
    for root, dirs, files in os.walk(dest):
        os.chmod(root, 0o755)


def prepare_generator(tarballs, gen_dir, node_version, env=None):
    """Lay out the generator mount: node_modules/sv, node_modules/@sveltejs/sv-utils, launch.mjs, bin/node (a link into the box)."""
    os.makedirs(gen_dir, mode=0o755, exist_ok=False)
    for spec, data in tarballs:
        extract_to(safe_members(data), os.path.join(gen_dir, *spec['dest']))
    launcher = os.path.join(gen_dir, 'launch.mjs')
    fd = os.open(launcher, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    with os.fdopen(fd, 'wb') as fh:
        fh.write(launcher_text(node_version, env).encode())
        os.fchmod(fh.fileno(), 0o644)
    bin_dir = os.path.join(gen_dir, 'bin')
    os.mkdir(bin_dir, 0o755)
    for root, dirs, files in os.walk(gen_dir):
        os.chmod(root, 0o755)
    os.symlink('/opt/node/bin/node', os.path.join(gen_dir, 'bin', 'node'))     # PATH holds node and nothing else
    for rel in ('node_modules/sv/dist/bin.mjs', 'node_modules/@sveltejs/sv-utils/package.json'):
        if not os.path.isfile(os.path.join(gen_dir, rel)):
            raise GenError('the generator has no %s' % rel)
    return gen_dir


# ---------------------------------------------------------------------------------------
# Checks: output, tree
# ---------------------------------------------------------------------------------------

DECORATION_PATTERN = (r'^[\s│┃┆┇┊┋◇◆●○■□└┌├┐┘'
                      r'┤┬┴┼╭╮╯╰─→▲✓✔]+')


def check_output(text):
    """Step 5: the exit status is 0 even when a prompt was cancelled or an add-on failed, so the text is checked."""
    problems = []
    if '\x1b' in text:
        problems.append('the output holds an ESC byte')
    lines = {re.sub(DECORATION_PATTERN, '', line).strip() for line in text.splitlines()}
    for want in OUTPUT_REQUIRED:
        if want not in lines:
            problems.append('missing line %s' % ascii(want))
    for bad in OUTPUT_FORBIDDEN:
        if bad in text:
            problems.append('the output holds %s' % ascii(bad))
    return problems


def collect_tree(root):
    """(entries, problems): [(rel, sha256, size, mode)] for a generated tree. Modes normalised to 644 or 755; mtimes ignored."""
    entries = []
    problems = []
    _walk_tree(root, '', entries, problems)
    entries.sort(key=lambda e: e[0].encode())
    return entries, problems


def _walk_tree(directory, rel, entries, problems):
    """Add the entries of one directory (and below it) to `entries`, what is wrong with the tree to `problems`."""
    try:
        names = sorted(os.listdir(directory), key=lambda n: os.fsencode(n))
    except OSError as exc:
        problems.append('cannot list %s: %s' % (ascii(rel or '.'), exc.strerror))
        return
    if not names and rel:
        problems.append('empty directory %s' % ascii(rel))
    for name in names:
        path = os.path.join(directory, name)
        relname = rel + '/' + name if rel else name
        if not _scan_tree_entry(path, relname, entries, problems):
            continue
        if len(entries) > MAX_ENTRIES:
            problems.append('too many entries')
            return


def _scan_tree_entry(path, relname, entries, problems):
    """Judge one entry of the tree; False for one that is skipped before the entry limit is looked at."""
    try:
        raw = os.fsencode(relname)
        raw.decode('utf-8')
    except UnicodeError:
        problems.append('a path is not UTF-8: %s' % ascii(relname))
        return False
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        problems.append('symlink %s' % ascii(relname))
    elif stat.S_ISDIR(st.st_mode):
        _walk_tree(path, relname, entries, problems)
    elif stat.S_ISREG(st.st_mode):
        if st.st_size > MAX_FILE:
            problems.append('file too large %s' % ascii(relname))
            return False
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, 'rb') as fh:
            data = fh.read(st.st_size + 1)
        entries.append((relname, sha256_hex(data), len(data), '755' if st.st_mode & 0o111 else '644'))
    else:
        problems.append('not a regular file: %s' % ascii(relname))
    return True


def check_expected_paths(entries):
    got = {e[0] for e in entries}
    want = set(EXPECTED_PATHS)
    problems = ['generated path outside Appendix B: ' + ascii(p) for p in sorted(got - want)]
    problems += ['Appendix B path not generated: ' + ascii(p) for p in sorted(want - got)]
    return problems


# ---------------------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------------------

ENTRY_PATTERN = r'^([0-9a-f]{64})\t(0|[1-9][0-9]{0,15})\t(644|755)\t(.+)$'     # a size is written without leading zeros, and has at most 16 digits (int() of a longer one raises)
NODE_HEADER_PATTERN = r'# node ([0-9]+\.[0-9]+\.[0-9]+) lts=([A-Za-z]+)'


def path_key(path):
    """The byte order of the manifest (sorted by path bytes). Total over any str: a lone surrogate is encoded, not refused, so a bad manifest
    is reported and never raises."""
    return path.encode('utf-8', 'surrogatepass')


def header_lines(node_version, lts=NODE_LTS):
    return [
        '# generator sv %s %s (tag %s %s)' % (SV_VERSION, SV_SRI, SV_TAG, SV_TAG_COMMIT),
        '# generator @sveltejs/sv-utils %s %s' % (UTILS_VERSION, UTILS_SRI),
        '# argv %s' % ARGV_TEXT,
        '# node %s lts=%s' % (node_version, lts),
        '# %s' % UMASK_TEXT,
        '# modes normalised to 644 or 755; mtimes ignored',
    ]


def render_manifest(headers, entries):
    lines = list(headers)
    lines += ['%s\t%d\t%s\t%s' % (sha, size, mode, rel) for rel, sha, size, mode in sorted(entries, key=lambda e: path_key(e[0]))]
    return '\n'.join(lines) + '\n'


def parse_manifest(text):
    """(headers, entries dict path -> (sha, size, mode)) of a GENERATOR.manifest. Raises GenError on any format departure."""
    if '\r' in text or not text.endswith('\n') or text.endswith('\n\n'):
        raise GenError('the manifest is not LF text with one final newline')
    headers = []
    entries = {}
    last = None
    for n, line in enumerate(text[:-1].split('\n'), 1):
        if line.startswith('#'):
            if entries:
                raise GenError('line %d: a header line after the entries' % n)
            headers.append(line)
            continue
        m = re.match(ENTRY_PATTERN, line)
        if not m:
            raise GenError('line %d: not a manifest entry' % n)
        path = m.group(4)
        if path in entries:
            raise GenError('line %d: duplicate path' % n)
        if last is not None and path_key(path) < last:
            raise GenError('line %d: paths are not sorted by bytes' % n)
        last = path_key(path)
        entries[path] = (m.group(1), int(m.group(2)), m.group(3))
    return headers, entries


def compare_manifests(expected_headers, expected_entries, got_headers, got_entries):
    """Every difference, header field by field; nothing is skipped or normalised."""
    out = []
    for i in range(max(len(expected_headers), len(got_headers))):
        a = expected_headers[i] if i < len(expected_headers) else None
        b = got_headers[i] if i < len(got_headers) else None
        if a != b:
            out.append('header line %d: committed %s, generated %s' % (i + 1, ascii(a), ascii(b)))
    for path in sorted(set(expected_entries) | set(got_entries), key=path_key):
        a, b = expected_entries.get(path), got_entries.get(path)
        if a is None:
            out.append('only generated: %s' % ascii(path))
        elif b is None:
            out.append('only in the manifest: %s' % ascii(path))
        elif a != b:
            out.append('differs: %s (committed sha256 %s size %d mode %s; generated sha256 %s size %d mode %s)'
                       % ((ascii(path),) + a + b))
    return out


def manifest_path_problems(paths):
    """Problems with the set of paths a GENERATOR.manifest lists (empty = valid). r11 fixes it: exactly the 38 generated files of
    Appendix B (EXPECTED_PATHS), each once. No glob, no empty manifest, no swapped, hand-added or missing path is accepted. `paths` is
    any iterable of path strings (a list keeps a repeated path visible)."""
    listed = list(paths)
    problems = []
    if len(set(listed)) != len(listed):
        problems.extend('manifest path listed twice: ' + ascii(p) for p in sorted({p for p in listed if listed.count(p) > 1}))
    have = set(listed)
    expected = set(EXPECTED_PATHS)
    problems.extend('manifest lacks a generated path: ' + ascii(p) for p in EXPECTED_PATHS if p not in have)
    problems.extend('manifest lists a path the generator does not write: ' + ascii(p)
                    for p in sorted(have - expected, key=path_key))
    return problems


def manifest_content_problems(headers, entries):
    """Problems with a parsed manifest: the six header lines the generator writes (the Node line may name any version; it is
    not compared with the pin, r11) and exactly the Appendix B paths."""
    problems = []
    node = _manifest_node(headers)
    if node is None or headers != header_lines(node.group(1), node.group(2)):
        problems.append('the manifest headers are not the ones the generator writes')
    problems.extend(manifest_path_problems(entries))
    return problems


def _manifest_node(headers):
    return re.fullmatch(NODE_HEADER_PATTERN, headers[3]) if len(headers) > 3 else None


def manifest_problems(text):
    """The public validator of a GENERATOR.manifest text (what gate.py's register check calls): [] when the text parses strictly (LF,
    one final newline, entries sorted by path bytes, no size with leading zeros), carries exactly the generator's header lines and
    lists exactly the 38 Appendix B paths. Never raises on a bad manifest, whatever it holds (a lone surrogate, a huge size, a value that is
    not text); the problems are returned."""
    if not isinstance(text, str):
        return ['the manifest is not text']
    try:
        headers, entries = parse_manifest(text)
    except GenError as exc:
        return ['the manifest does not parse: %s' % exc]
    return manifest_content_problems(headers, entries)


def entries_dict(entries):
    return {rel: (sha, size, mode) for rel, sha, size, mode in entries}


# ---------------------------------------------------------------------------------------
# One generation in a box
# ---------------------------------------------------------------------------------------

class Context:
    """What a run needs from the outside, injectable for tests.

    node_dir is the persistent Node root `<persistent>/installs/node/<version>` the caller got from toolchain (mounted :ro,z; box.py
    takes a per-run Node root only below a session's scratch root, which does not exist before the run starts); persistent is the persistent directory whose `scratch/`
    root box.py makes (None: a plain temporary directory, only for tests with a fake runner)."""

    def __init__(self, node_dir, image_id, node_version, persistent=None, fetch=http_fetch, cache=None, runner=None,
                 scratch_parent=None, prepare_work=None):
        self.node_dir = node_dir
        self.image_id = image_id
        self.node_version = node_version
        self.persistent = persistent
        self.fetch = fetch
        self.cache = cache
        self.runner = runner
        self.scratch_parent = scratch_parent
        self.prepare_work = prepare_work        # tests only: plant something in the empty work directory (a red control)
        self.session = None                     # the box.py session of this run (its scratch root, its container name and label)

    def node_opts(self):
        from tools.dashboard import box
        persistent = os.path.realpath(self.persistent if self.persistent is not None else box.default_persistent())
        return 'ro,z' if re.fullmatch(re.escape(persistent) + r'/installs/node/[0-9]+\.[0-9]+\.[0-9]+',
                                      os.path.realpath(str(self.node_dir))) else 'ro,Z'

    def expected_env(self):
        """The environment the box gives the generator step (r11 step 2: PATH is the one directory holding the Node link, HOME is
        /nonexistent, plus LANG), read from the step table; the launcher asserts it and names a difference in its failure.
        No dynamic attribute lookup here: svelte_docs reads SV_VERSION from this file with the one constant reader, which
        refuses a module that mentions getattr and the like."""
        from tools.dashboard import box
        return dict(box.STEPS['generate'].env)

    def new_scratch(self):
        """The scratch root of this run: below the box.py session (production) or a plain temporary directory (tests with a fake runner)."""
        if self.persistent is not None:
            from tools.dashboard import box
            self.session = box.Session.start(self.persistent)
            try:
                return box.new_scratch(self.session)
            except BaseException:
                self.finish_session()           # the session holds a lock and a run directory: never leave them to the reaper on a refusal
                raise
        path = tempfile.mkdtemp(prefix='oc-dashboard-gen-', dir=self.scratch_parent)
        os.chmod(path, 0o700)
        return path

    def finish_session(self):
        """Close the box.py session; False when Podman did not confirm the removal of its container (box.py then leaves the lock and
        the run directory for the next start's reaper)."""
        session, self.session = self.session, None
        return session.finish() is not False if session is not None else True

    def remove_scratch(self, path):
        """Remove the scratch root and close the session. Returns False when the box's removal was not confirmed."""
        if self.session is not None:
            from tools.dashboard import box
            box.remove_scratch(self.session)
            return self.finish_session()
        shutil.rmtree(path, ignore_errors=True)
        return True


def box_spec(ctx, work, gen):
    from tools.dashboard import box
    mounts = (box.Mount(str(work), '/work', 'rw,Z'), box.Mount(str(gen), '/opt/gen', 'ro,Z'),
              box.Mount(str(ctx.node_dir), '/opt/node', ctx.node_opts()))
    return box.RunSpec(step='generate', image=ctx.image_id, command=('/opt/node/bin/node', '/opt/gen/launch.mjs') + ARGV,
                       mounts=mounts)


def default_runner(ctx, spec):
    """create, read back what Podman built, start, wait and remove by name (box.run_box); a refusal raises box.BoxError."""
    from tools.dashboard import box
    return box.run_box(spec, timeout=WALL_TIMEOUT, session=ctx.session, persistent=ctx.persistent, node_root=str(ctx.node_dir))


def run_box(ctx, spec):
    if ctx.runner is not None:
        return ctx.runner(spec)
    status, out, err = default_runner(ctx, spec)
    if status in (124, 127):
        raise CannotCheck('the generator box did not run (status %d): %s' % (status, err[:200].decode('utf-8', 'replace')))
    return status, out, err


def generate_once(ctx, scratch, tag, tarballs):
    """Run sv in one box. Returns (headers, entries). Raises GenError for a broken rule, CannotCheck when it cannot run."""
    gen = os.path.join(scratch, 'gen-' + tag)
    work = os.path.join(scratch, 'work-' + tag)
    prepare_generator(tarballs, gen, ctx.node_version, ctx.expected_env())
    os.mkdir(work, 0o700)
    if ctx.prepare_work is not None:
        ctx.prepare_work(work)
    spec = box_spec(ctx, work, gen)
    status, out, err = run_box(ctx, spec)
    text = (out[:OUTPUT_CAP]).decode('utf-8', 'replace') + (err[:OUTPUT_CAP]).decode('utf-8', 'replace')
    if status != 0:
        fail = re.search(r'OC-GEN-FAIL [^\n]*', text)
        raise GenError('the generator box exited %d%s' % (status, ': ' + fail.group(0) if fail else ''))
    m = re.search(LAUNCHER_LINE_PATTERN, text, re.M)
    if not m or m.group(1) != ctx.node_version or m.group(2) != NODE_LTS:
        raise GenError('the in-box check line is missing or names another Node')
    problems = check_output(text)
    if problems:
        raise GenError('output check: ' + '; '.join(problems))
    if sorted(os.listdir(work)) != ['apps'] or sorted(os.listdir(os.path.join(work, 'apps'))) != ['dashboard']:
        raise GenError('the work directory holds more than apps/dashboard')
    entries, problems = collect_tree(os.path.join(work, TARGET))
    problems += check_expected_paths(entries)
    if problems:
        raise GenError('tree check: ' + '; '.join(problems))
    return header_lines(m.group(1), m.group(2)), entries


def _is_forbidden_preseed_name(name):
    """True when a path component names a config, manifest or lockfile forbidden inside pre-seeded trees."""
    if re.search(r'(?i)\.config\.', name) is not None:
        return True
    if re.match(r'(?i)bun\.lock', name) is not None:
        return True
    if re.match(r'(?i)(?:ts|js)config\.', name) is not None and re.search(r'(?i)\.json$', name) is not None:
        return True
    return re.fullmatch(PRESEED_FORBIDDEN_BASE_PATTERN, name) is not None


def _is_preseed_relpath(rel):
    """True when `rel` is a valid ASCII regular-file path under the pre-seeded contract/fixtures trees."""
    if not rel.startswith(PRESEED_PREFIXES):
        return False
    for part in rel.split('/'):
        if (re.fullmatch(PRESEED_PART_CHARS, part) is None
                or part.startswith('.') or part.endswith('.')
                or re.fullmatch(PRESEED_FORBIDDEN_DIR_PATTERN, part) is not None
                or _is_forbidden_preseed_name(part)):
            return False
    return True


def _read_preseed_file(dir_fd, name, rel, max_bytes=MAX_FILE):
    """Read and hash one regular non-executable pre-seeded file relative to dir_fd without following links."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise GenError('pre-seed tree holds a non-regular file: ' + ascii(rel))
        if st.st_mode & 0o111:
            raise GenError('pre-seed file is executable: ' + ascii(rel))
        cap = min(MAX_FILE, max_bytes)
        with os.fdopen(fd, 'rb', closefd=False) as fh:
            data = fh.read(cap + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_FILE:
        raise GenError('pre-seed file too large: ' + ascii(rel))
    if len(data) > max_bytes:
        raise GenError('pre-seed tree exceeds total size limit')
    return sha256_hex(data), stat.S_IMODE(st.st_mode), len(data)


def _read_bounded_dir_names(dir_fd, seen):
    """Enumerate directory entries incrementally via scandir up to the remaining entry budget, then sort."""
    names = []
    with os.scandir(dir_fd) as it:
        for entry in it:
            if len(seen) >= PRESEED_MAX_ENTRIES:
                raise GenError('pre-seed tree exceeds entry limit')
            seen.append(None)
            names.append(entry.name)
    names.sort(key=os.fsencode)
    return names


def _scan_preseed_dir(dir_fd, name, child_rel, hashes, seen, sizes, depth):
    """Validate and descend into one directory inside a pre-seeded apps/dashboard tree."""
    if depth >= PRESEED_MAX_DEPTH:
        raise GenError('pre-seed tree exceeds depth limit')
    if child_rel not in PRESEED_ANCESTORS and not _is_preseed_relpath(child_rel + '/_'):
        raise GenError('pre-seed tree holds unexpected directory: ' + ascii(child_rel))
    before = len(hashes)
    sub_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        _walk_preseed_dir(sub_fd, child_rel, hashes, seen, sizes, depth + 1)
    finally:
        os.close(sub_fd)
    if len(hashes) == before:
        raise GenError('pre-seed tree holds empty directory: ' + ascii(child_rel))


def _scan_preseed_entry(dir_fd, name, child_rel, hashes, seen, sizes, depth):
    """Validate one directory entry inside a pre-seeded apps/dashboard tree without following links."""
    try:
        os.fsencode(child_rel).decode('utf-8')
    except UnicodeError as exc:
        raise GenError('pre-seed path is not UTF-8: ' + ascii(child_rel)) from exc
    st = os.lstat(name, dir_fd=dir_fd)
    if stat.S_ISLNK(st.st_mode):
        raise GenError('pre-seed tree holds a symlink: ' + ascii(child_rel))
    if stat.S_ISDIR(st.st_mode):
        _scan_preseed_dir(dir_fd, name, child_rel, hashes, seen, sizes, depth)
        return
    if not stat.S_ISREG(st.st_mode):
        raise GenError('pre-seed tree holds a non-regular file: ' + ascii(child_rel))
    if not _is_preseed_relpath(child_rel):
        raise GenError('pre-seed tree holds unexpected file: ' + ascii(child_rel))
    remaining = PRESEED_MAX_TOTAL_BYTES - sum(sizes)
    digest, mode, size = _read_preseed_file(dir_fd, name, child_rel, remaining)
    sizes.append(size)
    hashes.append((child_rel, digest, mode))


def _walk_preseed_dir(dir_fd, rel, hashes, seen, sizes, depth):
    """Recursively validate a pre-seeded apps/dashboard tree without following symlinks."""
    for name in _read_bounded_dir_names(dir_fd, seen):
        child_rel = rel + '/' + name if rel else name
        _scan_preseed_entry(dir_fd, name, child_rel, hashes, seen, sizes, depth)


def scan_preseed_tree(dest):
    """Validate an existing pre-seeded apps/dashboard holding only src/lib/{contract,fixtures}/ regular files."""
    parent = os.path.dirname(dest)
    for part in (os.path.dirname(parent), parent):
        if os.path.islink(part):
            raise GenError('a parent of the target is a link')
    try:
        root_fd = os.open(dest, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise GenError('target is a link or not a directory: ' + ascii(dest)) from exc
    hashes = []
    seen = []
    sizes = []
    try:
        _walk_preseed_dir(root_fd, '', hashes, seen, sizes, 0)
    finally:
        os.close(root_fd)
    if not hashes:
        raise GenError('apps/dashboard exists and has no GENERATOR.manifest; the first run needs it absent or pre-seeded with src/lib/{contract,fixtures}/')
    return hashes


def _lstat_or_none(path):
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None


def _preseed_inventory(dest):
    """Capture the scanner's complete allowed tree, including inode-bound files and directories."""
    files = scan_preseed_tree(dest)
    directory_paths = {''}
    for rel, _digest, _mode in files:
        parts = rel.split('/')
        directory_paths.update('/'.join(parts[:i]) for i in range(1, len(parts)))
    directories = []
    for rel in sorted(directory_paths, key=os.fsencode):
        fd = _open_existing_dir_chain_nofollow(dest, rel.split('/') if rel else [])
        try:
            st = os.fstat(fd)
            directories.append((rel, st.st_dev, st.st_ino, stat.S_IMODE(st.st_mode)))
        finally:
            os.close(fd)
    file_rows = []
    for rel, digest, mode in files:
        parts = rel.split('/')
        fd = _open_existing_dir_chain_nofollow(dest, parts[:-1])
        try:
            st = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != mode:
                raise GenError('pre-seed tree changed during inventory')
            file_rows.append((rel, digest, mode, st.st_size, st.st_dev, st.st_ino))
        finally:
            os.close(fd)
    return tuple(file_rows), tuple(directories)


def _publication_baseline(dest, allow_overlay):
    if allow_overlay:
        return ('overlay', _preseed_inventory(dest))
    parent = os.path.dirname(dest)
    st = _lstat_or_none(parent)
    identity = None if st is None else (st.st_dev, st.st_ino, st.st_mode)
    return ('absent', identity)


def _publication_restored(dest, baseline):
    if baseline[0] == 'overlay':
        return _preseed_inventory(dest) == baseline[1]
    if _lstat_or_none(dest) is not None:
        return False
    st = _lstat_or_none(os.path.dirname(dest))
    identity = None if st is None else (st.st_dev, st.st_ino, st.st_mode)
    return identity == baseline[1]


def _restore_failed_publication(dest, created_files, created_dirs, created_roots, publication_repo,
                                marker_identity, baseline, original):
    """Annotate the write failure and clear the marker only after exact baseline readback."""
    notes = []
    try:
        _rollback_created(dest, created_files, created_dirs, created_roots)
    except Exception as exc:
        notes.append('rollback raised ' + type(exc).__name__)
    if marker_identity is not None:
        try:
            if _publication_restored(dest, baseline):
                _clear_marker(publication_repo, marker_identity)
            else:
                notes.append('publication cleanup incomplete; marker retained')
        except Exception as exc:
            notes.append('publication readback or marker cleanup raised ' + type(exc).__name__)
    for note in notes:
        original.add_note(note)


def _open_existing_dir_chain_nofollow(dest, rel_parts):
    """Open each existing directory component below dest without following links; caller closes returned fd."""
    cur = os.open(dest, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for part in rel_parts:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=cur)
            old, cur = cur, nxt
            os.close(old)
    except BaseException:
        os.close(cur)
        raise
    return cur


def _cleanup_new_entry(name, is_dir, *, dir_fd):
    """Best-effort removal of a file or directory just created in the current step before tracking."""
    try:
        if is_dir:
            os.rmdir(name, dir_fd=dir_fd)
        else:
            os.unlink(name, dir_fd=dir_fd)
    except OSError:
        pass


def _marker_parent(repo):
    """Open the trusted checkout root, refusing a linked or writable-by-others parent."""
    fd = os.open(str(pathlib.Path(repo)), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if st.st_uid != os.getuid() or st.st_mode & 0o022:
            raise GenError('generator publication root is not owned and private to its writer')
    except BaseException:
        os.close(fd)
        raise
    return fd


def _marker_present(repo):
    fd = _marker_parent(repo)
    try:
        os.stat(PUBLICATION_MARKER, dir_fd=fd, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False
    finally:
        os.close(fd)


def _require_no_marker(repo):
    if _marker_present(repo):
        raise GenError('generator publication is incomplete; inspect the checkout before retry')


def _create_marker(repo):
    """An unrecorded marker remains on any post-creation fault and blocks a later run."""
    root_fd = _marker_parent(repo)
    try:
        fd = os.open(PUBLICATION_MARKER,
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=root_fd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
                raise GenError('generator publication marker has invalid identity')
            return st.st_dev, st.st_ino
        finally:
            os.close(fd)
    finally:
        os.close(root_fd)


def _clear_marker(repo, identity):
    root_fd = _marker_parent(repo)
    try:
        st = os.stat(PUBLICATION_MARKER, dir_fd=root_fd, follow_symlinks=False)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or (st.st_dev, st.st_ino) != identity:
            raise GenError('generator publication marker identity changed')
        os.unlink(PUBLICATION_MARKER, dir_fd=root_fd)
    finally:
        os.close(root_fd)


def _ensure_dir_step(cur, part, prefix, created_dirs):
    """Open or create one directory component below cur without following links, cleaning up on failed reopen."""
    created = False
    try:
        os.mkdir(part, 0o700, dir_fd=cur)
        created = True
    except FileExistsError:
        pass
    try:
        nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=cur)
    except BaseException:
        if created:
            _cleanup_new_entry(part, True, dir_fd=cur)
        raise
    prefix.append(part)
    if created:
        tracked = False
        try:
            if created_dirs is not None:
                st = os.fstat(nxt)
                created_dirs.append((tuple(prefix), st.st_dev, st.st_ino))
                tracked = True
            os.fchmod(nxt, 0o700)
        except BaseException:
            os.close(nxt)
            if not tracked:
                _cleanup_new_entry(part, True, dir_fd=cur)
            raise
    return nxt


def _open_dir_chain_nofollow(dest, rel_parts, created_dirs=None):
    """Open or create each directory component below dest without following links; caller closes returned fd."""
    cur = os.open(dest, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    prefix = []
    try:
        for part in rel_parts:
            nxt = _ensure_dir_step(cur, part, prefix, created_dirs)
            old, cur = cur, nxt
            os.close(old)
    except BaseException:
        os.close(cur)
        raise
    return cur


def _unlink_verified(dest, parts, dev, ino, is_dir):
    """Remove one newly created file or empty dir only if lstat matches its recorded (dev, ino) and type."""
    try:
        dir_fd = _open_existing_dir_chain_nofollow(dest, parts[:-1])
    except OSError:
        return
    try:
        st = os.lstat(parts[-1], dir_fd=dir_fd)
        want = stat.S_ISDIR(st.st_mode) if is_dir else stat.S_ISREG(st.st_mode)
        if want and st.st_dev == dev and st.st_ino == ino:
            if is_dir:
                os.rmdir(parts[-1], dir_fd=dir_fd)
            else:
                os.unlink(parts[-1], dir_fd=dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def _rollback_created(dest, created_files, created_dirs, created_roots):
    """Best-effort rollback of only verified newly created files and directories from a failed publication."""
    for parts, dev, ino in reversed(created_files):
        _unlink_verified(dest, parts, dev, ino, False)
    for parts, dev, ino in reversed(created_dirs):
        _unlink_verified(dest, parts, dev, ino, True)
    for path, dev, ino in reversed(created_roots):
        try:
            st = os.lstat(path)
            if stat.S_ISDIR(st.st_mode) and st.st_dev == dev and st.st_ino == ino:
                os.rmdir(path)
        except OSError:
            pass


def _verify_preseed_entries(dest, preseed):
    """Revalidate every pre-seeded file's regular type, non-executable mode, and SHA-256 without following links."""
    for rel, want_sha, want_mode in preseed:
        msg = 'pre-seed file changed during overlay: ' + ascii(rel)
        parts = rel.split('/')
        try:
            dir_fd = _open_existing_dir_chain_nofollow(dest, parts[:-1])
        except OSError as exc:
            raise GenError(msg) from exc
        try:
            got_sha, got_mode, _size = _read_preseed_file(dir_fd, parts[-1], rel, MAX_FILE)
        except (OSError, GenError) as exc:
            raise GenError(msg) from exc
        finally:
            os.close(dir_fd)
        if got_sha != want_sha or got_mode != want_mode:
            raise GenError(msg)


def _write_file_at(dest, rel, data, mode, created_files, created_dirs):
    """Create one new regular file under dest without following links and record its verified (dev, ino)."""
    parts = rel.split('/')
    dir_fd = _open_dir_chain_nofollow(dest, parts[:-1], created_dirs)
    try:
        fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=dir_fd)
        try:
            st = os.fstat(fd)
            created_files.append((tuple(parts), st.st_dev, st.st_ino))
        except BaseException:
            os.close(fd)
            _cleanup_new_entry(parts[-1], False, dir_fd=dir_fd)
            raise
    finally:
        os.close(dir_fd)
    with os.fdopen(fd, 'wb') as fh:
        fh.write(data)
        os.fchmod(fh.fileno(), mode)


def _check_overlay_collisions(dest, entries, preseed):
    """Fail closed when any generated or record path collides with an existing entry or nests beneath a pre-seeded file."""
    preseed_paths = {p for p, _sha, _mode in preseed}
    for rel in [e[0] for e in entries] + list(RECORD_FILES):
        parts = rel.split('/')
        ancestors = ['/'.join(parts[:i]) for i in range(1, len(parts))]
        if rel in preseed_paths or any(a in preseed_paths for a in ancestors) or os.path.lexists(os.path.join(dest, *parts)):
            raise GenError('generated path collides with existing path: ' + ascii(rel))


def _open_fresh_dir(name, fds, parent_fd=None):
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
    fds.append(fd)
    return fd


def _close_fresh_dirs(fds, original=None):
    """Release each fd once and keep a fresh control exit active while remaining fds close."""
    while fds:
        fd = fds.pop()
        try:
            os.close(fd)
        except BaseException as exc:
            if original is None:
                # The publication handler owns any remaining descriptors after the first failure.
                raise
            if isinstance(exc, Exception):
                original.add_note('fresh directory close raised ' + type(exc).__name__)
                continue
            _close_fresh_dirs(fds, exc)
            raise


def _fresh_dir_identity(info):
    return info.st_dev, info.st_ino, info.st_uid


def _owned_fresh_dir(fd, path):
    info = os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        raise GenError('fresh directory has invalid identity: ' + ascii(path))
    return info


def _record_fresh_root(path, name, parent_fd, fresh):
    fds, created, pending = fresh
    fd = _open_fresh_dir(name, fds, parent_fd)
    info = _owned_fresh_dir(fd, path)
    created.append((path, info.st_dev, info.st_ino))
    pending.pop()
    return fd, _fresh_dir_identity(info)


def _finish_fresh_root(path, name, parent_fd, parent_identity, fresh):
    _fds, _created, pending = fresh
    pending.append((path, name, parent_fd, parent_identity))
    fd, identity = _record_fresh_root(path, name, parent_fd, fresh)
    named = os.lstat(name, dir_fd=parent_fd)
    if not stat.S_ISDIR(named.st_mode) or _fresh_dir_identity(named) != identity:
        raise GenError('fresh directory identity changed: ' + ascii(path))
    os.fchmod(fd, 0o700)
    return fd, identity


def _recover_fresh_roots(fresh, original):
    """Reacquire a pending receipt once under the same parent and release all descriptors."""
    fds, _created, pending = fresh
    try:
        if pending:
            path, name, parent_fd, identity = pending[-1]
            info = os.fstat(parent_fd)
            if not stat.S_ISDIR(info.st_mode) or _fresh_dir_identity(info) != identity:
                raise GenError('fresh directory recovery parent changed: ' + ascii(path))
            _record_fresh_root(path, name, parent_fd, fresh)
    except Exception as exc:
        original.add_note('fresh directory identity recovery raised ' + type(exc).__name__)
    except BaseException as exc:
        _close_fresh_dirs(fds, exc)
        raise
    _close_fresh_dirs(fds, original)


def _open_fresh_ancestors(directory, fds):
    """Create only the absent steps of a trusted markerless helper's ancestor path."""
    ancestor = pathlib.Path(directory)
    missing = []
    while _lstat_or_none(ancestor) is None:
        if ancestor.name in ('', '.', '..'):
            raise GenError('invalid fresh destination ancestor: ' + ascii(str(ancestor)))
        missing.append(ancestor.name)
        ancestor = ancestor.parent
    fd = _open_fresh_dir(str(ancestor), fds)
    for name in reversed(missing):
        os.mkdir(name, 0o700, dir_fd=fd)
        fd = _open_fresh_dir(name, fds, fd)
        _owned_fresh_dir(fd, name)
        os.fchmod(fd, 0o700)
    return fd


def _create_fresh_dest(dest, parent, fresh, allow_ancestors):
    """Only directories exclusively created by this call receive a receipt and a mode change."""
    fds, _created, _pending = fresh
    parent_name = pathlib.Path(parent).name or '.'
    grandparent = os.path.dirname(parent) or '.'
    if allow_ancestors:
        grandparent_fd = _open_fresh_ancestors(grandparent, fds)
    else:
        grandparent_fd = _open_fresh_dir(grandparent, fds)
    grandparent_identity = _fresh_dir_identity(os.fstat(grandparent_fd))
    try:
        os.mkdir(parent_name, 0o700, dir_fd=grandparent_fd)
    except FileExistsError:
        parent_fd = _open_fresh_dir(parent_name, fds, grandparent_fd)
        parent_identity = _fresh_dir_identity(os.fstat(parent_fd))
    else:
        parent_fd, parent_identity = _finish_fresh_root(parent, parent_name, grandparent_fd, grandparent_identity, fresh)
    dest_name = pathlib.Path(dest).name
    os.mkdir(dest_name, 0o700, dir_fd=parent_fd)
    _finish_fresh_root(dest, dest_name, parent_fd, parent_identity, fresh)


def _prepare_copy_dest(dest, entries, allow_overlay, expected_preseed, fresh, allow_ancestors):
    """Prepare dest for generated files; returns pre-seed entries when overlaying, or None."""
    parent = os.path.dirname(dest)
    for part in (os.path.dirname(parent), parent):
        if os.path.islink(part):
            raise GenError('a parent of the target is a link')
    if allow_overlay:
        if not os.path.lexists(dest):
            raise GenError('pre-seed target disappeared before overlay: ' + ascii(dest))
        preseed = scan_preseed_tree(dest)
        if expected_preseed is not None and preseed != expected_preseed:
            raise GenError('pre-seed tree changed before overlay')
        _check_overlay_collisions(dest, entries, preseed)
        return preseed
    if os.path.lexists(dest):
        raise GenError('target exists: ' + ascii(dest))
    _create_fresh_dest(dest, parent, fresh, allow_ancestors)
    return None


def copy_generated(src_root, entries, dest, allow_overlay=False, expected_preseed=None, records=(), publication_repo=None):
    """Write generated files; completion records require a marker-bound first publication."""
    dest = str(pathlib.Path(dest))
    if any(rel in RECORD_FILES for rel, _sha, _size, _mode in entries):
        raise GenError('completion record names cannot be generated entries')
    if records:
        names = [name for name, _data in records]
        if (publication_repo is None or names != [GENERATOR_MANIFEST, GENERATOR_MD]
                or os.path.abspath(dest) != os.path.join(os.path.abspath(publication_repo), TARGET)):
            raise GenError('completion records require a marker-bound dashboard publication')
    elif publication_repo is not None:
        raise GenError('marker-bound publication requires both completion records')
    baseline = None
    marker_identity = None
    if publication_repo is not None:
        _require_no_marker(publication_repo)
        baseline = _publication_baseline(dest, allow_overlay)
        marker_identity = _create_marker(publication_repo)
    created_files = []
    created_dirs = []
    fresh_fds, created_roots, pending_root = [], [], []
    fresh = fresh_fds, created_roots, pending_root
    try:
        preseed = _prepare_copy_dest(dest, entries, allow_overlay, expected_preseed, fresh, publication_repo is None)
        _close_fresh_dirs(fresh_fds)
        for rel, sha, _size, mode in entries:
            data = pathlib.Path(src_root, *rel.split('/')).read_bytes()
            if sha256_hex(data) != sha:
                raise GenError('a generated file changed while it was copied: ' + ascii(rel))
            _write_file_at(dest, rel, data, int(mode, 8), created_files, created_dirs)
        for rec_name, rec_data in records:
            _write_file_at(dest, rec_name, rec_data, 0o644, created_files, created_dirs)
        if preseed is not None:
            _verify_preseed_entries(dest, preseed)
    except BaseException as original:
        _recover_fresh_roots(fresh, original)
        _restore_failed_publication(dest, created_files, created_dirs, created_roots, publication_repo,
                                    marker_identity, baseline, original)
        raise
    if marker_identity is not None:
        # Terminal commit-point attempt: an interrupt here must never enter rollback.
        _clear_marker(publication_repo, marker_identity)


def _read_committed_manifest(app):
    try:
        raw_manifest = _read_app_file(str(app), GENERATOR_MANIFEST)
        if raw_manifest is None:
            raise GenError('not a regular file')
        committed_text = raw_manifest.decode('utf-8')
    except (GenError, OSError, UnicodeDecodeError) as exc:
        raise GenError('cannot read the committed manifest: %s' % exc) from exc
    committed_headers, committed = parse_manifest(committed_text)
    if render_manifest(committed_headers, [(p, v[0], v[1], v[2]) for p, v in committed.items()]) != committed_text:
        raise GenError('the committed manifest is not in the canonical form the generator writes')
    return committed_headers, committed


def _read_committed_record(app):
    try:
        record = _read_app_file(str(app), GENERATOR_MD)
    except (GenError, OSError) as exc:
        raise GenError('cannot read GENERATOR.md: %s' % exc) from exc
    if record is None:
        raise GenError('GENERATOR.md is missing from apps/dashboard')
    return record


def _check_seed_mode(app, cache_only):
    headers, _ = _read_committed_manifest(app)
    node = _manifest_node(headers)
    if node is None:
        raise GenError('the committed manifest has an invalid Node header')
    version = node.group(1)
    record = _read_committed_record(app)
    if record == generator_md(version, cache_only).encode():
        return
    if record == generator_md(version, not cache_only).encode():
        if cache_only:
            raise GenError('GENERATOR.md records legacy mode; use a fresh reviewed checkout for a strict seed')
        raise GenError('GENERATOR.md records cache-only mode; rerun with ' + GENERATOR_RUN_COMMAND + ' ' + CACHE_ONLY_OPTION)
    raise GenError('GENERATOR.md does not match the generator record')


def _verify_committed_records(app, headers, entries, node_version, out, cache_only):
    """Verify both GENERATOR.manifest and GENERATOR.md on subsequent runs via bounded no-follow reads."""
    _require_no_marker(str(app.parent.parent))
    committed_headers, committed = _read_committed_manifest(app)
    diffs = compare_manifests(committed_headers, committed, headers, entries_dict(entries))
    if diffs:
        out.write('FAIL the generator output differs from the committed manifest\n')
        for d in diffs:
            out.write('  ' + d + '\n')
        return 1
    if _read_committed_record(app) != generator_md(node_version, cache_only).encode():
        raise GenError('GENERATOR.md does not match the generator record')
    out.write('OK the generator output equals the committed manifest (%d files)\n' % len(entries))
    return 0


def _check_publication_app(app):
    """Refuse linked or non-directory components before checking anything beneath them."""
    for component in (app.parent, app):
        st = _lstat_or_none(component)
        if st is None:
            return
        if not stat.S_ISDIR(st.st_mode):
            raise GenError('generator publication path is a link or not a directory: ' + ascii(str(component)))


def run_generator(repo, ctx, out, cache_only=False):
    """The `run` command. Returns the exit status."""
    if type(cache_only) is not bool:
        raise GenError('cache-only mode must be a boolean')
    _require_no_marker(repo)
    app = pathlib.Path(repo) / TARGET
    _check_publication_app(app)
    manifest_path = app / GENERATOR_MANIFEST
    app_exists = os.path.lexists(app)
    first = not app_exists
    overlay = False
    preseed = None
    if app_exists and not os.path.lexists(manifest_path):
        preseed = scan_preseed_tree(str(app))
        first = True
        overlay = True
    if not first:
        _check_seed_mode(app, cache_only)
    tarballs = _verified_fixed_cache() if cache_only else verified_tarballs(ctx.fetch, ctx.cache)
    from tools.dashboard import box
    with box.owned_signals():
        scratch = ctx.new_scratch()
        try:
            headers, entries = generate_once(ctx, scratch, 'a', tarballs)
            if first:
                headers2, entries2 = generate_once(ctx, scratch, 'b', tarballs)
                diffs = compare_manifests(headers, entries_dict(entries), headers2, entries_dict(entries2))
                if diffs:
                    out.write('FAIL the two runs differ; nothing was written\n')
                    for d in diffs:
                        out.write('  ' + d + '\n')
                    return 1
                records = (
                    (GENERATOR_MANIFEST, render_manifest(headers, entries).encode()),
                    (GENERATOR_MD, generator_md(ctx.node_version, cache_only).encode()),
                )
                box.refuse_when_stopped()                # nothing is written after a signal; one that comes now lets the writing finish
                copy_generated(os.path.join(scratch, 'work-a', TARGET), entries, str(app), overlay, preseed, records, repo)
                out.write('OK first run: %d files, GENERATOR.manifest and GENERATOR.md written to apps/dashboard\n' % len(entries))
                return 0
            return _verify_committed_records(app, headers, entries, ctx.node_version, out, cache_only)
        finally:
            if not ctx.remove_scratch(scratch):
                out.write('NOTICE Podman did not confirm the removal of the generator box; the next box.py start removes it (its reaper)\n')


# ---------------------------------------------------------------------------------------
# commit-check
# ---------------------------------------------------------------------------------------

def git_run(repo, args):
    from tools.dashboard import box
    return box.run_command(box.git_command(repo, args), timeout=60)


def git_lines(repo, args):
    status, out, err = git_run(repo, args)
    if status != 0:
        raise CannotCheck('git %s failed (%d): %s' % (args[0], status, err[:200].decode('utf-8', 'replace')))
    return out


def read_tracked(repo, rev):
    """Index or commit entries under apps/dashboard and at the reserved publication marker."""
    unmerged = []
    tracked = {}
    if rev is None:
        raw = git_lines(repo, ['ls-files', '-s', '-z', '--', TARGET, PUBLICATION_MARKER])
    else:
        raw = git_lines(repo, ['ls-tree', '-r', '-z', rev, '--', TARGET, PUBLICATION_MARKER])
    for rec in raw.split(b'\0'):
        if not rec:
            continue
        meta, _, path = rec.partition(b'\t')
        fields = meta.decode().split()
        name = path.decode('utf-8', 'surrogateescape')
        if rev is None:
            mode, oid, stage = fields
            if stage != '0':
                unmerged.append(name)
                continue
        else:
            mode, _kind, oid = fields
        tracked[name] = (mode, oid)
    return tracked, unmerged


GITLINK_MODE = '160000'


def mode_problem(record, mode, rev):
    return 'mode differs: %s (a record file is 100644, %s %s)' % (record, 'staged' if rev is None else 'committed', mode)


def _working_tree_marker_present(repo):
    """Inspect the marker in an admitted Git subject whose checkout path is stable."""
    root = pathlib.Path(repo)
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise GenError('generator publication root is not owned and private to its writer')
    if not os.access(root, os.R_OK):
        raise PermissionError('generator publication root is not readable')
    try:
        (root / PUBLICATION_MARKER).lstat()
    except FileNotFoundError:
        return False
    return True


def commit_check(repo, rev=None):
    """Problems (empty = the generator output is committed exactly as its manifest says). Everything is read from git objects: the
    staged blobs of the index (rev None) or the commit rev, never from the working tree; the staged manifest is the one judged and
    must equal the working-tree copy byte for byte. Fails closed: git trouble raises CannotCheck, a bad manifest raises GenError."""
    prefix = 'apps/dashboard/'
    problems = []
    tracked, unmerged = read_tracked(repo, rev)
    problems.extend('unmerged index entry: ' + ascii(p) for p in unmerged)
    if _working_tree_marker_present(repo):
        problems.append('generator publication is incomplete in the working tree')
    marker_paths = tuple(tracked) + tuple(unmerged)
    if any(p == PUBLICATION_MARKER or p.startswith(PUBLICATION_MARKER + '/') for p in marker_paths):
        problems.append('generator publication marker is ' + ('staged' if rev is None else 'in the commit'))
    rel_tracked = {p[len(prefix):]: v for p, v in tracked.items() if p.startswith(prefix)}
    where = 'staged' if rev is None else 'in the commit'
    if GENERATOR_MANIFEST not in rel_tracked:
        return problems + ['GENERATOR.manifest is not %s' % where]
    mode_problems = _record_mode_problems(rel_tracked, rev)
    if rel_tracked[GENERATOR_MANIFEST][0] == GITLINK_MODE:
        return problems + mode_problems
    manifest_blob = git_lines(repo, ['cat-file', 'blob', rel_tracked[GENERATOR_MANIFEST][1]])
    headers, manifest = parse_manifest(_manifest_text(manifest_blob))
    node = _manifest_node(headers)
    # the manifest is held to what r11 fixes about it: the generator's headers and exactly the 38 Appendix B paths (so no glob, no
    # empty manifest, no swapped or hand-added path), whatever the git objects hold
    problems.extend(manifest_content_problems(headers, manifest))
    if GENERATOR_MD not in rel_tracked:
        problems.append('GENERATOR.md is not %s' % where)
    problems.extend(mode_problems)
    if rev is None:
        _index_problems(repo, manifest_blob, manifest, rel_tracked, problems)
    _manifest_content_problems(repo, manifest, rel_tracked, rev, problems)
    _record_problems(repo, manifest, rel_tracked, node, problems)
    return problems


def _record_mode_problems(rel_tracked, rev):
    """The record files are plain, non-executable files in both modes: a symlink whose target is the exact text has the right blob and
    checks out as a link (or not at all), and an executable record is not what the generator writes. The modes are read before any
    blob: a gitlink (160000) names a commit of another repository, no blob can be read for it, and it is the mode FAIL it is, not a
    git failure."""
    return [mode_problem(r, rel_tracked[r][0], rev) for r in RECORD_FILES if r in rel_tracked and rel_tracked[r][0] != '100644']


def _manifest_text(manifest_blob):
    """The staged manifest as text; one that is not UTF-8 is refused."""
    try:
        return manifest_blob.decode('utf-8')
    except UnicodeDecodeError:
        raise GenError('the staged manifest is not UTF-8')


def _record_problems(repo, manifest, rel_tracked, node, problems):
    """GENERATOR.md is the record the generator writes (for the manifest's Node), and nothing else is tracked outside the manifest."""
    if node is not None and GENERATOR_MD in rel_tracked and rel_tracked[GENERATOR_MD][0] != GITLINK_MODE:
        record = git_lines(repo, ['cat-file', 'blob', rel_tracked[GENERATOR_MD][1]])
        version = node.group(1)
        if record not in (generator_md(version).encode(), generator_md(version, True).encode()):
            problems.append('GENERATOR.md is not the record the generator writes')
    for path in sorted(rel_tracked):
        if path in manifest or path in RECORD_FILES:
            continue
        if _is_preseed_relpath(path) and rel_tracked[path][0] == '100644':
            continue
        problems.append('tracked path outside the manifest: ' + ascii(path))


def _index_problems(repo, manifest_blob, manifest, rel_tracked, problems):
    """The staged-index side of the check: the staged manifest equals the working-tree copy, and every manifest path is tracked."""
    try:
        working = pathlib.Path(repo, 'apps', 'dashboard', GENERATOR_MANIFEST).read_bytes()
    except OSError:
        working = None
    if working != manifest_blob:
        problems.append('the staged GENERATOR.manifest differs from the working-tree copy')
    # every manifest path is compared with what the index lists, as a plain string: never as a git pathspec, which would match
    # a glob or a directory name and say nothing for a path that is not tracked
    problems.extend('manifest path is not tracked: ' + ascii(p) for p in sorted(manifest, key=path_key) if p not in rel_tracked)
    # A manifest path that the index does not hold but the working tree does is untracked or ignored (a global excludes file may
    # ignore it). No `git status` here: it refreshes the index and runs the repository's own filters, which this check never
    # lets run; the working tree is only looked at with lstat, and every content comes from git objects.
    for rel in sorted(manifest):
        if rel not in rel_tracked and os.path.lexists(os.path.join(repo, 'apps', 'dashboard', rel)):
            problems.append('untracked or ignored manifest path: ' + ascii(rel))


def _manifest_content_problems(repo, manifest, rel_tracked, rev, problems):
    """Each manifest entry against the tracked blob: the path is there, its mode and its content are the manifest's."""
    for path, (sha, size, mode) in sorted(manifest.items(), key=lambda kv: path_key(kv[0])):
        got = rel_tracked.get(path)
        if got is None:
            if rev is not None:
                problems.append('manifest path is not in the commit: ' + ascii(path))
            continue
        git_mode, oid = got
        if git_mode != ('100755' if mode == '755' else '100644'):
            problems.append('mode differs: %s (manifest %s, committed %s)' % (ascii(path), mode, git_mode))
        if git_mode == GITLINK_MODE:
            continue            # not a blob: the mode problem above is the whole finding
        data = git_lines(repo, ['cat-file', 'blob', oid])
        if sha256_hex(data) != sha or len(data) != size:
            problems.append('content differs: ' + ascii(path))


# ---------------------------------------------------------------------------------------
# Records: GENERATOR.md and the DEVIATIONS.md skeleton (the register format gate.py reads)
# ---------------------------------------------------------------------------------------

def generator_md(node_version, cache_only=False):
    command = GENERATOR_RUN_COMMAND + ' ' + CACHE_ONLY_OPTION if cache_only else GENERATOR_RUN_COMMAND
    return '\n'.join([
        '# Generator record',
        '',
        'This directory was produced by `sv create`, run by the repository generator and not by hand. Everything the generator',
        'wrote is listed in `GENERATOR.manifest` (path, size, mode, sha256); every later change is a row of `DEVIATIONS.md`.',
        '',
        '## Recorded command sequence',
        '',
        '```',
        command,
        '```',
        '',
        'The generator itself (two files, both self-contained bundles with no install scripts, checked by sha512 before',
        'extraction, run in a box with no network and an empty work directory):',
        '',
        '- `sv` %s, `%s`, git tag `%s` (commit `%s`)' % (SV_VERSION, SV_SRI, SV_TAG, SV_TAG_COMMIT),
        '- `@sveltejs/sv-utils` %s, `%s`' % (UTILS_VERSION, UTILS_SRI),
        '- Node %s (LTS %s); umask 022; modes normalised to 644 or 755' % (node_version, NODE_LTS),
        '',
        'The version of the tool is carried by these two integrity values. The generated README quotes `npx sv@%s create`;'
        % SV_VERSION,
        'that is not what ran.',
        '',
        '## Argument vector',
        '',
        '```',
        ARGV_TEXT,
        '```',
        '',
    ])


# (id, kind, file, change, reason). Kinds: add, edit, remove, note. One row per ID (gate.py fails a repeated ID), so a departure
# that touches several files has one lettered row per file (D11a, D11b). Every row of a path holds that path's final blob hash.
# D18 (svelte-docs/) is PR 3's row; D16 names the records, which need no row.
DEPARTURES = (
    ('D1', 'edit', VITE_CONFIG, '`experimental: { async: true }` in `sveltekit({ compilerOptions })`; no `svelte.config.*`', 'PRD async; Kit 3 location'),
    ('D2', 'add', 'src/routes/+layout.ts', '`export const ssr = false;`', 'SPA, Tauri guide'),
    ('D3', 'edit', VITE_CONFIG, "`adapter({ fallback: 'index.html' })`", 'Tauri `frontendDist` entry; nothing prerendered'),
    ('D4', 'edit', VITE_CONFIG, 'WebKit instance beside Chromium in the `client` project', 'PRD two engines'),
    ('D5', 'edit', PACKAGE_JSON, '`@sveltejs/mcp` exact devDependency (0.1.31)', 'local installed MCP'),
    ('D6', 'edit', '.mcp.json', 'whole file: `mcpServers.svelte` runs `/usr/bin/python3 -I -B ../../tools/dashboard/box.py mcp`, no `env`',
     'no runner, no search-path lookup; the server runs in the box'),
    ('D7', 'edit', 'AGENTS.md', 'plain-text precedence lines first and one line `@../../AGENTS.md`', 'root `AGENTS.md` wins; `.claude/CLAUDE.md` exists'),
    ('D8', 'edit', PACKAGE_JSON, 'every range exact, lockstep `playwright` = `@playwright/test`, `vitest` = `@vitest/browser-playwright`', 'PRD exact pins'),
    ('D9', 'edit', PACKAGE_JSON, '`test:e2e` = `playwright test`', 'install is separate; browsers from our own image'),
    ('D10', 'edit', '.prettierignore', 'add `/.claude/`', 'vendored Markdown fails `prettier --check`'),
    ('D11a', 'edit', '.claude/skills/svelte-code-writer/SKILL.md', 'each `npx @sveltejs/mcp` call becomes the exact `box.py mcp-cli` form', 'they tell the agent to fetch unpinned code'),
    ('D11b', 'edit', '.claude/agents/svelte-file-editor.md', 'each `npx @sveltejs/mcp` call becomes the exact `box.py mcp-cli` form', 'they tell the agent to fetch unpinned code'),
    ('D12a', 'edit', 'eslint.config.js', PRETTIER_NOTE, NO_INSTALL_NOTE),
    ('D12b', 'edit', 'tsconfig.json', PRETTIER_NOTE, NO_INSTALL_NOTE),
    ('D12c', 'edit', 'src/lib/vitest-examples/Welcome.svelte.spec.ts', PRETTIER_NOTE, NO_INSTALL_NOTE),
    ('D12d', 'edit', VITE_CONFIG, PRETTIER_NOTE, NO_INSTALL_NOTE),
    ('D14', 'edit', PACKAGE_JSON, '`engines` {node: 26.13.1, npm: 11.20.0}; remove `prepare`', 'engine-strict; root scripts are forbidden'),
    ('D15', 'edit', NPMRC, 'exactly the eleven lines of the closed list', 'local installs match CI'),
    ('D17', 'remove', '.vscode/extensions.json', 'removed', 'extensions run `node_modules` code on the host'),
    ('D19', 'note', '-', 'the `ai` topic is omitted, so `list-sections` differs from stock', 'instruction-shaped text about the tool itself'),
    ('D20', 'note', '-', '`playground-link` and every MCP Apps item are removed by the launcher stdio filter', 'the client may frame svelte.dev'),
    ('D21', 'add', 'playwright-image.lock', 'data for our own browser image', 'the image is built locally, its pin is reproducible content'),
    ('D22', 'note', '-', 'the cooldown rule has one named exception: the svelte.dev commit 22418bc', 'operator decision 9'),
)

REGISTER_COLUMNS = ('ID', 'Kind', 'File', 'Change', 'Reason', 'Manifest sha256', 'Committed sha256')


def d8_change(package_json_text):
    """The D8 Change cell: `name: <generated range>` for every dependency of the generated package.json, separated by <br>."""
    import json
    obj = json.loads(package_json_text)
    items = []
    for section in ('dependencies', 'devDependencies', 'optionalDependencies'):
        for name, spec in sorted((obj.get(section) or {}).items()):
            items.append('%s: %s' % (name, spec))
    return '<br>'.join(items)


def render_table(columns, rows):
    """A Markdown table padded the way prettier writes it (left aligned, widths from the widest cell)."""
    cells = [[str(c).replace('|', '\\|') for c in row] for row in rows]
    widths = [max(3, len(columns[i]), *(len(r[i]) for r in cells)) if cells else max(3, len(columns[i])) for i in range(len(columns))]

    def line(values):
        return '| ' + ' | '.join(v.ljust(w) for v, w in zip(values, widths)) + ' |'

    return '\n'.join([line(columns), '| ' + ' | '.join('-' * w for w in widths) + ' |'] + [line(r) for r in cells]) + '\n'


def _read_app_file(app_dir, relative):
    """Read a bounded regular app file without following a link in any path component; None when absent."""
    parts = relative.split('/')
    try:
        directory = os.open(app_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise GenError('register app path contains a link or invalid directory') from exc
    directories = [directory]
    try:
        for part in parts[:-1]:
            try:
                directory = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            except FileNotFoundError:
                return None
            except OSError as exc:
                raise GenError('register path contains a link or invalid directory: ' + ascii(relative)) from exc
            directories.append(directory)
        try:
            fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise GenError('register path contains a link or invalid file: ' + ascii(relative)) from exc
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
            with os.fdopen(fd, 'rb', closefd=False) as fh:
                data = fh.read(MAX_FILE + 1)
        finally:
            os.close(fd)
        if len(data) > MAX_FILE:
            raise GenError('register file too large: ' + ascii(relative))
        return data
    finally:
        for fd in directories:
            os.close(fd)


def _read_app_records(app_dir):
    """(manifest, package.json text) of the app directory; empty or None for what is not there."""
    manifest = {}
    package_text = None
    if app_dir is not None:
        mdata = _read_app_file(app_dir, GENERATOR_MANIFEST)
        if mdata is not None:
            _, manifest = parse_manifest(mdata.decode('utf-8'))
        pdata = _read_app_file(app_dir, PACKAGE_JSON)
        if pdata is not None:
            package_text = pdata.decode('utf-8')
    return manifest, package_text


def _committed_hash(app_dir, kind, path):
    """The sha256 of the file a departure of kind add or edit names, or '' when there is no regular file for it."""
    if app_dir is None or kind not in ('add', 'edit'):
        return ''
    data = _read_app_file(app_dir, path)
    return sha256_hex(data) if data is not None else ''


def register_skeleton(app_dir=None):
    """DEVIATIONS.md text: the table gate.py register reads (ID, Kind, File, Change, Reason, hashes). Hashes come from app_dir if given."""
    manifest, package_text = _read_app_records(app_dir)
    rows = []
    for rid, kind, path, change, reason in DEPARTURES:
        if rid == 'D8' and package_text is not None:
            change = d8_change(package_text) or change
        committed = _committed_hash(app_dir, kind, path)
        rows.append((rid, kind, '`%s`' % path if path != '-' else '-', change, reason,
                     manifest.get(path, ('',))[0] if path in manifest else '', committed))
    return '\n'.join([
        '# Deviations',
        '',
        'Every departure from the generator output, in the order it was applied. `GENERATOR.manifest` records the generated',
        'files; a row of kind `add`, `edit` or `remove` names a path, a row of kind `note` names none and excuses none.',
        '',
        render_table(REGISTER_COLUMNS, rows),
    ])


# ---------------------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------------------

def build_parser():
    p = argparse.ArgumentParser(prog='generate.py', allow_abbrev=False)
    sub = p.add_subparsers(dest='command', required=True)
    r = sub.add_parser('run', allow_abbrev=False)
    # These were unambiguous prefixes before the cache-only option was added.
    r.add_argument('--h', '--he', '--hel', action='help', help=argparse.SUPPRESS)
    r.add_argument('--repo', '--r', '--re', '--rep', dest='repo', default=None,
                   help="assert this script's checkout (to publish elsewhere, run the reviewed script from that checkout)")
    cache = r.add_mutually_exclusive_group()
    cache.add_argument('--cache', '--c', '--ca', '--cac', '--cach', dest='cache', default=None,
                       help='directory holding the two tarballs (still hash-checked)')
    cache.add_argument(CACHE_ONLY_OPTION, action='store_true', help='read both pinned tarballs from the fixed private local cache')
    r.add_argument('--image-id', '--i', '--im', '--ima', '--imag', '--image', '--image-', '--image-i', dest='image_id',
                   default=None, help='the 64-hex local image ID (default: images.json userspace)')
    c = sub.add_parser('commit-check')
    c.add_argument('--repo', default=str(REPO_ROOT))
    c.add_argument('--rev', default=None, help='check a commit instead of the index')
    sub.add_parser('record', help='print the legacy GENERATOR.md preview', description='Print the legacy GENERATOR.md preview.')
    g = sub.add_parser('register')
    g.add_argument('--app', default=None)
    return p


def default_context(args):
    from tools.dashboard import images, toolchain
    node_dir = str(toolchain.node_dir())
    image_id = args.image_id or images.local_record('userspace')['id']
    from tools.dashboard import box
    return Context(node_dir, image_id, toolchain.NODE_VERSION, persistent=box.default_persistent(), cache=args.cache)


def _run_commit_check(args, out):
    """The `commit-check` command. Returns the exit status."""
    from tools.dashboard import box
    # git runs only in a normalised absolute repository the lane owns; a checkout given by --repo is recorded as a subject
    # of this judgment (read only: box.git_subject refuses the sandbox home, a link, a home directory and a Podman store)
    problems = commit_check(box.git_subject(os.path.abspath(args.repo)), args.rev)
    for p in problems:
        out.write('FAIL commit-check: %s\n' % p)
    if not problems:
        out.write('OK the generator output is committed exactly as the manifest says\n')
    return 1 if problems else 0


RUN_REPO_MESSAGE = "--repo must name this script's checkout; to publish elsewhere, run the reviewed script from that checkout"


def _check_run_repo(repo):
    """Validate an optional checkout spelling; production uses REPO_ROOT for publication."""
    try:
        selected = pathlib.Path(repo).lstat()
    except (FileNotFoundError, NotADirectoryError) as exc:
        raise GenError(RUN_REPO_MESSAGE) from exc
    expected = REPO_ROOT.lstat()
    same_directory = (selected.st_dev, selected.st_ino) == (expected.st_dev, expected.st_ino)
    if not (stat.S_ISDIR(selected.st_mode) and stat.S_ISDIR(expected.st_mode) and same_directory):
        raise GenError(RUN_REPO_MESSAGE)


def _cli_repo(args):
    repo = args.repo if args.command in ('run', 'commit-check') else None
    if args.command == 'run' and repo is not None and (not repo or '\0' in repo):
        raise GenError(RUN_REPO_MESSAGE)
    return repo


def _run_generator_command(args, context, out):
    if args.repo is not None:
        _check_run_repo(args.repo)
    # Check before context setup here, and in run_generator for direct callers.
    _check_publication_app(REPO_ROOT / TARGET)
    ctx = context if context is not None else default_context(args)
    return run_generator(str(REPO_ROOT), ctx, out, args.cache_only)


def _say_stopped(out, text):
    """The last line after a signal. When the terminal is gone the stream is closed: Python's own flush at the exit would change the status."""
    try:
        out.write(text)
        out.flush()
    except OSError:
        try:
            out.close()
        except OSError:
            return


def main(argv=None, stdout=None, context=None):
    out = stdout if stdout is not None else sys.stdout
    args = build_parser().parse_args(argv)
    from tools.dashboard import box
    try:
        repo = _cli_repo(args)
        cache = args.cache if args.command == 'run' else None
        app = args.app if args.command == 'register' else None
        paths = [REPO_ROOT, __file__, os.getcwd(), repo, cache, app]
        box.refuse_in_sandbox(*(p for p in paths if p is not None))
        if args.command == 'record':
            from tools.dashboard import toolchain
            out.write(generator_md(toolchain.NODE_VERSION))
            return 0
        if args.command == 'register':
            out.write(register_skeleton(args.app))
            return 0
        if args.command == 'run':
            return _run_generator_command(args, context, out)
        if args.command == 'commit-check':
            return _run_commit_check(args, out)
    except GenError as exc:
        out.write('FAIL %s\n' % str(exc).replace('\n', ' '))
        return 1
    except box.Stopped as exc:
        _say_stopped(out, 'STOPPED %s\n' % str(exc).replace('\n', ' '))
        return exc.status
    except CannotCheck as exc:
        out.write('CANNOT-CHECK %s\n' % str(exc).replace('\n', ' '))
        return 2
    except Exception as exc:        # a lane error (CheckError, BoxError, OSError): never a pass
        out.write('CANNOT-CHECK %s: %s\n' % (type(exc).__name__, str(exc).replace('\n', ' ')[:300]))
        return 2
    return 2


if __name__ == '__main__':
    sys.exit(main())
