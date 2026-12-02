#!/usr/bin/python3 -I -B
"""Dashboard gate judges: agent-config, exact-pins, workflow-pin, register, svelte-docs,
tree-inventory and plan.

Run as `/usr/bin/python3 -I -B tools/dashboard/gate.py <command> ...` from the base branch.
Exit 0 pass, 1 policy violation (all printed), 2 could not check. Every output line that
reports a failure starts with the fixed prefix `FAIL ` and prints paths through `ascii()`,
so a hostile path cannot start an `::error::` workflow command at the start of a line.

A judge reads a tree through one small interface (`Tree`): git objects of a revision (the
mode the base branch uses against a pull request head fetched as objects), the index, a
directory, or an in-memory dictionary (tests). Nothing in the tree under judgment is
executed, imported or checked out. Standard library only; nothing is imported from tools/ci.
"""

import argparse
import ast
import datetime
import hashlib
import inspect
import json
import os
import pathlib
import re
import shlex
import stat
import shutil
import sys
import tempfile
import types
import unicodedata
import urllib.error
import urllib.request

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

GIT = '/usr/bin/git'
GIT_ENV = {
    'PATH': '/usr/bin:/bin',
    'GIT_CONFIG_NOSYSTEM': '1',
    'GIT_CONFIG_GLOBAL': '/dev/null',
    'GIT_NO_REPLACE_OBJECTS': '1',
    'GIT_OPTIONAL_LOCKS': '0',
    'GIT_ATTR_NOSYSTEM': '1',
    'GIT_TERMINAL_PROMPT': '0',
    'LC_ALL': 'C',
}
GIT_FLAGS = ('-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false', '-c', 'core.pager=cat')       # box.py's guard compares

MAX_ENTRIES = 20000
MAX_BLOB = 8 * 1024 * 1024
AGENT_FILE_LIMIT = 1024 * 1024
EXACT_FILE_LIMIT = 4096
LFS_POINTER_LIMIT = 1024
LFS_POINTER_PREFIXES = (b'version https://git-lfs.github.com/spec/v1', b'version https://hawser.github.com/spec/v1',
                        b'version http://git-media.io/v/2')

APP = 'apps/dashboard'

# ---------------------------------------------------------------------------------------
# Constants that the design pins in code (never read from the tree under judgment).
# ---------------------------------------------------------------------------------------

# The one named cooldown exception (decision 9). A constant of base code: a data file or a
# docs lock never grants an exception, so a data PR cannot widen it. From review day
# 2026-12-04 the entry is inert; a clean-up PR removes it.
COOLDOWN_EXCEPTIONS = (
    types.MappingProxyType({
        'repo': 'sveltejs/svelte.dev',
        'commit': '22418bcefe1167b796747b592d4b946ebf1b0bd3',
        'use': 'sync-docs',
        'last_review_day': '2026-12-03',
    }),
)

SVELTE_DOCS_TOPICS = ('cli', 'kit', 'svelte')
SVELTE_DOCS_DIR = APP + '/svelte-docs'
SLUG_RE = re.compile(r'^docs/(' + '|'.join(SVELTE_DOCS_TOPICS) + r')/[A-Za-z0-9$@_-][A-Za-z0-9$@_.-]*\Z')
PAGE_RE = re.compile(r'^pages/docs/(' + '|'.join(SVELTE_DOCS_TOPICS) + r')/[A-Za-z0-9$@_-][A-Za-z0-9$@_.-]*\.txt\Z')
LICENSE_RE = re.compile(r'^LICENSES/(svelte|kit|cli|ai-tools)\.txt\Z')    # the four upstream notices, the same closed set as svelte_docs
SVELTE_DOCS_FIXED = ('svelte-docs.lock', 'manifest.json', 'sections.json')
SECTION_TITLE_CAP = 200

# Exact-content files. Held as bytes; compared byte for byte (UTF-8, LF, at most 4 KiB).
SONARCLOUD_PROPERTIES = (
    'sonar.sources=.\n'
    'sonar.tests=tests,tools/dashboard/tests\n'
    '# Keep test paths out of the source scope. The test scope still includes them.\n'
    'sonar.exclusions=tests/**,tools/dashboard/tests/**,apps/dashboard/package-lock.json,'
    'apps/dashboard/.claude/**,apps/dashboard/svelte-docs/**,apps/dashboard/src/lib/contract/generated/**\n'
    '# Archived spike probes under docs/prds/spikes/ are not production sources for CPD.\n'
    'sonar.cpd.exclusions=docs/prds/spikes/**\n'
    "# Start at the host minimum and end at SonarCloud's documented full support.\n"
    'sonar.python.version=3.11,3.12,3.13,3.14\n'
).encode()

NPMRC_LINES = (
    'registry=https://registry.npmjs.org/',
    'replace-registry-host=never',
    'ignore-scripts=true',
    'engine-strict=true',
    'save-exact=true',
    'allow-git=none',
    'allow-remote=none',
    'allow-file=none',
    'allow-directory=none',
    'audit=false',
    'fund=false',
)
NPMRC_CONTENT = ('\n'.join(NPMRC_LINES) + '\n').encode()

MCP_EXPECTED = {
    'mcpServers': {
        'svelte': {
            'type': 'stdio',
            'command': '/usr/bin/python3',
            'args': ['-I', '-B', '../../tools/dashboard/box.py', 'mcp'],
        },
    },
}

BOX_PREFIX = ('cd "$(git rev-parse --show-toplevel)/apps/dashboard" && '
              '/usr/bin/python3 -I -B ../../tools/dashboard/box.py')
BOX_SUBCOMMANDS = ('list-sections', 'get-documentation', 'svelte-autofixer')
BOX_FORM_RE = re.compile(r' mcp-cli (%s)(?=\s|\Z)' % '|'.join(BOX_SUBCOMMANDS))      # matched at a position: no copy of the rest of the text per occurrence

SKILLS = ('svelte-code-writer', 'svelte-core-bestpractices')
AGENT_FILE = 'svelte-file-editor'
APP_MD_ALLOWED = ('README.md', 'AGENTS.md', 'GENERATOR.md', 'DEVIATIONS.md', 'STYLE_GUIDE.md')

WORKFLOWS_ALLOWED = ('pr.yml', 'ci-baselines.yml', 'dashboard.yml', 'dashboard-trusted.yml', 'sonar-coverage.yml', 'sonar-analysis.yml')
GITHUB_FILES = ('.github/VULNERABILITY_REPORT.yml', '.github/dependabot.yml', '.github/renovate.json')

# Renovate reads the first of its documented configuration file names that exists and stops (docs.renovatebot.com, "Configuration
# Options", "Configuration file names"; `lib/config/app-strings.ts`, `configFilePatterns`): `renovate.json`, `renovate.jsonc`,
# `renovate.json5`, `.github/renovate.json`, `.github/renovate.jsonc`, `.github/renovate.json5`, `.gitlab/renovate.json`,
# `.gitlab/renovate.jsonc`, `.gitlab/renovate.json5`, `.renovaterc`, `.renovaterc.json`, `.renovaterc.jsonc`, `.renovaterc.json5`, and
# the deprecated `renovate` key of `package.json`. The 12 names below plus the one accepted file are that documented list itself.
# A name that sorts before `.github/renovate.json` in Renovate's order would replace the reviewed file, so the one accepted file is
# `.github/renovate.json` (GITHUB_FILES) and every other spelling, at any of the three directories, is refused by path
# (AC-RENOVATE-CONFIG). The content of the accepted file is held by AC-RENOVATE-JSON and AC-RENOVATE-EXTENDS
# (renovate_config_problems). The `package.json` key is closed by another rule, not by the existence of `.github/renovate.json`: a
# root `package.json` is `EP-FORBIDDEN-FILE` in `exact-pins` (`check_forbidden_files`), whether or not `.github/renovate.json` exists
# in the same head. A later relaxation of that rule (a root workspace) must face this question first.
RENOVATE_ACCEPTED = '.github/renovate.json'
RENOVATE_REFUSED = frozenset(
    [d + 'renovate' + ext for d in ('', '.github/', '.gitlab/') for ext in ('.json', '.jsonc', '.json5')]
    + ['.renovaterc' + ext for ext in ('', '.json', '.jsonc', '.json5')]) - {RENOVATE_ACCEPTED}

# A Renovate `extends` entry resolves from a preset source. The only source that cannot reach another file is the built-in one:
# `:name` or `<group>:name` with one of the groups of `lib/config/presets/internal/index.ts`. Every other spelling is another source
# (`local>`, `github>`, `gitlab>`, `gitea>`, `forgejo>`, `bitbucket>` or any `>`; a path with `/`, `./` or `../`; an http URL; `npm>`;
# a `@scope`; a bare name, or an unknown `group:name`, which Renovate reads as the npm package `renovate-config-<name>` except that
# `compatibility:` and `npm:` are internal groups with no such preset, so they are not found) and is refused either way,
# so a `local>` preset (which may be a file of this very repository, `default.json` or `<name>.json5`) cannot carry what the reviewed
# file does not show. No preset argument `(...)`, no `#tag`, no `/` and no `>` can match.
RENOVATE_PRESET_GROUPS = ('abandonments', 'config', 'customManagers', 'default', 'docker', 'global', 'group', 'helpers',
                          'mergeConfidence', 'monorepo', 'packages', 'preview', 'replacements', 'schedule', 'security', 'workarounds')
RENOVATE_PRESET_RE = re.compile(r'(?:|%s):[A-Za-z0-9][A-Za-z0-9_-]*' % '|'.join(RENOVATE_PRESET_GROUPS))
RENOVATE_FILE_LIMIT = 16 * 1024
# `globalExtends` is a global (self-hosted) option that also pulls presets; the repository file may not set it in any spelling.
RENOVATE_REMOTE_KEYS = ('extends', 'globalextends')
# `useBaseBranchConfig` (`merge` or `merge-if-present`) makes Renovate read the configuration file of each base branch named by
# `baseBranchPatterns` (formerly `baseBranches`) and merge it over this one; no gate judges that other branch's file. So the reviewed
# file may set `useBaseBranchConfig` only to exactly "none", and `baseBranchPatterns` / `baseBranches` only to a list of exactly "main"
# (the default branch), at any depth and in any spelling of the key (compared after NFKC and case folding).
RENOVATE_BRANCH_KEYS = ('usebasebranchconfig', 'basebranchpatterns', 'basebranches')

BENIGN_DOT_FILES = (
    '.gitignore', '.gitattributes', '.sonarcloud.properties',
    APP + '/.prettierignore', APP + '/.npmrc',
)

# Casefolded basenames that a version manager or task runner reads on entering a directory.
TOOL_BASENAMES = (
    'mise.toml', 'mise.local.toml', 'mise.lock', 'config.local.toml', 'justfile', 'makefile',
    'gnumakefile', 'taskfile.yml', 'taskfile.yaml', 'rust-toolchain', 'rust-toolchain.toml',
)
TOOL_EXACT_PATHS = (
    'tools/ci/mise.toml', 'tools/ci/mise.lock', 'tools/dashboard/mise.toml', 'tools/dashboard/mise.lock',
    'docs/prds/spikes/f/mise.toml', 'docs/prds/spikes/f/mise.lock', 'docs/prds/spikes/m/web-ui/mise.toml',
)
# A pattern that ACCEPTS something ends in \Z (a `$` also matches before a trailing newline, and a path or a value can end in one). The three
# below only CLASSIFY a path as a tool or instruction file, which is then refused: there the looser `$` is the fail-closed direction, and
# test_gate_round6.AsciiAndAnchors lists every pattern that keeps a `$` and why.
MISE_ENV_RE = re.compile(r'^mise\.[^/]+\.toml$')

INSTR_MD_RE = re.compile(r'^(agents?|claude|gemini|qwen|codex|warp|crush)([._-][^/]*)?\.mdx?$')
INSTR_OTHER_RE = re.compile(r'^(opencode\.jsonc?|copilot-instructions\.md|.*\.agent\.md|.*\.prompt\.md|'
                            r'.*\.instructions\.md|.*\.mdc)$')

RUNNER_TOKEN_RE = re.compile(
    r'(?<![A-Za-z0-9_])(?:(?:npx|bunx|pnpx|dlx|npm\s+exec|npm\s+x|bun\s+x|deno\s+run|uvx|pipx|'
    r'uv\s+tool\s+run|yarn\s+dlx)(?![A-Za-z0-9_])|npm:)|@latest', re.IGNORECASE)
FRONTMATTER_INDICATORS = '-?:,[]{}#&*!|>\'"%@`'

STAMP = APP + '/package-lock.review.json'
APP_LOCK = APP + '/package-lock.json'
APP_PKG = APP + '/package.json'
DOCS_LOCK = SVELTE_DOCS_DIR + '/svelte-docs.lock'
TOOLCHAIN_FILES = ('tools/dashboard/toolchain.py', 'tools/dashboard/mise.toml', 'tools/dashboard/mise.lock')
IMAGE_PREFIXES = ('tools/dashboard/images/',)
IMAGE_FILES = ('tools/dashboard/images.lock',)
MISE_CONSTANTS = ('MISE_URL', 'MISE_ARCHIVE_SHA', 'MISE_BINARY_SHA', 'MISE_MEMBER', 'MISE_BINARY_SIZE')
MISE_KINDS = {'MISE_URL': str, 'MISE_ARCHIVE_SHA': str, 'MISE_BINARY_SHA': str, 'MISE_MEMBER': str, 'MISE_BINARY_SIZE': int}


# ---------------------------------------------------------------------------------------
# Rules, findings and the report
# ---------------------------------------------------------------------------------------

RULES = {}


def rule(rule_id, text):
    """Register a rule ID. The meta-test requires every registered ID to have a negative test."""
    if rule_id in RULES:
        raise ValueError('duplicate rule id ' + rule_id)
    RULES[rule_id] = text
    return rule_id


def clean(text):
    """Printable-ASCII form of any text that may carry attacker bytes."""
    return ascii(str(text))[1:-1]


class CannotCheck(Exception):
    """The judge could not read what it must judge: exit 2, never skip and pass."""


class Report:
    def __init__(self):
        self.findings = []
        self.notices = []
        self.unchecked = []
        self.info = []

    def fail(self, rule_id, path, message):
        if rule_id not in RULES:
            raise ValueError('unregistered rule id ' + rule_id)
        self.findings.append((rule_id, str(path), str(message)))

    def notice(self, text):
        self.notices.append(str(text))

    def cannot(self, text):
        self.unchecked.append(str(text))

    def ids(self):
        return sorted({f[0] for f in self.findings})

    def lines(self):
        out = []
        for rule_id, path, message in self.findings:
            out.append('FAIL %s %s: %s' % (rule_id, ascii(path), clean(message)))
        for text in self.info:
            out.append('PLAN ' + clean(text))
        for text in self.notices:
            out.append('NOTICE ' + clean(text))
        for text in self.unchecked:
            out.append('CANNOT-CHECK ' + clean(text))
        return out

    def exit_code(self):
        if self.findings:
            return 1
        if self.unchecked:
            return 2
        return 0


# ---------------------------------------------------------------------------------------
# Trees: git objects, the index, a directory, or memory
# ---------------------------------------------------------------------------------------

class Entry:
    __slots__ = ('path', 'mode', 'oid', 'size')

    def __init__(self, path, mode, oid, size):
        self.path = path
        self.mode = mode
        self.oid = oid
        self.size = size

    def is_blob(self):
        return self.mode in ('100644', '100755')

    def __repr__(self):
        return 'Entry(%r, %s)' % (self.path, self.mode)


def git_blob_id(data):
    return hashlib.sha1(b'blob %d\0' % len(data) + data).hexdigest()


class Tree:
    """Base interface. `entries()` lists every non-directory entry once, sorted by path."""
    label = 'tree'

    def entries(self):
        raise NotImplementedError

    def read(self, entry, limit=MAX_BLOB):
        raise NotImplementedError

    def by_path(self):
        cached = getattr(self, '_by_path', None)
        if cached is None:
            cached = {}
            for e in self.entries():
                cached.setdefault(e.path, e)
            self._by_path = cached
        return cached

    def get(self, path):
        return self.by_path().get(path)

    def read_path(self, path, limit=MAX_BLOB):
        e = self.get(path)
        if e is None:
            return None
        return self.read(e, limit)

    def blob_id(self, path):
        e = self.get(path)
        return None if e is None else e.oid

    def close(self):
        pass


class MemTree(Tree):
    """In-memory tree for tests. Values: bytes, str, or (mode, bytes)."""
    label = 'memory'

    def __init__(self, files):
        self._files = {}
        for path, value in files.items():
            mode = '100644'
            if isinstance(value, tuple):
                mode, value = value
            if isinstance(value, str):
                value = value.encode()
            self._files[path] = (mode, value)

    def entries(self):
        out = []
        for path in sorted(self._files):
            mode, data = self._files[path]
            if mode == '160000':
                out.append(Entry(path, mode, '0' * 40, 0))
            else:
                out.append(Entry(path, mode, git_blob_id(data), len(data)))
        return out

    def read(self, entry, limit=MAX_BLOB):
        mode, data = self._files[entry.path]
        if len(data) > limit:
            raise CannotCheck('blob too large: ' + ascii(entry.path))
        return data


class DirTree(Tree):
    """A directory, walked with lstat and never through a link."""
    label = 'directory'

    def __init__(self, root, skip_root_git=True):
        self.root = pathlib.Path(root)
        self.skip_root_git = skip_root_git
        self._entries = None

    def entries(self):
        if self._entries is not None:
            return self._entries
        out = []
        stack = [(self.root, '')]
        while stack:
            directory, prefix = stack.pop()
            try:
                with os.scandir(directory) as it:
                    children = sorted(it, key=lambda d: d.name.encode('utf-8', 'surrogateescape'))
            except OSError as exc:
                raise CannotCheck('cannot list directory: %s' % exc)
            for child in children:
                rel = prefix + child.name
                if not prefix and child.name == '.git' and self.skip_root_git:
                    continue
                try:
                    st = child.stat(follow_symlinks=False)
                except OSError as exc:
                    raise CannotCheck('cannot stat %s: %s' % (ascii(rel), exc))
                if stat.S_ISDIR(st.st_mode):
                    stack.append((pathlib.Path(child.path), rel + '/'))
                elif stat.S_ISLNK(st.st_mode):
                    out.append(Entry(rel, '120000', None, st.st_size))
                elif stat.S_ISREG(st.st_mode):
                    mode = '100755' if st.st_mode & 0o111 else '100644'
                    out.append(Entry(rel, mode, None, st.st_size))
                else:
                    out.append(Entry(rel, '000000', None, 0))
                if len(out) > MAX_ENTRIES:
                    raise CannotCheck('more than %d entries' % MAX_ENTRIES)
        out.sort(key=lambda e: e.path.encode('utf-8', 'surrogateescape'))
        self._entries = out
        return out

    def read(self, entry, limit=MAX_BLOB):
        path = self.root / entry.path
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0)
        try:
            fd = os.open(path, flags)
        except OSError as exc:
            raise CannotCheck('cannot open %s: %s' % (ascii(entry.path), exc))
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise CannotCheck('not a regular file: ' + ascii(entry.path))
            if st.st_size > limit:
                raise CannotCheck('blob too large: ' + ascii(entry.path))
            data = b''
            while True:
                chunk = os.read(fd, 1 << 20)
                if not chunk:
                    break
                data += chunk
                if len(data) > limit:
                    raise CannotCheck('blob too large: ' + ascii(entry.path))
        finally:
            os.close(fd)
        if entry.oid is None and entry.is_blob():
            entry.oid = git_blob_id(data)
        return data

    def blob_id(self, path):
        e = self.get(path)
        if e is None:
            return None
        if e.oid is None and e.is_blob():
            self.read(e)
        return e.oid


class Git:
    """The hardened git invocation: absolute path, scrubbed environment, no repository
    configuration, hooks or attributes of the tree under judgment."""

    def __init__(self, repo):
        # The path is made absolute once, here: every later call hands self.repo to the executor, which refuses a relative one (the workflow
        # passes `--repo head`). A path that is reached through a link is still refused by git_subject, and again at each call.
        self.repo = os.path.abspath(str(repo))
        try:
            _box().git_subject(self.repo)
        except _box().BoxError:
            pass                          # refused paths are refused again, with the reason, at the first call

    def argv(self, *args):
        return _box().git_argv(self.repo, args)[0]

    def run(self, *args, check=True, input_bytes=None):
        box = _box()
        argv, env = box.git_argv(self.repo, args)
        try:
            proc = box.run_program(argv, env=env, input=input_bytes, stdout=box.PIPE, stderr=box.PIPE, timeout=120)
        except (OSError, box.SubprocessError, box.BoxError) as exc:
            raise CannotCheck('git could not run: %s' % exc)
        if check and proc.returncode != 0:
            raise CannotCheck('git %s failed (%d): %s' % (args[0], proc.returncode,
                                                         proc.stderr.decode('utf-8', 'replace')[:200]))
        return proc


def _box():
    """box.py of this script's own repository (REPO_ROOT is on sys.path above; this module stays standard library only): the one executor of
    processes, which judges every argv (git in one exact shape, no engine, no wrapper) before it starts."""
    from tools.dashboard import box
    return box


class GitTree(Tree):
    """Committed content: `ls-tree` of a revision, or `ls-files -s` of the index when rev is None."""

    def __init__(self, repo, rev=None):
        self.git = Git(repo)
        self.rev = rev
        self.label = rev if rev else 'index'
        self._entries = None
        self._batch = None

    def resolve(self):
        if self.rev is None:
            return None
        if not re.fullmatch(r'[0-9A-Za-z][0-9A-Za-z_./@^~{}-]{0,200}', self.rev):
            raise CannotCheck('bad revision spelling')
        proc = self.git.run('rev-parse', '--verify', '--quiet', '--end-of-options', self.rev + '^{tree}')
        tree = proc.stdout.decode().strip()
        if not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', tree):
            raise CannotCheck('revision does not name a tree')
        return tree

    def entries(self):
        if self._entries is not None:
            return self._entries
        tree = self.resolve()
        if tree is None:
            raw = self.git.run('ls-files', '-z', '-s').stdout
        else:
            raw = self.git.run('ls-tree', '-r', '-z', '--full-tree', tree).stdout
        if raw and not raw.endswith(b'\0'):
            raise CannotCheck('truncated file list')
        out = []
        for record in raw.split(b'\0')[:-1] if raw else []:
            try:
                meta, path_bytes = record.split(b'\t', 1)
            except ValueError:
                raise CannotCheck('malformed file list record')
            fields = meta.split()
            if tree is None:
                if len(fields) != 3:
                    raise CannotCheck('malformed index record')
                mode, oid, stage = (f.decode() for f in fields)
                if stage != '0':
                    raise CannotCheck('unmerged index entry')
            else:
                if len(fields) != 3:
                    raise CannotCheck('malformed tree record')
                mode, kind, oid = (f.decode() for f in fields)
                if kind not in ('blob', 'commit'):
                    raise CannotCheck('unexpected tree entry type')
            path = path_bytes.decode('utf-8', 'surrogateescape')
            out.append(Entry(path, mode, oid, None))
            if len(out) > MAX_ENTRIES:
                raise CannotCheck('more than %d entries' % MAX_ENTRIES)
        self._fill_sizes(out)
        self._entries = out
        return out

    def _fill_sizes(self, entries):
        blobs = [e for e in entries if e.mode != '160000']
        for e in entries:
            if e.mode == '160000':
                e.size = 0
        if not blobs:
            return
        payload = ''.join(e.oid + '\n' for e in blobs).encode()
        raw = self.git.run('cat-file', '--batch-check', input_bytes=payload).stdout.decode().splitlines()
        if len(raw) != len(blobs):
            raise CannotCheck('size query returned a short answer')
        for e, line in zip(blobs, raw):
            parts = line.split()
            if len(parts) != 3 or parts[0] != e.oid or parts[1] != 'blob':
                raise CannotCheck('object missing or not a blob')
            e.size = int(parts[2])

    def read(self, entry, limit=MAX_BLOB):
        if entry.size is not None and entry.size > limit:
            raise CannotCheck('blob too large: ' + ascii(entry.path))
        if self._batch is None:
            box = _box()
            try:
                argv, env = box.git_argv(self.git.repo, ('cat-file', '--batch'))
                self._batch = box.start(argv, env=env, stdin=box.PIPE, stdout=box.PIPE, stderr=box.DEVNULL)
            except (OSError, box.BoxError) as exc:
                raise CannotCheck('git could not run: %s' % exc)
        p = self._batch
        try:
            p.stdin.write((entry.oid + '\n').encode())
            p.stdin.flush()
            header = p.stdout.readline().split()
            if len(header) != 3 or header[1] != b'blob':
                raise CannotCheck('object missing: ' + ascii(entry.path))
            size = int(header[2])
            if size > limit:
                raise CannotCheck('blob too large: ' + ascii(entry.path))
            data = p.stdout.read(size)
            p.stdout.read(1)
        except (OSError, ValueError) as exc:
            raise CannotCheck('cat-file failed: %s' % exc)
        if len(data) != size:
            raise CannotCheck('short blob read')
        return data

    def close(self):
        if self._batch is not None:
            try:
                self._batch.stdin.close()
                self._batch.wait(timeout=10)
            except (OSError, _box().SubprocessError):
                self._batch.kill()
            self._batch = None


def account_home():
    """The account's home directory from the password database (HOME alone is not trusted)."""
    import pwd
    return pwd.getpwuid(os.getuid()).pw_dir


def refuse_under_sandbox(paths, home_lookup=None):
    """Refuse to run when a path resolves under the account's sandbox directory."""
    lookup = home_lookup or account_home
    homes = {lookup()}
    if os.environ.get('HOME'):
        homes.add(os.environ['HOME'])
    sandboxes = []
    for home in homes:
        sandboxes.append(os.path.realpath(os.path.join(home, 'opencode-sandbox')))
    for p in paths:
        real = os.path.realpath(str(p))
        for sb in sandboxes:
            if real == sb or real.startswith(sb + os.sep):
                raise CannotCheck('refusing to run under the sandbox directory')


# ---------------------------------------------------------------------------------------
# Path rules: spelling, normalisation, closed lists
# ---------------------------------------------------------------------------------------

R_PATH_CHARS = rule('AC-PATH-CHARS', 'path with a backslash, colon, control character, NUL, invalid UTF-8 or a component of dots or spaces only')
R_PATH_SPELLING = rule('AC-PATH-SPELLING', 'path that differs from an allowed name only by case, Unicode form or trailing dots and spaces')
R_PATH_COLLIDE = rule('AC-PATH-COLLIDE', 'two paths that collide after Unicode normalisation and case folding')
R_SYMLINK = rule('AC-SYMLINK', 'symbolic link in the tree')
R_GITLINK = rule('AC-GITLINK', 'gitlink (submodule) in the tree')
R_GITMODULES = rule('AC-GITMODULES', '.gitmodules at any depth')
R_EXEC = rule('AC-EXEC-CLAUDE', 'mode 100755 under a .claude directory')
R_MODE = rule('AC-MODE', 'entry that is not a regular file, link or gitlink')
R_DOT = rule('AC-DOT-ENTRY', 'dot entry outside the positive and benign sets')
R_RENOVATE = rule('AC-RENOVATE-CONFIG', 'a Renovate configuration file other than the one accepted .github/renovate.json')
R_RENOVATE_JSON = rule('AC-RENOVATE-JSON', '.github/renovate.json that is not strict ASCII JSON (a duplicate key, a non-ASCII character, a BOM, a size over the bound)')
R_RENOVATE_EXTENDS = rule('AC-RENOVATE-EXTENDS', 'an extends entry (at any depth) that is not a built-in Renovate preset, a globalExtends key, a useBaseBranchConfig other than "none", or base branches other than main')
R_WORKFLOW = rule('AC-WORKFLOW', 'workflow file outside the closed list')
R_INSTR = rule('AC-INSTR-MD', 'instruction markdown or agent configuration outside the positive set')
R_APPMD = rule('AC-APP-MD', 'top-level markdown in apps/dashboard outside the five allowed names')
R_SKILL_FILE = rule('AC-SKILL-FILE', 'file inside an allowed skill directory other than SKILL.md and references/*.md, or a skill by another name')
R_MISE = rule('AC-MISE-LIST', 'version-manager or task-runner file outside the closed path list')
R_SETTINGS = rule('AC-SETTINGS', 'Claude settings file')
R_SIZE = rule('AC-SIZE', 'blob over the size bound')
R_LFS = rule('AC-LFS', 'Git LFS pointer blob')
R_ATTR = rule('AC-GITATTRIBUTES', '.gitattributes with filter, working-tree-encoding or ident')
R_SUPPRESS = rule('AC-SUPPRESSION', 'in-code suppression comment in tools/dashboard or apps/dashboard')


def norm_component(part):
    return unicodedata.normalize('NFKC', part).casefold().rstrip('. ')


def norm_path(path):
    return '/'.join(norm_component(c) for c in path.split('/'))


def bad_path_chars(path):
    problems = []
    try:
        path.encode('utf-8')
    except UnicodeEncodeError:
        problems.append('invalid UTF-8')
    if '\\' in path:
        problems.append('backslash')
    if ':' in path:
        problems.append('colon')
    if any(ord(c) < 0x20 or ord(c) == 0x7f or 0x80 <= ord(c) < 0xa0 for c in path):
        problems.append('control character')
    if any(is_hidden_char(c) for c in path if ord(c) >= 0xa0):
        problems.append('format, invisible or unassigned character')
    for comp in path.split('/'):
        if comp == '' or comp in ('.', '..'):
            problems.append('empty or dot component')
            break
        if comp.rstrip('. ') == '':
            problems.append('component of dots and spaces only')
            break
    return problems


def positive_files():
    """Exact-spelling paths of agent configuration that are allowed."""
    out = ['AGENTS.md', APP + '/AGENTS.md', APP + '/.mcp.json', APP + '/.claude/CLAUDE.md',
           APP + '/.claude/agents/%s.md' % AGENT_FILE]
    for skill in SKILLS:
        out.append(APP + '/.claude/skills/%s/SKILL.md' % skill)
    return out


def allowed_dot_files():
    out = set(positive_files()) | set(BENIGN_DOT_FILES) | set(GITHUB_FILES)
    out |= {'.github/workflows/' + w for w in WORKFLOWS_ALLOWED}
    return out


def skill_reference(path):
    """Return the skill name when path is APP/.claude/skills/<skill>/references/<name>.md."""
    m = re.fullmatch(re.escape(APP) + r'/\.claude/skills/([^/]+)/references/([A-Za-z0-9][A-Za-z0-9._-]*\.md)', path)
    if m and m.group(1) in SKILLS:
        return m.group(1)
    return None


def is_allowed_dot_path(path):
    if path in allowed_dot_files():
        return True
    if skill_reference(path):
        return True
    return False


def check_paths(tree, rep, entries=None):
    """Every rule that looks at paths, modes and names only (no content)."""
    entries = tree.entries() if entries is None else entries
    allowed_dot = {norm_path(p): p for p in allowed_dot_files()}
    seen = {}
    for e in entries:
        p = e.path
        problems = bad_path_chars(p)
        if problems:
            rep.fail(R_PATH_CHARS, p, ', '.join(problems))
            continue
        comps = p.split('/')
        ncomps = [norm_component(c) for c in comps]
        np = '/'.join(ncomps)
        base = ncomps[-1]
        if np in seen and seen[np] != p:
            rep.fail(R_PATH_COLLIDE, p, 'collides with ' + ascii(seen[np]))
        seen.setdefault(np, p)
        if e.mode == '120000':
            rep.fail(R_SYMLINK, p, 'symbolic links are not allowed')
        elif e.mode == '160000':
            rep.fail(R_GITLINK, p, 'gitlinks are not allowed')
        elif e.mode not in ('100644', '100755'):
            rep.fail(R_MODE, p, 'mode %s' % e.mode)
        if base == '.gitmodules':
            rep.fail(R_GITMODULES, p, '.gitmodules is not allowed')
        if e.mode == '100755' and '.claude' in ncomps:
            rep.fail(R_EXEC, p, 'executable files under .claude are not allowed')
        _classify(e, p, comps, ncomps, np, base, allowed_dot, rep)


def _classify(e, p, comps, ncomps, np, base, allowed_dot, rep):
    if ncomps[:2] in (['apps', 'dashboard'], ['tools', 'dashboard']) and comps[:2] != ncomps[:2]:
        rep.fail(R_PATH_SPELLING, p, 'differs from the directory name ' + '/'.join(ncomps[:2]))
        return
    # Renovate's other configuration file names: compared after normalisation and case folding, so no spelling slips through.
    if np in RENOVATE_REFUSED:
        rep.fail(R_RENOVATE, p, 'Renovate reads the first configuration file it finds; the only accepted one is ' + RENOVATE_ACCEPTED)
        return
    # Workflows: a closed list.
    if ncomps[:2] == ['.github', 'workflows']:
        if p in allowed_dot_files():
            return
        if np in allowed_dot:
            rep.fail(R_PATH_SPELLING, p, 'differs from allowed name ' + ascii(allowed_dot[np]))
        else:
            rep.fail(R_WORKFLOW, p, 'workflow files are a closed list')
        return
    if re.fullmatch(r'settings(\.[^/]*)?\.json', base) and '.claude' in ncomps:
        rep.fail(R_SETTINGS, p, 'Claude settings files are not allowed')
    if any(c.startswith('.') for c in ncomps):
        if p in allowed_dot_files() or skill_reference(p):
            return
        if np in allowed_dot:
            rep.fail(R_PATH_SPELLING, p, 'differs from allowed name ' + ascii(allowed_dot[np]))
            return
        if comps[-1] == '.gitignore' and not any(c.startswith('.') for c in ncomps[:-1]):
            return
        parts = p.split('/')
        if p.startswith(APP + '/.claude/skills/') and len(parts) > 5:
            if parts[4] in SKILLS:
                rep.fail(R_SKILL_FILE, p, 'only SKILL.md and references/*.md are allowed in a skill directory')
            else:
                rep.fail(R_SKILL_FILE, p, 'skill ' + ascii(parts[4]) + ' is not on the list')
            return
        rep.fail(R_DOT, p, 'dot entry is not on the allowed lists')
        return
    # No dot component.
    if np in allowed_dot:
        if p != allowed_dot[np]:
            rep.fail(R_PATH_SPELLING, p, 'differs from allowed name ' + ascii(allowed_dot[np]))
        return
    if not base.endswith('.example'):
        if INSTR_MD_RE.match(base) or INSTR_OTHER_RE.match(base):
            rep.fail(R_INSTR, p, 'instruction or agent configuration file is not on the positive set')
    if (base in TOOL_BASENAMES or MISE_ENV_RE.match(base)) and p not in TOOL_EXACT_PATHS:
        rep.fail(R_MISE, p, 'version-manager or task-runner file outside the closed list')
    elif base.endswith('.toml') and any(c in ('mise', 'conf.d') for c in ncomps[:-1]):
        rep.fail(R_MISE, p, 'toml file inside a directory named mise or conf.d')
    if len(comps) == 3 and comps[:2] == ['apps', 'dashboard'] and base.endswith('.md') \
            and comps[2] not in APP_MD_ALLOWED:
        rep.fail(R_APPMD, p, 'only README.md, AGENTS.md, GENERATOR.md, DEVIATIONS.md and STYLE_GUIDE.md')


# ---------------------------------------------------------------------------------------
# Content rules for agent-readable files and the exact-content files
# ---------------------------------------------------------------------------------------

R_HIDDEN = rule('AC-HIDDEN', 'BOM, CR, NUL, Cf/Co/Cs or control character, or invalid UTF-8, in an agent-readable or snapshot file')
R_AT = rule('AC-AT-IMPORT', '@ import (line start or after whitespace) outside a single-backtick span or fence')
R_FENCE = rule('AC-FENCE', 'unbalanced, tilde, indented or nested code fence')
R_BANG = rule('AC-BANG', 'command-injection syntax (!` or a fence whose info string starts with !) in a skill or agent file')
R_FRONT = rule('AC-FRONTMATTER', 'skill or agent frontmatter outside the closed shape')
R_RUNNER = rule('AC-RUNNER', 'package-runner text or @latest in an agent-readable file')
R_BOX_SCOPE = rule('AC-BOXPY-SCOPE', 'box.py in an agent-facing file other than SKILL.md and agent files')
R_BOX_FORM = rule('AC-BOXPY-FORM', 'box.py in a skill or agent file other than the one exact mcp-cli command form')
R_SONAR = rule('AC-SONAR-CONTENT', '.sonarcloud.properties differs from the one expected content')
R_NPMRC = rule('AC-NPMRC-CONTENT', 'apps/dashboard/.npmrc differs from the one expected content')
R_MCP_PARSE = rule('AC-MCP-PARSE', '.mcp.json is not strict JSON (BOM, duplicate key, NaN, comment, oversize)')
R_MCP = rule('AC-MCP-CONTENT', '.mcp.json differs from the one expected object')
R_SNAP_PATH = rule('AC-SNAP-PATH', 'file outside the closed set under apps/dashboard/svelte-docs')
R_SNAP_PARSE = rule('AC-SNAP-PARSE', 'a .json or lock file of the snapshot directory is not strict JSON')
R_SNAP_SECTIONS = rule('AC-SNAP-SECTIONS', 'sections.json value is not exactly {metadata:{title}, slug}')


# Unicode Default_Ignorable_Code_Point ranges (invisible in a diff), beyond the Cc/Cf/Co/Cs categories.
DEFAULT_IGNORABLE = (
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F),
    (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF),
)


def is_hidden_char(ch):
    """Cc (except LF and TAB), Cf, Co, Cs, unassigned, or a default-ignorable code point."""
    if ch in '\n\t':
        return False
    cp = ord(ch)
    if unicodedata.category(ch) in ('Cc', 'Cf', 'Co', 'Cs', 'Cn'):
        return True
    return any(lo <= cp <= hi for lo, hi in DEFAULT_IGNORABLE)


def hidden_char_problems(text, limit=5):
    """Descriptions of hidden characters in decoded text: BOM, CR, NUL, Cc except LF and TAB, Cf, Co, Cs,
    unassigned and default-ignorable code points (tag, bidi, zero-width, variation selectors, fillers)."""
    out = []
    line = 1
    for ch in text:
        if ch == '\n':
            line += 1
            continue
        if is_hidden_char(ch):
            name = {'\ufeff': 'BOM or zero-width no-break space', '\r': 'CR', '\0': 'NUL'}.get(ch, unicodedata.category(ch))
            out.append('line %d: U+%04X (%s)' % (line, ord(ch), name))
            if len(out) >= limit:
                break
    return out


def check_hidden(data, path, rep, rule_id=None):
    """Decode strictly and report hidden characters. Returns the text, or None when undecodable."""
    rule_id = rule_id or R_HIDDEN
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        rep.fail(rule_id, path, 'not valid UTF-8')
        return None
    problems = hidden_char_problems(text)
    if problems:
        rep.fail(rule_id, path, '; '.join(problems))
    return text


FENCE_LIKE_RE = re.compile(r'^\s*(`{3,}|~{3,})')
FENCE_OPENER_RE = re.compile(r'^```[a-z0-9-]*$')


def line_code_spans(line):
    """The closed single-backtick spans of one line, counted left to right, or [] when the line is ambiguous:
    it holds a `<` or `|`, a backslash directly before a backtick, a run of two or more backticks, or an odd
    number of backticks. Nothing is modelled beyond that: no exemption is the answer to every doubt."""
    if '<' in line or '|' in line:
        return []
    runs = []
    i = 0
    while i < len(line):
        if line[i] == '`':
            j = i
            while j < len(line) and line[j] == '`':
                j += 1
            if j - i != 1 or (i and line[i - 1] == '\\'):
                return []
            runs.append(i)
            i = j
        else:
            i += 1
    if len(runs) % 2:
        return []
    return [(runs[k], runs[k + 1] + 1) for k in range(0, len(runs), 2)]


ROOT_MARKER_RE = re.compile(r'^\s*```[a-z0-9-]*\s*$')


def root_span_map(lines):
    """Per-line spans for the root AGENTS.md, paragraph-scoped and fail closed: a paragraph is a run of non-blank
    lines; a line that is exactly a fence marker is left out of the count; if any other line of the paragraph has an
    odd number of backticks or a backslash before a backtick, no line of the paragraph gets any exemption."""
    spans = [[] for _ in lines]
    i = 0
    while i < len(lines):
        if lines[i].strip() == '':
            i += 1
            continue
        j = i
        while j < len(lines) and lines[j].strip() != '':
            j += 1
        body = [k for k in range(i, j) if not ROOT_MARKER_RE.match(lines[k])]
        if all(lines[k].count('`') % 2 == 0 and '\\`' not in lines[k] for k in body):
            for k in body:
                spans[k] = line_code_spans(lines[k])
        i = j
    return spans


def blank_line_spans(line, spans=None):
    chars = list(line)
    for s, e in (line_code_spans(line) if spans is None else spans):
        for i in range(s, e):
            chars[i] = ' '
    return ''.join(chars)


def _token_hits_text(text, first_line):
    for m in RUNNER_TOKEN_RE.finditer(text):
        return [(R_RUNNER, first_line + text.count('\n', 0, m.start()), 'package-runner text ' + ascii(m.group(0)))]
    return []


def fence_states(lines, executable):
    """Restricted fence grammar for the files Claude expands (not the root AGENTS.md): the opener is exactly three
    backticks at column 0 with an optional lowercase [a-z0-9-]* info string, the closer is exactly three backticks,
    and nothing else is a fence. Any other fence-like line, an unbalanced fence, or any line whose first non-space
    character is `<` turns tracking off for the whole file: every line is then prose. Returns (inside, problems)
    where inside[i] is True for fence lines and their content while tracking is on."""
    problems = []
    tracking = not any(l.lstrip().startswith('<') for l in lines)
    inside = [False] * len(lines)
    open_at = None
    for i, line in enumerate(lines):
        if not FENCE_LIKE_RE.match(line):
            if open_at is not None:
                inside[i] = True
            continue
        info = line.lstrip().lstrip('`~').lstrip()
        if executable and info.startswith('!'):
            problems.append((R_BANG, i + 1, 'fence info string starts with !'))
        if line.lstrip().startswith('~~~'):
            problems.append((R_FENCE, i + 1, 'tilde fence'))
            tracking = False
        elif line[0] in ' \t':
            problems.append((R_FENCE, i + 1, 'indented fence'))
            tracking = False
        elif open_at is None and FENCE_OPENER_RE.match(line):
            open_at = i
            inside[i] = True
        elif open_at is not None and line == '```':
            inside[i] = True
            open_at = None
        else:
            problems.append((R_FENCE, i + 1, 'nested or malformed fence line'))
            tracking = False
    if open_at is not None:
        problems.append((R_FENCE, len(lines), 'unbalanced fence'))
        tracking = False
    return (inside if tracking else [False] * len(lines)), problems


def _at_problems(lines, inside, allowed_lines, spans_by_line):
    problems = []
    for n, line in enumerate(lines, 1):
        if inside[n - 1] or line in allowed_lines:
            continue
        spans = spans_by_line[n - 1]
        for idx, ch in enumerate(line):
            if ch != '@':
                continue
            nxt = line[idx + 1:idx + 2]
            if nxt == '' or nxt.isspace():
                continue
            prev = line[idx - 1] if idx else ''
            if prev and prev.isascii() and prev.isalnum():
                continue
            if any(s <= idx < e for s, e in spans):
                continue
            problems.append((R_AT, n, 'import syntax outside a fence'))
            break
    return problems


def scan_markdown(text, kind, allowed_lines=()):
    """@ imports, fences, ! injection and package-runner tokens. Returns (rule, line, message).

    Files Claude expands other than the root AGENTS.md: no code-span exemption at all, and fences only by the
    restricted grammar of `fence_states`. The root AGENTS.md tracks no fences and exempts only single-backtick
    spans that open and close on one line (`line_code_spans`). Nothing emulates CommonMark.
    """
    problems = []
    expanded = kind in ('root-agents', 'app-agents', 'claude-md', 'skill', 'agent')
    executable = kind in ('skill', 'agent')
    root = kind == 'root-agents'
    lines = text.split('\n')
    if executable:
        for n, line in enumerate(lines, 1):
            if '!`' in line:
                problems.append((R_BANG, n, 'command injection syntax'))
    if not expanded:
        return problems + _token_hits_text(text, 1)
    if root:
        span_map = root_span_map(lines)
        problems.extend(_token_hits_text('\n'.join(blank_line_spans(l, span_map[k]) for k, l in enumerate(lines)), 1))
        problems.extend(_at_problems(lines, [False] * len(lines), allowed_lines, span_map))
        return problems
    problems.extend(_token_hits_text(text, 1))
    inside, fence_problems = fence_states(lines, executable)
    problems.extend(fence_problems)
    problems.extend(_at_problems(lines, inside, allowed_lines, [[] for _ in lines]))
    return problems


def frontmatter_problems(text, expected_name):
    """The closed frontmatter shape of SKILL.md and agent files."""
    lines = text.split('\n')
    if not lines or lines[0] != '---':
        return ['frontmatter must start with ---']
    try:
        end = lines.index('---', 1)
    except ValueError:
        return ['frontmatter is not closed']
    problems = []
    seen = {}
    for raw in lines[1:end]:
        m = re.fullmatch(r'([A-Za-z][A-Za-z0-9_-]*):[ ]+(\S.*?)[ ]*', raw)
        if not m:
            problems.append('line is not a single-line key: value pair: ' + ascii(raw[:60]))
            continue
        key, value = m.group(1), m.group(2)
        if key in seen:
            problems.append('duplicate key ' + ascii(key))
        seen[key] = value
        if key not in ('name', 'description'):
            problems.append('key ' + ascii(key) + ' is not allowed')
        if value[0] in FRONTMATTER_INDICATORS:
            problems.append('value of ' + ascii(key) + ' starts with a YAML indicator')
    for key in ('name', 'description'):
        if key not in seen:
            problems.append('missing key ' + key)
    if 'name' in seen and seen['name'] != expected_name:
        problems.append('name does not equal ' + ascii(expected_name))
    return problems


def agent_kind(path):
    """Kind of agent-readable file at an exact allowed path, else None."""
    if path == 'AGENTS.md':
        return 'root-agents'
    if path == APP + '/AGENTS.md':
        return 'app-agents'
    if path == APP + '/.claude/CLAUDE.md':
        return 'claude-md'
    for skill in SKILLS:
        if path == APP + '/.claude/skills/%s/SKILL.md' % skill:
            return 'skill'
    if path == APP + '/.claude/agents/%s.md' % AGENT_FILE:
        return 'agent'
    if skill_reference(path):
        return 'reference'
    return None


ALLOWED_AT_LINES = {
    'claude-md': ('@../AGENTS.md',),
    'app-agents': ('@../../AGENTS.md',),
}


def check_agent_file(path, kind, data, rep):
    text = check_hidden(data, path, rep)
    if text is None:
        return
    for rule_id, line, message in scan_markdown(text, kind, ALLOWED_AT_LINES.get(kind, ())):
        if kind == 'reference' and rule_id in (R_AT, R_FENCE, R_BANG):
            continue
        rep.fail(rule_id, path, 'line %d: %s' % (line, message))
    if kind in ('skill', 'agent'):
        expected = path.split('/')[-2] if kind == 'skill' else path.rsplit('/', 1)[-1][:-3]
        for message in frontmatter_problems(text, expected):
            rep.fail(R_FRONT, path, message)
    _check_boxpy(path, kind, text, rep)


def _check_boxpy(path, kind, text, rep):
    lowered = text.casefold()
    if kind in ('skill', 'agent'):
        start = 0
        while True:
            idx = lowered.find('box.py', start)
            if idx < 0:
                break
            start = idx + 6
            end = idx + 6
            lead = text[max(0, end - len(BOX_PREFIX)):end]
            if lead != BOX_PREFIX or not BOX_FORM_RE.match(text, end):
                rep.fail(R_BOX_FORM, path, 'box.py outside the one exact mcp-cli command form')
                return
    elif 'box.py' in lowered:
        rep.fail(R_BOX_SCOPE, path, 'box.py may appear only in SKILL.md and agent files')


def strict_json(data, limit=EXACT_FILE_LIMIT):
    """Strict JSON: UTF-8, no BOM, bounded, duplicate keys and NaN or Infinity rejected."""
    if len(data) > limit:
        raise ValueError('over %d bytes' % limit)
    if data.startswith(b'\xef\xbb\xbf'):
        raise ValueError('byte order mark')
    text = data.decode('utf-8')

    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise ValueError('duplicate key ' + ascii(k))
            out[k] = v
        return out

    def constant(name):
        raise ValueError('non-finite number ' + name)

    return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)


def strict_equal(a, b):
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return list(a.keys()) == list(b.keys()) and all(strict_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(strict_equal(x, y) for x, y in zip(a, b))
    return a == b


def mcp_problems(obj):
    """Named reasons when an .mcp.json object differs from the expected one."""
    reasons = []
    text = json.dumps(obj, sort_keys=True)
    if '"env"' in text:
        reasons.append('an env key is not allowed')
    if RUNNER_TOKEN_RE.search(text):
        reasons.append('package-runner text')
    if re.search(r'"(url|headers|cwd)"|https?://|\$\{|://', text):
        reasons.append('url, headers, cwd or variable expansion')
    server = obj.get('mcpServers') if isinstance(obj, dict) else None
    if not isinstance(server, dict) or list(server.keys()) != ['svelte']:
        reasons.append('mcpServers must hold exactly the server svelte')
    else:
        entry = server['svelte']
        if not isinstance(entry, dict) or list(entry.keys()) != ['type', 'command', 'args']:
            reasons.append('server keys must be exactly type, command, args in that order')
        else:
            if entry['command'] != MCP_EXPECTED['mcpServers']['svelte']['command']:
                reasons.append('command must be /usr/bin/python3')
            if entry['args'] != MCP_EXPECTED['mcpServers']['svelte']['args']:
                reasons.append('args must be the one expected list')
    return reasons or ['differs from the one expected object']


def check_exact_content(tree, rep, entries=None):
    sonar = tree.get('.sonarcloud.properties')
    if sonar is None:
        rep.fail(R_SONAR, '.sonarcloud.properties', 'missing')
    elif not sonar.is_blob():
        pass
    else:
        data = _read(tree, sonar, EXACT_FILE_LIMIT, rep, R_SONAR)
        if data is not None and data != SONARCLOUD_PROPERTIES:
            rep.fail(R_SONAR, sonar.path, 'bytes differ from the expected content (a tools PR must accept the next content first)')
    npmrc = tree.get(APP + '/.npmrc')
    if npmrc is not None and npmrc.is_blob():
        check_npmrc(tree, npmrc, rep, R_NPMRC)
    elif tree.get(APP_PKG) is not None:
        rep.fail(R_NPMRC, APP + '/.npmrc', 'missing while package.json exists')
    mcp = tree.get(APP + '/.mcp.json')
    if mcp is not None and mcp.is_blob():
        data = _read(tree, mcp, EXACT_FILE_LIMIT, rep, R_MCP_PARSE)
        if data is not None:
            try:
                obj = strict_json(data)
            except (ValueError, UnicodeDecodeError) as exc:
                rep.fail(R_MCP_PARSE, mcp.path, str(exc)[:120])
                return
            if not strict_equal(obj, MCP_EXPECTED):
                rep.fail(R_MCP, mcp.path, '; '.join(mcp_problems(obj)))


def check_npmrc(tree, entry, rep, rule_id):
    data = _read(tree, entry, EXACT_FILE_LIMIT, rep, rule_id)
    if data is not None and data != NPMRC_CONTENT:
        rep.fail(rule_id, entry.path, 'bytes differ from the one expected .npmrc')


def _read(tree, entry, limit, rep, rule_id):
    if entry.size is not None and entry.size > limit:
        rep.fail(rule_id, entry.path, 'over %d bytes' % limit)
        return None
    try:
        return tree.read(entry, limit)
    except CannotCheck as exc:
        if 'too large' in str(exc):
            rep.fail(rule_id, entry.path, 'over %d bytes' % limit)
            return None
        raise


def gitattributes_problems(text):
    problems = []
    for n, raw in enumerate(text.split('\n'), 1):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('[attr]'):
            problems.append('line %d: macro definitions are not allowed' % n)
            continue
        if line.startswith('"'):
            m = re.match(r'"(?:[^"\\]|\\.)*"\s*(.*)$', line)
            attrs = m.group(1) if m else ''
        else:
            parts = line.split(None, 1)
            attrs = parts[1] if len(parts) > 1 else ''
        for word in attrs.split():
            name = word.lstrip('-!').split('=', 1)[0]
            if name in ('filter', 'working-tree-encoding', 'ident', 'text', 'eol', 'crlf', 'export-ignore', 'export-subst', 'binary'):
                problems.append('line %d: attribute %s is not allowed' % (n, name))
            elif name != 'diff' and not name.startswith('linguist-'):
                problems.append('line %d: attribute %s is not on the allowed list (diff, linguist-*)' % (n, name))
    return problems


def sections_json_problems(obj):
    """Each value of sections.json is exactly {metadata: {title}, slug}."""
    problems = []
    if isinstance(obj, dict):
        values = list(obj.values())
    elif isinstance(obj, list):
        values = obj
    else:
        return ['top level must be an object or a list']
    for i, value in enumerate(values):
        tag = 'entry %d' % i
        if not isinstance(value, dict) or set(value.keys()) != {'metadata', 'slug'}:
            problems.append(tag + ': keys must be exactly metadata and slug')
            continue
        meta = value['metadata']
        if not isinstance(meta, dict) or set(meta.keys()) != {'title'}:
            problems.append(tag + ': metadata must hold exactly title')
        else:
            title = meta['title']
            if not isinstance(title, str) or not title or len(title) > SECTION_TITLE_CAP:
                problems.append(tag + ': title must be a string of 1 to %d characters' % SECTION_TITLE_CAP)
            elif hidden_char_problems(title):
                problems.append(tag + ': title holds a hidden character')
        slug = value['slug']
        if not isinstance(slug, str) or not SLUG_RE.fullmatch(slug):
            problems.append(tag + ': slug does not match the pattern')
    return problems


def check_svelte_docs_dir(tree, rep, entries):
    prefix = SVELTE_DOCS_DIR + '/'
    for e in entries:
        np = norm_path(e.path)
        if not np.startswith(prefix):
            continue
        rest = e.path[len(prefix):] if e.path.startswith(prefix) else None
        ok = rest is not None and (rest in SVELTE_DOCS_FIXED or PAGE_RE.fullmatch(rest) or LICENSE_RE.fullmatch(rest))
        if not ok:
            rep.fail(R_SNAP_PATH, e.path, 'closed data directory: only the lock, manifest.json, sections.json, pages/docs/<topic>/<name>.txt and LICENSES/<repo>.txt')
            continue
        if not e.is_blob():
            continue
        data = _read(tree, e, MAX_BLOB, rep, R_SIZE)
        if data is None:
            continue
        text = check_hidden(data, e.path, rep)
        if text is None:
            continue
        if rest.endswith('.json') or rest.endswith('.lock'):
            try:
                obj = strict_json(data, MAX_BLOB)
            except (ValueError, UnicodeDecodeError, RecursionError) as exc:
                rep.fail(R_SNAP_PARSE, e.path, 'not strict JSON: ' + str(exc)[:80])
                continue
            for s in _json_strings(obj):
                hits = hidden_char_problems(s, 1)
                if hits:
                    rep.fail(R_HIDDEN, e.path, 'a JSON string holds a hidden character (' + hits[0] + ')')
                    break
            if rest == 'sections.json':
                for message in sections_json_problems(obj):
                    rep.fail(R_SNAP_SECTIONS, e.path, message)


def _json_strings(obj):
    stack = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            yield cur
        elif isinstance(cur, dict):
            for k, v in cur.items():
                yield k
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)


SUPPRESSION_WORD = 'no' + 'sonar'


def has_suppression(data):
    low = data.lower()
    word = SUPPRESSION_WORD.encode()
    if word in low:
        return True
    for enc in ('utf-16-le', 'utf-16-be', 'utf-32-le', 'utf-32-be'):
        if SUPPRESSION_WORD.encode(enc) in low:
            return True
    text = unicodedata.normalize('NFKC', data.decode('utf-8', 'replace')).casefold()
    return SUPPRESSION_WORD in text


def renovate_branch_problem(folded, value):
    """None if the value of a branch-reading key keeps Renovate on the default branch's file, else why not."""
    if folded == 'usebasebranchconfig':
        return None if value == 'none' else 'reads configuration from other branches (only "none" is accepted)'
    if isinstance(value, list) and all(isinstance(v, str) and v == 'main' for v in value):
        return None
    return 'names base branches other than main (only a list of "main" is accepted)'


def renovate_config_problems(data):
    """[(rule, message)] for the bytes of `.github/renovate.json`: strict ASCII JSON (no BOM, no duplicate key, no NaN, no non-ASCII
    byte and no non-ASCII string after unescaping, bounded, not nested beyond the parser), and every `extends` anywhere in the object
    (the top level, `packageRules`, any nested object) a list of built-in presets only; `globalExtends` is refused. The file's keys are
    compared after NFKC and case folding, so a spelling Renovate would not read cannot hide one it does."""
    if len(data) > RENOVATE_FILE_LIMIT:
        return [(R_RENOVATE_JSON, 'over %d bytes' % RENOVATE_FILE_LIMIT)]
    try:
        data.decode('ascii')
    except UnicodeDecodeError as exc:
        return [(R_RENOVATE_JSON, 'byte %d is not ASCII' % exc.start)]
    try:
        obj = strict_json(data, RENOVATE_FILE_LIMIT)
    except (ValueError, RecursionError) as exc:
        return [(R_RENOVATE_JSON, 'not strict JSON: ' + clean(str(exc))[:100])]
    if not isinstance(obj, dict):
        return [(R_RENOVATE_JSON, 'the top level is not an object')]
    problems = []
    stack = [('', obj)]
    seen = 0
    while stack:
        where, cur = stack.pop()
        seen += 1
        if seen > 100000:
            return [(R_RENOVATE_JSON, 'too many values')]
        if isinstance(cur, str):
            if not cur.isascii():
                problems.append((R_RENOVATE_JSON, 'a non-ASCII string at ' + clean(where or 'the top level')))
        elif isinstance(cur, list):
            stack.extend(('%s[%d]' % (where, i), v) for i, v in enumerate(cur))
        elif isinstance(cur, dict):
            for key, value in cur.items():
                here = where + '.' + key
                if not key.isascii():
                    problems.append((R_RENOVATE_JSON, 'a non-ASCII key at ' + clean(where or 'the top level')))
                    continue
                folded = unicodedata.normalize('NFKC', key).casefold()
                if folded in RENOVATE_BRANCH_KEYS:
                    problem = renovate_branch_problem(folded, value)
                    if problem:
                        problems.append((R_RENOVATE_EXTENDS, clean(here) + ' ' + problem))
                    continue
                if folded not in RENOVATE_REMOTE_KEYS:
                    stack.append((here, value))
                elif key != 'extends':
                    problems.append((R_RENOVATE_EXTENDS, clean(here) + ' is a preset source other than the built-in ones'))
                elif not isinstance(value, list):
                    problems.append((R_RENOVATE_EXTENDS, clean(here) + ' is not a list'))
                else:
                    for i, entry in enumerate(value):
                        if not isinstance(entry, str) or RENOVATE_PRESET_RE.fullmatch(entry) is None:
                            problems.append((R_RENOVATE_EXTENDS, '%s[%d] is not a built-in preset: %s' % (clean(here), i, ascii(entry)[:80])))
    return problems


def check_renovate_config(tree, entry, rep):
    data = _read(tree, entry, RENOVATE_FILE_LIMIT, rep, R_RENOVATE_JSON)
    if data is not None:
        for rule_id, message in renovate_config_problems(data):
            rep.fail(rule_id, entry.path, message)


def check_content(tree, rep, entries=None):
    entries = tree.entries() if entries is None else entries
    for e in entries:
        if not e.is_blob():
            continue
        np = norm_path(e.path)
        agent = agent_kind(e.path)
        if e.size is not None and e.size < LFS_POINTER_LIMIT and e.size > 0:
            data = _read(tree, e, LFS_POINTER_LIMIT, rep, R_SIZE)
            if data is not None and data.startswith(LFS_POINTER_PREFIXES):
                rep.fail(R_LFS, e.path, 'Git LFS pointer')
        if agent is not None:
            data = _read(tree, e, AGENT_FILE_LIMIT, rep, R_SIZE)
            if data is not None:
                check_agent_file(e.path, agent, data, rep)
        base_name = norm_component(e.path.rsplit('/', 1)[-1])
        if re.fullmatch(r'settings(\.[^/]*)?\.json', base_name) and '.claude' in [norm_component(c) for c in e.path.split('/')]:
            data = _read(tree, e, EXACT_FILE_LIMIT, rep, R_SIZE)
            if data is not None:
                try:
                    obj = strict_json(data)
                except (ValueError, UnicodeDecodeError):
                    obj = None
                names = [k for k in ('enabledPlugins', 'extraKnownMarketplaces') if isinstance(obj, dict) and k in obj]
                if names:
                    rep.fail(R_SETTINGS, e.path, 'the file sets ' + ', '.join(names))
        if e.path == RENOVATE_ACCEPTED:
            check_renovate_config(tree, e, rep)
        if e.path == '.gitattributes':
            data = _read(tree, e, EXACT_FILE_LIMIT, rep, R_ATTR)
            if data is not None:
                text = check_hidden(data, e.path, rep)
                if text is not None:
                    for message in gitattributes_problems(text):
                        rep.fail(R_ATTR, e.path, message)
        if np.startswith('tools/dashboard/') or np.startswith(APP + '/'):
            data = _read(tree, e, MAX_BLOB, rep, R_SIZE)
            if data is not None and has_suppression(data):
                rep.fail(R_SUPPRESS, e.path, 'in-code suppression comments are not allowed here')


def agent_config(tree, rep):
    entries = tree.entries()
    if len(entries) > MAX_ENTRIES:
        raise CannotCheck('too many entries')
    check_paths(tree, rep, entries)
    check_exact_content(tree, rep, entries)
    check_svelte_docs_dir(tree, rep, entries)
    check_content(tree, rep, entries)


# ---------------------------------------------------------------------------------------
# Constants read as data (never imported), the cooldown exception, semver
# ---------------------------------------------------------------------------------------

def load_toolchain():
    """S1's toolchain.py of this script's own repository, loaded by box.load_module (its strict constant reader is the one reader)."""
    box = _box()
    try:
        return box.load_module('toolchain')
    except Exception as exc:
        raise CannotCheck('toolchain.py cannot be loaded: %s' % type(exc).__name__)


def read_constants(source, names, kinds=None):
    """Read module-level constants as data with S1's strict reader (`toolchain.read_constant`), never importing the
    file under judgment. A name that is not exactly one plain module-level literal of its type is unreadable, and
    unreadable is treated exactly like different. Returns (values, problems); a name with a problem is not in values.
    For TC-MISE the reader is advisory: a change to a watched tools/ci file is red by blob id whatever this returns, and this only
    names which of the five constants changed (and compares the unchanged file with the dashboard copy)."""
    toolchain = load_toolchain()
    if isinstance(source, str):
        source = source.encode('utf-8')
    values, problems = {}, {}
    for name in names:
        try:
            values[name] = toolchain.read_constant(source, name, (kinds or {}).get(name, str))
        except toolchain.CheckError as exc:
            problems[name] = str(exc)[:100]
    return values, problems


def utc_today():
    """The run date: the one place gate.py reads the clock (UTC). `--today` overrides it for tests."""
    return datetime.datetime.now(datetime.timezone.utc).date().isoformat()


def parse_iso_day(text):
    """A calendar day from ASCII YYYY-MM-DD, else None."""
    if not isinstance(text, str) or not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', text):
        return None
    try:
        return datetime.date.fromisoformat(text)
    except ValueError:
        return None


def cooldown_exception_applies(repo, commit, use, review_day):
    """True when the constant COOLDOWN_EXCEPTIONS names this source and the review day is a real calendar
    day that is not after its last review day. The docs lock, a PR body or any data file is never
    consulted: a data PR cannot widen the exemption. `review_day` is an ISO date string."""
    day = parse_iso_day(review_day)
    if day is None:
        return False
    for entry in COOLDOWN_EXCEPTIONS:
        if entry['repo'] == repo and entry['commit'] == commit and entry['use'] == use:
            return day <= parse_iso_day(entry['last_review_day'])
    return False


# Both are used with fullmatch and hold ASCII digits only: a `$` also matches before a trailing newline, and `\d` takes any Unicode digit
# that int() then reads (S6's request, the same bug class as svelte_docs's own validators).
SEMVER_RE = re.compile(r'([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?')
EXACT_SPEC_RE = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?')


def parse_version(text):
    m = SEMVER_RE.fullmatch(text)
    if not m:
        return None
    pre = tuple(m.group(4).split('.')) if m.group(4) else ()
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), pre)


def _cmp_pre(a, b):
    if a == b:
        return 0
    if not a:
        return 1
    if not b:
        return -1
    for x, y in zip(a, b):
        if x == y:
            continue
        xn, yn = x.isdigit(), y.isdigit()
        if xn and yn:
            return -1 if int(x) < int(y) else 1
        if xn:
            return -1
        if yn:
            return 1
        return -1 if x < y else 1
    return -1 if len(a) < len(b) else 1


def compare_versions(a, b):
    if a[:3] != b[:3]:
        return -1 if a[:3] < b[:3] else 1
    return _cmp_pre(a[3], b[3])


def _partial(text):
    """Parse 1, 1.2, 1.2.3, 1.x, * into (major, minor, patch, pre) with None for wildcards."""
    text = text.strip().lstrip('v=')
    if text in ('', '*', 'x', 'X'):
        return (None, None, None, ())
    m = re.fullmatch(r'([0-9]+|[xX*])(?:\.([0-9]+|[xX*]))?(?:\.([0-9]+|[xX*]))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?', text)
    if not m:
        raise ValueError('bad range term ' + text)
    parts = []
    for g in m.groups()[:3]:
        parts.append(None if g is None or g in 'xX*' else int(g))
    if parts[0] is None:
        return (None, None, None, ())
    if parts[1] is None:
        parts[2] = None
    pre = tuple(m.group(4).split('.')) if m.group(4) else ()
    return (parts[0], parts[1], parts[2], pre)


def _bounds(op, term):
    ma, mi, pa, pre = _partial(term)
    lo = (ma or 0, mi or 0, pa or 0, pre)
    if ma is None:
        return [('>=', (0, 0, 0, ()))]
    if mi is None:
        up = (ma + 1, 0, 0, ())
    elif pa is None:
        up = (ma, mi + 1, 0, ())
    else:
        up = None
    if op in ('', '='):
        if up is None:
            return [('>=', lo), ('<=', lo)]
        return [('>=', lo), ('<', up)]
    if op == '^':
        if ma > 0 or mi is None:
            hi = (ma + 1, 0, 0, ())
        elif mi > 0 or pa is None:
            hi = (0, mi + 1, 0, ())
        else:
            hi = (0, 0, pa + 1, ())
        return [('>=', lo), ('<', hi)]
    if op == '~':
        hi = (ma, (mi or 0) + 1, 0, ()) if mi is not None else (ma + 1, 0, 0, ())
        return [('>=', lo), ('<', hi)]
    if op == '>=':
        return [('>=', lo)]
    if op == '>':
        return [('>=', up)] if up is not None else [('>', lo)]
    if op == '<':
        return [('<', lo)]
    if op == '<=':
        return [('<', up)] if up is not None else [('<=', lo)]
    raise ValueError('bad operator ' + op)


def satisfies(version, spec):
    """npm-style range check for the forms generated project ranges use."""
    v = parse_version(version)
    if v is None:
        return False
    for alternative in spec.split('||'):
        tokens = alternative.split()
        if not tokens:
            tokens = ['*']
        if len(tokens) == 3 and tokens[1] == '-':
            comps = _bounds('>=', tokens[0]) + _bounds('<=', tokens[2])
        else:
            comps = []
            for tok in tokens:
                m = re.match(r'(>=|<=|>|<|=|\^|~)?\s*(.*)$', tok)
                comps.extend(_bounds(m.group(1) or '', m.group(2)))
        ok = True
        for op, bound in comps:
            c = compare_versions(v, bound)
            if (op == '>=' and c < 0) or (op == '>' and c <= 0) or (op == '<' and c >= 0) or (op == '<=' and c > 0):
                ok = False
                break
        if ok and v[3]:
            ok = any(b[3] and b[:3] == v[:3] for _, b in comps)
        if ok:
            return True
    return False


# ---------------------------------------------------------------------------------------
# exact-pins
# ---------------------------------------------------------------------------------------

R_EP_FORBIDDEN = rule('EP-FORBIDDEN-FILE', 'manifest, lockfile, shrinkwrap, .npmrc or npm/pnpm hook file outside apps/dashboard, or inside it a node_modules path component or a manifest below the app root')
R_EP_LOCKFILE = rule('EP-SECOND-LOCKFILE', 'second lockfile or workspace file inside apps/dashboard')
R_EP_NPMRC = rule('EP-NPMRC', 'apps/dashboard/.npmrc differs from the one expected content')
R_EP_PKG_PARSE = rule('EP-PKG-PARSE', 'package.json is not strict JSON')
R_EP_PKG_KEYS = rule('EP-PKG-KEYS', 'package.json key outside the allowlist')
R_EP_PKG_SPEC = rule('EP-PKG-SPEC', 'dependency or override spec that is not exact x.y.z[-pre]')
R_EP_PKG_SCRIPTS = rule('EP-PKG-SCRIPTS', 'root install lifecycle script in package.json')
R_EP_PKG_ALLOW = rule('EP-PKG-ALLOWSCRIPTS', 'allowScripts value other than false')
R_EP_ENGINES = rule('EP-ENGINES', 'engines differ from the Node and npm versions pinned in head')
R_EP_WF_STRINGS = rule('EP-WORKFLOW-STRINGS', 'forbidden command string in dashboard.yml')
R_EP_POLICY = rule('EP-POLICY-DUP', 'policy exception records not unique by (name, version, rule)')

PKG_ALLOWED_KEYS = ('name', 'version', 'private', 'type', 'description', 'license', 'scripts', 'dependencies',
                    'devDependencies', 'optionalDependencies', 'overrides', 'engines', 'allowScripts')
PKG_DEP_SECTIONS = ('dependencies', 'devDependencies', 'optionalDependencies')
PKG_LIFECYCLE = ('preinstall', 'install', 'postinstall', 'prepublish', 'preprepare', 'prepare', 'postprepare',
                 'prepublishOnly', 'prepack', 'postpack', 'publish', 'postpublish', 'dependencies')
MANIFEST_NAMES = ('package.json', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml',
                  'pnpm-workspace.yaml', 'deno.lock', '.npmrc')
LOCKFILE_NAMES = ('package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'pnpm-workspace.yaml',
                  'deno.lock')


def _is_manifest_name(base):
    return base in MANIFEST_NAMES or base.startswith('bun.lock')


def _is_lock_name(base):
    return base in LOCKFILE_NAMES or base.startswith('bun.lock')


# Other package manifests and runtime configs that a package manager or a runtime reads as a project's own: never part of the app, at any depth
# under apps/dashboard (the app root included), where a nested package.json is refused below the root only. Refused to fail closed.
# A tsconfig or jsconfig below the app root (the generated root tsconfig.json is the one allowed): `paths` can redirect an import.
APP_NESTED_CONFIG_RE = re.compile(r'(?:ts|js)config(?:\.[^/]*)?\.json')
APP_EXTRA_MANIFEST_NAMES = ('package.yaml', 'package.json5', 'bunfig.toml', 'deno.json', 'deno.jsonc')


def app_dependency_problem(path):
    """Why a path under apps/dashboard may not be committed there, or None. A `node_modules` path component (compared after the folding of the
    other path rules: NFKC, case folding, trailing dots and spaces dropped) at any depth is a committed copy of a package that a bare import
    resolves to before the app's own install, outside the lockfile, the lock review and tree-inventory; a manifest name below the app root
    (package.json, the lockfile names, .npmrc and the others _is_manifest_name knows) declares a package or a
    lifecycle script that the install may run. The app's own root package.json is the one manifest."""
    comps = [norm_component(c) for c in path.split('/')]
    if comps[:2] != APP.split('/') or len(comps) < 3:
        return None
    below = comps[2:]
    if 'node_modules' in below:
        return 'a node_modules path component: a committed copy of a package, outside the lockfile and the lock review'
    if len(below) > 1 and APP_NESTED_CONFIG_RE.fullmatch(below[-1]):
        return 'a nested tsconfig or jsconfig: its paths setting can redirect an import to a file the lock does not cover'
    if below[-1] in APP_EXTRA_MANIFEST_NAMES:
        return 'a package manifest or runtime configuration of another package manager or runtime: the app has none'
    if len(below) > 1 and _is_manifest_name(below[-1]):
        return 'a manifest below the app root: it can declare a package or an install script that is not the app\'s own'
    return None


def check_forbidden_files(entries, rep):
    for e in entries:
        comps = [norm_component(c) for c in e.path.split('/')]
        base = comps[-1]
        if base.startswith('.npm-extension.') or base.startswith('.pnpmfile.'):
            rep.fail(R_EP_FORBIDDEN, e.path, 'npm or pnpm hook file')
            continue
        in_app = comps[:2] == ['apps', 'dashboard']
        if base == '.npmrc' and e.path != APP + '/.npmrc':
            rep.fail(R_EP_FORBIDDEN, e.path, 'only apps/dashboard/.npmrc may exist')
            continue
        problem = app_dependency_problem(e.path) if in_app else None
        if problem is None and 'node_modules' in comps:
            problem = 'a node_modules path component anywhere in the repository: a committed copy of a package, outside the lockfile and the lock review'
        if problem is not None and not (_is_lock_name(base) and 'node_modules' not in comps):      # a nested lockfile is EP-SECOND-LOCKFILE, below
            rep.fail(R_EP_FORBIDDEN, e.path, problem)
            continue
        if not _is_manifest_name(base):
            continue
        if in_app:
            if _is_lock_name(base) and e.path not in (APP_LOCK,):
                rep.fail(R_EP_LOCKFILE, e.path, 'second lockfile or workspace file in the app')
        elif len(comps) == 1 or comps[0] == 'apps':
            # repository root, apps/, and anything under apps/ outside apps/dashboard/.
            rep.fail(R_EP_FORBIDDEN, e.path, 'a parent manifest or lockfile changes what npm treats as the project root')


def read_pins(tree):
    """Node version from head's mise.toml and mise.lock, npm version from head's toolchain.py (data only)."""
    import tomllib
    pins = {}
    toml_entry = tree.get('tools/dashboard/mise.toml')
    lock_entry = tree.get('tools/dashboard/mise.lock')
    tc_entry = tree.get('tools/dashboard/toolchain.py')
    if toml_entry is None or lock_entry is None or tc_entry is None:
        raise CannotCheck('head has no tools/dashboard/mise.toml, mise.lock or toolchain.py to read the pins from')
    try:
        manifest = tomllib.loads(tree.read(toml_entry, 16384).decode('utf-8'))
        lock = tomllib.loads(tree.read(lock_entry, 16384).decode('utf-8'))
    except (ValueError, UnicodeDecodeError) as exc:
        raise CannotCheck('cannot parse the mise files: %s' % str(exc)[:80])
    tools = manifest.get('tools')
    if not isinstance(tools, dict):
        raise CannotCheck('mise.toml has no [tools] table')
    node_manifest = tools.get('node')
    node_lock = None
    lock_tools = lock.get('tools')
    nodes = lock_tools.get('node') if isinstance(lock_tools, dict) else None
    if isinstance(nodes, list) and len(nodes) == 1 and isinstance(nodes[0], dict):
        node_lock = nodes[0].get('version')
    pins['node_manifest'] = node_manifest
    pins['node_lock'] = node_lock
    values, problems = read_constants(tree.read(tc_entry, MAX_BLOB), ['NPM_VERSION'], {'NPM_VERSION': str})
    if problems:
        raise CannotCheck('NPM_VERSION is not readable from tools/dashboard/toolchain.py: ' + problems['NPM_VERSION'])
    pins['npm'] = values['NPM_VERSION']
    return pins


def package_json_problems(obj, pins):
    """Return (rule, message) problems for a parsed package.json."""
    out = []
    if not isinstance(obj, dict):
        return [(R_EP_PKG_PARSE, 'top level must be an object')]
    for key in obj:
        if key not in PKG_ALLOWED_KEYS:
            out.append((R_EP_PKG_KEYS, 'key ' + ascii(key) + ' is not allowed'))
    for section in PKG_DEP_SECTIONS:
        deps = obj.get(section)
        if deps is None:
            continue
        if not isinstance(deps, dict):
            out.append((R_EP_PKG_SPEC, section + ' must be an object'))
            continue
        for name, spec in deps.items():
            if not isinstance(spec, str) or not EXACT_SPEC_RE.fullmatch(spec):
                out.append((R_EP_PKG_SPEC, '%s: %s is not an exact version' % (ascii(name), ascii(spec))))

    def walk_overrides(node, trail):
        if isinstance(node, dict):
            for k, v in node.items():
                walk_overrides(v, trail + '/' + k)
        elif not isinstance(node, str) or not EXACT_SPEC_RE.fullmatch(node):
            out.append((R_EP_PKG_SPEC, 'overrides%s: %s is not an exact version' % (ascii(trail), ascii(node))))

    if 'overrides' in obj:
        if not isinstance(obj['overrides'], dict):
            out.append((R_EP_PKG_SPEC, 'overrides must be an object'))
        else:
            walk_overrides(obj['overrides'], '')
    scripts = obj.get('scripts')
    if scripts is not None:
        if not isinstance(scripts, dict) or not all(isinstance(v, str) for v in scripts.values()):
            out.append((R_EP_PKG_SCRIPTS, 'scripts must be an object of strings'))
        else:
            for name in scripts:
                if name in PKG_LIFECYCLE:
                    out.append((R_EP_PKG_SCRIPTS, 'root lifecycle script ' + ascii(name)))
    allow = obj.get('allowScripts')
    if allow is not None:
        if not isinstance(allow, dict) or any(v is not False for v in allow.values()):
            out.append((R_EP_PKG_ALLOW, 'allowScripts may hold only false'))
    if pins is not None:
        engines = obj.get('engines')
        if pins['node_manifest'] != pins['node_lock'] or not isinstance(pins['node_manifest'], str):
            out.append((R_EP_ENGINES, 'mise.toml and mise.lock do not agree on one Node version'))
        elif not isinstance(engines, dict) or set(engines.keys()) != {'node', 'npm'} \
                or engines.get('node') != pins['node_manifest'] or engines.get('npm') != pins['npm']:
            out.append((R_EP_ENGINES, 'engines must be exactly {node: %s, npm: %s}' % (pins['node_manifest'], pins['npm'])))
    return out


NPM_WORD = r'(?<![A-Za-z0-9_-])npm\s+(?:%s)(?![A-Za-z0-9_-])'
FORBIDDEN_WORKFLOW_STRINGS = (
    (re.compile(r'(?<![A-Za-z0-9_-])npx(?![A-Za-z0-9_-])'), 'npx'),
    (re.compile(NPM_WORD % 'test|tst|t|start|stop|restart|update|up|upgrade|udpate|rebuild|rb|exec|x|explore|(?:run|run-script|rum|urn)\\s+build|'
                'audit\\s+fix|install-test|it|install-ci-test|cit|add|publish|pack|link|ln|dedupe|prune|uninstall|un|remove|rm'),
     'an npm command other than ci, install --package-lock-only, ls and audit signatures'),
    (re.compile(r'(?<![A-Za-z0-9_-])npm\s+(?:install|i|in|ins|inst|insta|instal|isnt|isnta|isntal|isntall)(?![A-Za-z0-9_-])(?![^\n]*--package-lock-only)'),
     'npm install without --package-lock-only'),
    (re.compile(r'(?<![A-Za-z0-9_-])--force(?![A-Za-z0-9_-])'), '--force'),
    (re.compile(r'vite\s+(build|preview)'), 'vite build or preview'),
    (re.compile(r'(?i)playwright'), 'playwright'),
    (re.compile(r'(?i)setup-node|actions/cache|actions/upload-artifact|actions/download-artifact'), 'setup-node, cache or artifact action'),
)


def forbidden_workflow_strings(text):
    out = []
    for rx, label in FORBIDDEN_WORKFLOW_STRINGS:
        if rx.search(text):
            out.append(label)
    return out


def exact_pins(tree, rep):
    entries = tree.entries()
    check_forbidden_files(entries, rep)
    npmrc = tree.get(APP + '/.npmrc')
    if npmrc is not None and npmrc.is_blob():
        check_npmrc(tree, npmrc, rep, R_EP_NPMRC)
    elif tree.get(APP_PKG) is not None:
        rep.fail(R_EP_NPMRC, APP + '/.npmrc', 'missing while package.json exists')
    pkg = tree.get(APP_PKG)
    if pkg is not None and pkg.is_blob():
        data = _read(tree, pkg, MAX_BLOB, rep, R_EP_PKG_PARSE)
        if data is not None:
            try:
                obj = strict_json(data, MAX_BLOB)
            except (ValueError, UnicodeDecodeError) as exc:
                rep.fail(R_EP_PKG_PARSE, pkg.path, str(exc)[:100])
            else:
                for rule_id, message in package_json_problems(obj, read_pins(tree)):
                    rep.fail(rule_id, pkg.path, message)
    wf = tree.get('.github/workflows/dashboard.yml')
    if wf is not None and wf.is_blob():
        data = _read(tree, wf, MAX_BLOB, rep, R_EP_WF_STRINGS)
        if data is not None:
            for label in forbidden_workflow_strings(data.decode('utf-8', 'replace')):
                rep.fail(R_EP_WF_STRINGS, wf.path, 'forbidden: ' + label)
    policy = tree.get('tools/dashboard/review-policy.json')
    if policy is not None and policy.is_blob():
        data = _read(tree, policy, MAX_BLOB, rep, R_EP_POLICY)
        if data is not None:
            try:
                obj = strict_json(data, MAX_BLOB)
            except (ValueError, UnicodeDecodeError):
                obj = None
            for message in policy_duplicate_problems(obj):
                rep.fail(R_EP_POLICY, policy.path, message)


def policy_duplicate_problems(obj):
    """Policy exception records are unique by (name, version, rule)."""
    if not isinstance(obj, dict) or not isinstance(obj.get('exceptions'), list):
        return []
    seen = set()
    out = []
    for rec in obj['exceptions']:
        if not isinstance(rec, dict):
            continue
        key = (rec.get('name'), rec.get('version'), rec.get('rule'))
        if key in seen:
            out.append('duplicate record for %s@%s rule %s' % tuple(ascii(k) for k in key))
        seen.add(key)
    return out


# ---------------------------------------------------------------------------------------
# register
# ---------------------------------------------------------------------------------------

R_RG_FORMAT = rule('RG-FORMAT', 'GENERATOR.manifest or the DEVIATIONS.md table cannot be parsed')
R_RG_DUP = rule('RG-DUPLICATE-ID', 'a deviation ID appears twice')
R_RG_KIND = rule('RG-ROW-KIND', 'row with an unknown kind, a bad path or the wrong kind for its path')
R_RG_ABSENT = rule('RG-ROW-ABSENT', 'add or edit row for a path that is absent')
R_RG_HASH = rule('RG-HASH', 'row hash differs from the committed blob')
R_RG_UNREG = rule('RG-UNREGISTERED', 'path outside the manifest, the exempt records and lane space without an add row, or a changed generated file without an edit row')
R_RG_REMOVE = rule('RG-REMOVE', 'generated path missing without a remove row, or a remove row for a present path')
R_RG_FOUNDATION = rule('RG-FOUNDATION', 'foundation path missing or without its add row')
R_RG_DEPS = rule('RG-DEPENDENCY-PATH', 'a node_modules path component or a manifest below the app root under apps/dashboard (pre-seed and seeded)')
R_RG_D8 = rule('RG-D8', 'D8 pin outside its generated range, or a lockstep pair that differs')

APP_RECORDS = ('GENERATOR.md', 'GENERATOR.manifest', 'DEVIATIONS.md')
APP_EXEMPT = APP_RECORDS + ('package-lock.json', 'package-lock.review.json')
APP_FOUNDATION_ADD = ('src/routes/+layout.ts', 'playwright-image.lock')
APP_FOUNDATION_OPTIONAL = ('STYLE_GUIDE.md',)
ROW_KINDS = ('add', 'edit', 'remove', 'note')
# Appendix B: the 38 files sv 1.7.1 generates under apps/dashboard, sorted by path bytes. A copy of generate.EXPECTED_PATHS (S5): the test
# GeneratedPaths.test_the_copy_equals_generate_expected_paths fails when the two differ. Deferred: would need a guard change (box._SIBLINGS
# does not list `generate`, so gate.py cannot call generate.manifest_problems(text) through box.load_module; coordinator decision of
# 2026-11-30: no guard change). parse_manifest below is therefore a second validator held equal to S5's by copies and drift tests.
GENERATED_PATHS = (
    '.claude/CLAUDE.md',
    '.claude/agents/svelte-file-editor.md',
    '.claude/skills/svelte-code-writer/SKILL.md',
    '.claude/skills/svelte-core-bestpractices/SKILL.md',
    '.claude/skills/svelte-core-bestpractices/references/attach.md',
    '.claude/skills/svelte-core-bestpractices/references/await-expressions.md',
    '.claude/skills/svelte-core-bestpractices/references/bind.md',
    '.claude/skills/svelte-core-bestpractices/references/each.md',
    '.claude/skills/svelte-core-bestpractices/references/hydratable.md',
    '.claude/skills/svelte-core-bestpractices/references/inspect.md',
    '.claude/skills/svelte-core-bestpractices/references/render.md',
    '.claude/skills/svelte-core-bestpractices/references/snippet.md',
    '.claude/skills/svelte-core-bestpractices/references/svelte-reactivity.md',
    '.gitignore',
    '.mcp.json',
    '.npmrc',
    '.prettierignore',
    '.vscode/extensions.json',
    'AGENTS.md',
    'README.md',
    'eslint.config.js',
    'package.json',
    'playwright.config.ts',
    'prettier.config.js',
    'src/app.d.ts',
    'src/app.html',
    'src/lib/assets/favicon.svg',
    'src/lib/index.ts',
    'src/lib/vitest-examples/Welcome.svelte',
    'src/lib/vitest-examples/Welcome.svelte.spec.ts',
    'src/lib/vitest-examples/greet.spec.ts',
    'src/lib/vitest-examples/greet.ts',
    'src/routes/+layout.svelte',
    'src/routes/+page.svelte',
    'src/routes/page.svelte.e2e.ts',
    'static/robots.txt',
    'tsconfig.json',
    'vite.config.ts',
)
# A copy of generate.ENTRY_PATTERN (used with fullmatch, ASCII digits, a size without leading zeros and at most 16 digits, mode 644 or 755)
# and of the six header lines that generate.header_lines writes (the Node line may name any version). GeneratedPaths.test_the_headers_...
# and the bad-manifest cases fail when this validator and S5's disagree.
MANIFEST_LINE_RE = re.compile(r'([0-9a-f]{64})\t(0|[1-9][0-9]{0,15})\t(644|755)\t(.+)')
MANIFEST_NODE_RE = re.compile(r'# node ([0-9]+\.[0-9]+\.[0-9]+) lts=([A-Za-z]+)')


def manifest_headers(node_version, lts):
    return [
        '# generator sv 1.7.1 sha512-6+IJhXA/4dZooCB1RxZgXsQ5S+J+++dUzkhlQ1PgUxU14rj2TdVhDjyLO+pU651vU5wFN2hppdrMZaBC+hMZmA== '
        '(tag sv@1.7.1 9348502bdfa29b1f1fe5269a07900c48616abd46)',
        '# generator @sveltejs/sv-utils 1.1.4 sha512-cso0ZY/Qu1LdJPN8EcKQv3pBkIOfYprSWWLp7AyQ4iLbHYzbqwFakIK+ip/o5w7IIqoSf2qYw7ZgNGu68nHc5g==',
        '# argv node gen/sv/dist/bin.mjs create apps/dashboard --template minimal --types ts --no-install --package-manager npm --add eslint '
        'prettier vitest=usages:unit,component playwright=demo:no sveltekit-adapter=adapter:static '
        'ai-tools=ide:claude-code+delivery:tools+tools:mcp,svelte-code-writer,svelte-core-bestpractices,svelte-file-editor'
        '+mcpSetup:local+agentsMd:yes+optInSkills:none',
        '# node %s lts=%s' % (node_version, lts),
        '# umask 022',
        '# modes normalised to 644 or 755; mtimes ignored',
    ]


def parse_manifest(text):
    """GENERATOR.manifest as strictly as generate.manifest_problems reads it (the validator S5 owns): LF text with one final newline,
    the six header lines of the generator, only before the entries, then sha256<TAB>size<TAB>mode<TAB>path lines sorted by path bytes,
    each path once, and nothing else. Every departure is a problem (the register reports it as RG-FORMAT); a line that is not an entry is
    named, not skipped. Returns ({path: sha256}, problems)."""
    entries = {}
    problems = []
    if '\r' in text or not text.endswith('\n') or text.endswith('\n\n'):
        problems.append('the manifest is not LF text with one final newline')
    headers = []
    last = None
    for n, line in enumerate(text[:-1].split('\n') if text.endswith('\n') else text.split('\n'), 1):
        if line.startswith('#'):
            if entries:
                problems.append('line %d: a header line after the entries' % n)
            headers.append(line)
            continue
        m = MANIFEST_LINE_RE.fullmatch(line)
        if not m:
            problems.append('line %d: not a manifest entry' % n)
            continue
        path = m.group(4)
        if path in entries:
            problems.append('line %d: duplicate path' % n)
        key = path.encode('utf-8', 'surrogatepass')
        if last is not None and key < last:
            problems.append('line %d: paths are not sorted by bytes' % n)
        last = key
        entries[path] = m.group(1)
    node = MANIFEST_NODE_RE.fullmatch(headers[3]) if len(headers) > 3 else None
    if node is None or headers != manifest_headers(node.group(1), node.group(2)):
        problems.append('the manifest headers are not the ones the generator writes')
    if not entries:
        problems.append('no manifest entries')
    else:
        have = set(entries)
        problems.extend('the manifest lacks a generated path: ' + ascii(p) for p in GENERATED_PATHS if p not in have)
        problems.extend('the manifest lists a path the generator does not write: ' + ascii(p)
                        for p in sorted(have - set(GENERATED_PATHS), key=lambda q: q.encode('utf-8', 'surrogateescape')))
    return entries, problems


def split_cells(line):
    inner = line.strip()
    if inner.startswith('|'):
        inner = inner[1:]
    if inner.endswith('|') and not inner.endswith('\\|'):
        inner = inner[:-1]
    return [c.replace('\\|', '|').strip() for c in re.split(r'(?<!\\)\|', inner)]


def parse_deviations(text):
    """Find the register table: a header with ID, Kind, File and a committed-hash column."""
    lines = text.split('\n')
    for i, line in enumerate(lines):
        if not line.lstrip().startswith('|'):
            continue
        cells = [c.lower().strip('` ') for c in split_cells(line)]
        if 'id' in cells and 'kind' in cells and 'file' in cells and any('committed' in c for c in cells):
            col = {name: cells.index(name) for name in ('id', 'kind', 'file')}
            col['committed'] = next(j for j, c in enumerate(cells) if 'committed' in c)
            col['change'] = next((j for j, c in enumerate(cells) if c.startswith('change')), None)
            if i + 1 >= len(lines) or not re.fullmatch(r'\s*\|?[\s:|-]+\|?\s*', lines[i + 1]):
                return None, ['the table header has no separator row']
            rows = []
            for line2 in lines[i + 2:]:
                if not line2.lstrip().startswith('|'):
                    break
                c = split_cells(line2)
                if len(c) <= max(v for v in col.values() if v is not None):
                    return None, ['a table row has too few cells']
                rows.append({
                    'ids': re.findall(r'[A-Za-z]+[0-9]+[a-z]?', c[col['id']]),
                    'kind': c[col['kind']].strip('` ').lower(),
                    'file': c[col['file']].strip('` '),
                    'committed': c[col['committed']].strip('` ').lower(),
                    'change': c[col['change']] if col['change'] is not None else '',
                })
            return rows, []
    return None, ['no register table found']


def lane_owned(path):
    if path.startswith('src-tauri/'):
        return True
    if path.startswith('src/routes/') or path.startswith('src/lib/'):
        return not re.fullmatch(r'src/routes/\+layout\.[^/]*|src/routes/\+page\.svelte|src/lib/index\.ts', path)
    return False


def config_or_dot(path):
    """A dot or a config path, compared without regard to case or Unicode form (the folding of the other path rules): a dot component, a
    `*.config.*` name, an `.env*` name."""
    parts = [norm_component(p) for p in path.split('/')]
    base = parts[-1]
    return any(p.startswith('.') for p in parts) or bool(re.fullmatch(r'[^/]*\.config\.[^/]*', base)) \
        or base.startswith('.env')


D8_ITEM_RE = re.compile(r'^\s*`?([@A-Za-z0-9._/-]+)`?\s*:\s*`?([^`>→]+?)`?\s*(?:(?:->|→).*)?$')


def check_d8(rows, pkg_obj, rep, where):
    d8 = [r for r in rows if any(i.upper() == 'D8' for i in r['ids'])]
    deps = {}
    for section in PKG_DEP_SECTIONS:
        if isinstance(pkg_obj, dict) and isinstance(pkg_obj.get(section), dict):
            deps.update(pkg_obj[section])
    for row in d8:
        for item in re.split(r'<br\s*/?>|;|\n', row['change']):
            if not item.strip():
                continue
            m = D8_ITEM_RE.match(item)
            if not m:
                continue
            name, spec_range = m.group(1), m.group(2).strip()
            if name not in deps:
                rep.fail(R_RG_D8, where, ascii(name) + ' is not a dependency of package.json')
                continue
            try:
                ok = satisfies(deps[name], spec_range)
            except ValueError:
                ok = False
            if not ok:
                rep.fail(R_RG_D8, where, '%s %s is outside its generated range %s' % (ascii(name), ascii(deps[name]), ascii(spec_range)))
    for a, b in (('playwright', '@playwright/test'), ('vitest', '@vitest/browser-playwright')):
        if a in deps and b in deps and deps[a] != deps[b]:
            rep.fail(R_RG_D8, where, 'lockstep pair %s and %s differ' % (a, b))


# The state before the seed: apps/dashboard exists because a lane merged its own paths first (the UI contract and its fixtures), and the
# generator has not run. It is explicit, not a guess from what is missing: GENERATOR.manifest is absent, none of the generator's records, no
# package.json and no lockfile exists, and every path is a regular file of mode 100644 (no executable) that a lane owns and that is not a dot or a config file. Anything
# else without the records (a package.json, a dot file, a path outside the lane space, a single record, a directory entry that is not a
# file) is the seed done wrongly or half done and stays red. Once GENERATOR.manifest exists, every rule below applies unchanged.
PRE_SEED_ABSENT = APP_RECORDS + ('package.json', 'package-lock.json', 'package-lock.review.json')


def pre_seed(rel):
    """True when `rel` (the paths under apps/dashboard) is the pre-seed state: lane-owned regular files only, none of PRE_SEED_ABSENT."""
    if any(p in rel for p in PRE_SEED_ABSENT):
        return False
    return all(rel[p].is_blob() and rel[p].mode == '100644' and lane_owned(p) and not config_or_dot(p) for p in rel)


def register(tree, rep):
    entries = [e for e in tree.entries() if e.path.startswith(APP + '/')]
    if not entries:
        return
    rel = {e.path[len(APP) + 1:]: e for e in entries}
    refused = False
    for e in entries:
        problem = app_dependency_problem(e.path)
        if problem is not None:
            rep.fail(R_RG_DEPS, e.path, problem)
            refused = True
    if not refused and pre_seed(rel):
        rep.info.append('%s holds only lane-owned files (%d): the generator has not been seeded yet' % (APP, len(rel)))
        return
    hashes = {}

    def sha(path):
        if path not in hashes:
            e = rel[path]
            hashes[path] = hashlib.sha256(tree.read(e, MAX_BLOB)).hexdigest() if e.is_blob() else None
        return hashes[path]

    for path in APP_RECORDS + ('package-lock.json', 'package-lock.review.json') + APP_FOUNDATION_ADD:
        if path not in rel:
            rep.fail(R_RG_FOUNDATION, APP + '/' + path, 'missing')
    if 'GENERATOR.manifest' not in rel or 'DEVIATIONS.md' not in rel:
        return
    wrong_mode = False
    for path in APP_RECORDS:        # S5's commit_check: the three records are regular, non-executable files (mode 100644), nothing else
        if path in rel and rel[path].mode != '100644':
            rep.fail(R_RG_FORMAT, APP + '/' + path, 'a record file is mode 100644 (this one is %s)' % ascii(rel[path].mode))
            wrong_mode = True
    if wrong_mode:
        return
    try:
        manifest, problems = parse_manifest(tree.read(rel['GENERATOR.manifest'], MAX_BLOB).decode('utf-8'))
        rows, rproblems = parse_deviations(tree.read(rel['DEVIATIONS.md'], MAX_BLOB).decode('utf-8'))
    except UnicodeDecodeError:
        rep.fail(R_RG_FORMAT, APP, 'a record is not valid UTF-8')
        return
    for message in problems:
        rep.fail(R_RG_FORMAT, APP + '/GENERATOR.manifest', message)
    for message in rproblems:
        rep.fail(R_RG_FORMAT, APP + '/DEVIATIONS.md', message)
    if rows is None:
        return
    seen_ids = set()
    by_path = {}
    for row in rows:
        for rid in row['ids']:
            if rid in seen_ids:
                rep.fail(R_RG_DUP, APP + '/DEVIATIONS.md', 'ID ' + ascii(rid) + ' appears twice')
            seen_ids.add(rid)
        if row['kind'] not in ROW_KINDS:
            rep.fail(R_RG_KIND, APP + '/DEVIATIONS.md', 'unknown kind ' + ascii(row['kind']))
            continue
        if row['kind'] == 'note':
            continue
        path = row['file']
        if not path or path.startswith('/') or '..' in path.split('/') or path.startswith('./'):
            rep.fail(R_RG_KIND, APP + '/DEVIATIONS.md', 'row path ' + ascii(path) + ' is not a relative path inside the app')
            continue
        by_path.setdefault(path, []).append(row)

    # 1. Every manifest path: equal hash, or an edit row with the committed hash, or a remove row.
    for path, want in manifest.items():
        kinds = {r['kind'] for r in by_path.get(path, [])}
        if path not in rel:
            if 'remove' not in kinds:
                rep.fail(R_RG_REMOVE, APP + '/' + path, 'generated file is missing and no remove row exists')
            continue
        if 'add' in kinds:
            rep.fail(R_RG_KIND, APP + '/' + path, 'an add row names a generated path')
        if sha(path) == want:
            continue
        if not any(r['kind'] == 'edit' and r['committed'] == sha(path) for r in by_path.get(path, [])):
            rep.fail(R_RG_UNREG, APP + '/' + path, 'differs from the manifest without an edit row holding its committed hash')
    # Rows against files.
    for path, prow in by_path.items():
        for row in prow:
            if row['kind'] == 'remove':
                if path in rel:
                    rep.fail(R_RG_REMOVE, APP + '/' + path, 'a remove row names a path that exists')
                continue
            if path.endswith('/'):
                if not any(p.startswith(path) for p in rel):
                    rep.fail(R_RG_ABSENT, APP + '/' + path, 'row for a directory with no files')
                continue
            if path not in rel:
                rep.fail(R_RG_ABSENT, APP + '/' + path, 'row for an absent path')
            elif row['kind'] == 'edit' and path not in manifest:
                rep.fail(R_RG_KIND, APP + '/' + path, 'an edit row names a path outside the manifest')
            elif sha(path) != row['committed']:
                rep.fail(R_RG_HASH, APP + '/' + path, 'row hash differs from the committed blob')

    def has_add(path):
        return any(r['kind'] == 'add' and (r['committed'] == sha(path) if not path.endswith('/') else True)
                   for r in by_path.get(path, []))

    # 2, 3, 4. Foundation paths, lane space, everything else.
    for path in sorted(rel):
        if path in manifest or path in APP_EXEMPT or path.startswith('svelte-docs/'):
            continue
        if lane_owned(path) and not config_or_dot(path):
            continue
        if not has_add(path):
            rep.fail(R_RG_UNREG, APP + '/' + path, 'added path has no add row with its committed hash')
    for path in APP_FOUNDATION_ADD + APP_FOUNDATION_OPTIONAL:
        if path in rel and path not in manifest and not has_add(path):
            rep.fail(R_RG_FOUNDATION, APP + '/' + path, 'foundation path has no add row')
    if any(p.startswith('svelte-docs/') for p in rel) and 'svelte-docs/' not in by_path:
        rep.fail(R_RG_FOUNDATION, APP + '/svelte-docs/', 'the snapshot directory has no add row')
    pkg = rel.get('package.json')
    if pkg is not None and pkg.is_blob():
        try:
            obj = strict_json(tree.read(pkg, MAX_BLOB), MAX_BLOB)
        except (ValueError, UnicodeDecodeError):
            obj = None
        if obj is not None:
            check_d8(rows, obj, rep, APP + '/package.json')


# ---------------------------------------------------------------------------------------
# plan and toolchain-changed
# ---------------------------------------------------------------------------------------

R_PL_TOOLCHAIN = rule('PL-TDEP-TOOLCHAIN', 'package.json or the lock changed together with the toolchain files (outside the engines-only Node bump)')
R_PL_MCP = rule('PL-MCP-TRIPWIRE', '@sveltejs/mcp version changed while no bundle-surface baseline exists')
R_PL_LOCK = rule('PL-LOCK-MISSING', 'package.json present without the lock and the stamp')
R_PL_JSON = rule('PL-JSON', 'package.json or the lock cannot be parsed for the plan')
R_TC_FILES = rule('TC-FILES', 'toolchain files changed (named, one finding per file)')
R_TC_MISE = rule('TC-MISE', 'a watched tools/ci file (TC_WATCHED_PATHS) differs between base and head in any way, a path was added under tools/ci/ '
                            '(TC_ADDED_PREFIXES), or the five mise constants differ from the dashboard copies or are unreadable')

# The tools/ci paths whose any change between base and head is a red TC-MISE (blob id and mode, so an addition, a removal, a changed
# byte and a mode change all count). An entry that ends in "/" is a prefix (every file under it); any other entry is one exact path.
# The set is the file that carries the five constants plus every tools/ci file it imports, reads or starts (the closure; see
# tests/test_gate_round11.py, which reads the real files and fails when a watched .py file refers to a tools/ci file outside this
# tuple). Widening it is an edit of this tuple only. The five constants are read only from TC_CONSTANTS_PATH, and only to name
# which of them changed: the decision never depends on that reading.
TC_WATCHED_PATHS = (
    'tools/ci/toolchain.py',
    'tools/ci/run.py',
    'tools/ci/supervisor.py',
    'tools/ci/mise.toml',
    'tools/ci/mise.lock',
)
TC_CONSTANTS_PATH = 'tools/ci/toolchain.py'
# A path under one of these prefixes that is in head and not in base is a red TC-MISE too, whatever it is (any depth, any name, any entry
# type: file, executable, symlink, submodule). Paths are compared exactly as git spells them; a rename into or within the directory is an
# add. Edits to existing files outside TC_WATCHED_PATHS and removals stay quiet.
TC_ADDED_PREFIXES = ('tools/ci/',)

MCP_LOCK_KEY = 'node_modules/@sveltejs/mcp'
MCP_BASELINE_FIELD = 'bundle_surface_baseline'


def _blob_changed(base, head, path):
    return base.blob_id(path) != head.blob_id(path)


def changed_files(base, head, prefix='', exact=()):
    """Paths under prefix (or equal to one of exact) that differ between two trees, additions and deletions included."""
    paths = {e.path for e in base.entries()} | {e.path for e in head.entries()}
    out = []
    for p in sorted(paths):
        if (prefix and p.startswith(prefix)) or p in exact:
            b, h = base.get(p), head.get(p)
            if (b is None) != (h is None) or (b and h and (b.mode != h.mode or base.blob_id(p) != head.blob_id(p))):
                out.append(p)
    return out


def _json_of(tree, path):
    e = tree.get(path)
    if e is None or not e.is_blob():
        return None
    return strict_json(tree.read(e, MAX_BLOB), MAX_BLOB)


def engines_only_change(base, head):
    """True when package.json and the lock differ from base only in the root engines."""
    try:
        bp, hp = _json_of(base, APP_PKG), _json_of(head, APP_PKG)
        bl, hl = _json_of(base, APP_LOCK), _json_of(head, APP_LOCK)
    except (ValueError, UnicodeDecodeError):
        return False
    if None in (bp, hp, bl, hl) or not all(isinstance(x, dict) for x in (bp, hp, bl, hl)):
        return False
    bp2, hp2 = dict(bp), dict(hp)
    bp2.pop('engines', None)
    hp2.pop('engines', None)
    if bp2 != hp2:
        return False
    for lock in (bl, hl):
        if not isinstance(lock.get('packages'), dict) or not isinstance(lock['packages'].get(''), dict):
            return False
    bl2 = json.loads(json.dumps(bl))
    hl2 = json.loads(json.dumps(hl))
    bl2['packages'][''].pop('engines', None)
    hl2['packages'][''].pop('engines', None)
    return bl2 == hl2


def mcp_version(tree):
    try:
        lock = _json_of(tree, APP_LOCK)
    except (ValueError, UnicodeDecodeError):
        raise CannotCheck('the lock does not parse')
    if not isinstance(lock, dict):
        return None
    pkgs = lock.get('packages')
    if not isinstance(pkgs, dict):
        return None
    entry = pkgs.get(MCP_LOCK_KEY)
    return entry.get('version') if isinstance(entry, dict) else None


def plan(base, head, rep):
    """Compute T_dep, T and the changed tool files, and fail the rules that need both trees."""
    pinned_files_kept(base, head, rep)
    pinned_code_kept(base, head, rep)
    check_ci_listing(head, rep)
    t_dep = _blob_changed(base, head, APP_PKG) or _blob_changed(base, head, APP_LOCK)
    t_all = t_dep or _blob_changed(base, head, STAMP)
    toolchain = changed_files(base, head, exact=TOOLCHAIN_FILES)
    tools = changed_files(base, head, prefix='tools/dashboard/')
    bump = False
    if t_dep and toolchain:
        bump = engines_only_change(base, head)
        if not bump:
            rep.fail(R_PL_TOOLCHAIN, APP, 'package.json or the lock changed together with %s; a toolchain change and a '
                     'dependency change are separate PRs (only the engines-only Node or npm bump may combine)'
                     % ', '.join(ascii(p) for p in toolchain))
    elif t_dep:
        bump = False
    if head.get(APP_PKG) is not None and (head.get(APP_LOCK) is None or head.get(STAMP) is None):
        rep.fail(R_PL_LOCK, APP_PKG, 'package.json is present without the lock and the stamp')
    try:
        before, after = mcp_version(base), mcp_version(head)
    except CannotCheck:
        rep.fail(R_PL_JSON, APP_LOCK, 'the lock does not parse')
        before = after = None
    if before is not None and before != after:
        baseline = None
        try:
            stamp = _json_of(base, STAMP)
            baseline = stamp.get(MCP_BASELINE_FIELD) if isinstance(stamp, dict) else None
        except (ValueError, UnicodeDecodeError):
            baseline = None
        if not baseline:
            rep.fail(R_PL_MCP, MCP_LOCK_KEY, '@sveltejs/mcp %s changes to %s while no baseline exists in base' % (
                ascii(before), ascii(after)))
    return {'t_dep': t_dep, 't': t_all, 'toolchain_changed': bool(toolchain), 'node_bump': bump,
            'changed_tool_files': tools}


def format_plan(result):
    lines = ['t_dep=%s' % str(result['t_dep']).lower(), 't=%s' % str(result['t']).lower(),
             'toolchain_changed=%s' % str(result['toolchain_changed']).lower(),
             'node_bump=%s' % str(result['node_bump']).lower(),
             'changed_tool_files=%d' % len(result['changed_tool_files'])]
    return lines


def plan_summary(result):
    out = ['### dashboard plan', ''] + ['- ' + line for line in format_plan(result)]
    if result['changed_tool_files']:
        out += ['', 'Changed files under tools/dashboard/:', '```']
        out += [ascii(p) for p in result['changed_tool_files']]
        out += ['```']
    return '\n'.join(out) + '\n'


def read_origin_blobs(source):
    """ORIGIN_BLOBS of the copied helpers: a module-level dict literal {tools/ci path: 40-hex git blob id}."""
    try:
        module = ast.parse(source if isinstance(source, str) else source.decode('utf-8'))
    except (SyntaxError, ValueError, UnicodeDecodeError):
        return None
    found = [n for n in module.body if isinstance(n, ast.Assign) and len(n.targets) == 1
             and isinstance(n.targets[0], ast.Name) and n.targets[0].id == 'ORIGIN_BLOBS']
    if len(found) != 1:
        return None
    try:
        value = ast.literal_eval(found[0].value)
    except ValueError:
        return None
    if not isinstance(value, dict) or not all(isinstance(k, str) and isinstance(v, str)
                                              and re.fullmatch(r'[0-9a-f]{40}', v) for k, v in value.items()):
        return None
    return value


def tc_watched_changes(base, head):
    """(path, how) for every watched tools/ci path that differs between base and head, sorted by path. `how` is added, removed,
    mode changed or content changed; a path that is new under a TC_ADDED_PREFIXES prefix and not watched is `added under <prefix>`.
    The comparison is the git blob id and the mode, or the bare presence of the path, never a reading of the file."""
    exact = tuple(p for p in TC_WATCHED_PATHS if not p.endswith('/'))
    paths = set(changed_files(base, head, exact=exact))
    for prefix in (p for p in TC_WATCHED_PATHS if p.endswith('/')):
        paths.update(changed_files(base, head, prefix=prefix))
    out = []
    for path in sorted(paths):
        b, h = base.get(path), head.get(path)
        if b is None:
            how = 'added'
        elif h is None:
            how = 'removed'
        elif base.blob_id(path) == head.blob_id(path):
            how = 'mode changed'
        else:
            how = 'content changed'
        out.append((path, how))
    known = set(paths)
    base_paths = base.by_path()
    for entry in head.entries():
        if entry.path in known or entry.path in base_paths:
            continue
        for prefix in TC_ADDED_PREFIXES:
            if entry.path.startswith(prefix):
                known.add(entry.path)
                out.append((entry.path, 'added under ' + prefix))
                break
    return sorted(out)


def tc_constants_note(base, head):
    """Which of the five constants differ between base's and head's TC_CONSTANTS_PATH. Only a note for the person who reads the
    diff: the red TC-MISE does not depend on it. An unreadable constant counts as different."""
    b, h = base.get(TC_CONSTANTS_PATH), head.get(TC_CONSTANTS_PATH)
    if b is None or h is None:
        return 'the five constants cannot be compared: the file is missing on one side'
    if not (b.is_blob() and h.is_blob()):
        return 'the five constants are unreadable: the file is not a regular file on one side'
    base_vals, base_prob = read_constants(base.read(b, MAX_BLOB), MISE_CONSTANTS, MISE_KINDS)
    head_vals, head_prob = read_constants(head.read(h, MAX_BLOB), MISE_CONSTANTS, MISE_KINDS)
    differ = [n for n in MISE_CONSTANTS if n not in base_prob and n not in head_prob and base_vals[n] != head_vals[n]]
    unreadable = [n for n in MISE_CONSTANTS if n in base_prob or n in head_prob]
    parts = []
    if differ:
        parts.append('these of the five constants differ: ' + ', '.join(differ))
    if unreadable:
        parts.append('unreadable on one side (counts as different): ' + ', '.join(unreadable))
    return '; '.join(parts) if parts else 'none of the five constants differ'


def _reason(exc):
    """A short ASCII reason for a failed read."""
    return ascii('%s: %s' % (type(exc).__name__, exc))[:140]


def toolchain_changed(base, head, rep):
    """The non-required `toolchain-changed` job: one finding per reason, every reason printed.

    TC-MISE is red for any change to a watched path (TC_WATCHED_PATHS) between base and head, decided by blob id and mode alone,
    whatever any reader says, and for any path added under a TC_ADDED_PREFIXES prefix (present in head, absent in base); the reader
    only names which of the five constants changed. Order: (1) every watched-path finding is
    recorded first, with the plain message, before any file is read; (2) TC-FILES; (3) the origin-blob notices; (4) the constants
    note of the changed constants file and, when that file is unchanged, the comparison of head's five constants with the dashboard
    copy (an unreadable one counts as different). A read that fails (a blob over the limit, an object that is not a regular file, a
    reader error in the note) adds its own TC-MISE line and never removes a finding or a later reason.

    SA-CHANGED (advisory, by object id and mode only): the pinned consumer copy, its next copy or the consumer workflow differs; one
    finding per file that says which of the three changed."""
    for path, how in tc_watched_changes(base, head):
        message = '%s %s between base and head: read the diff of this file and re-pin the dashboard copy if needed' % (path, how)
        rep.fail(R_TC_MISE, path, message)
        if path == TC_CONSTANTS_PATH:
            index = len(rep.findings) - 1
            try:
                note = tc_constants_note(base, head)
            except Exception as exc:
                rep.fail(R_TC_MISE, path, 'the five constants could not be read (%s); counts as different' % _reason(exc))
            else:
                rep.findings[index] = (R_TC_MISE, path, message + '; ' + note)
    for where, what, kind, meaning in pinned_changes(base, head):
        rep.fail(R_SA_CHANGED, where, '%s: %s; read it as a privileged workflow, not as a toolchain file (advisory: it does not block the '
                 'required check)' % (what, meaning))
    for path in changed_files(base, head, prefix='', exact=TOOLCHAIN_FILES) + \
            [p for p in changed_files(base, head, prefix=IMAGE_PREFIXES[0])] + \
            changed_files(base, head, exact=IMAGE_FILES):
        rep.fail(R_TC_FILES, path, 'toolchain files changed: checks-job judgments are advisory; read the toolchain diff')
    ci_entry, dash_entry = head.get(TC_CONSTANTS_PATH), head.get('tools/dashboard/toolchain.py')
    if dash_entry is not None:
        try:
            origins = read_origin_blobs(head.read(dash_entry, MAX_BLOB))
        except CannotCheck as exc:
            origins = None
            rep.fail(R_TC_MISE, 'tools/dashboard/toolchain.py', 'cannot be read (%s); unreadable counts as different' % _reason(exc))
        else:
            if origins is None:
                rep.notice('tools/dashboard/toolchain.py has no readable ORIGIN_BLOBS; the tools/ci originals cannot be compared')
        for target in (('tools/ci/toolchain.py', 'tools/ci/supervisor.py') if origins is not None else ()):
            if target not in origins:
                rep.notice('%s is not named in ORIGIN_BLOBS' % target)
            elif head.get(target) is None:
                rep.notice('%s is absent in head; the copied helpers name it as their origin' % target)
            elif origins[target] != head.blob_id(target):
                rep.notice('%s differs from the origin recorded in the copied helpers: port any fix by hand' % target)
    if dash_entry is not None:
        if ci_entry is None:
            rep.fail(R_TC_MISE, TC_CONSTANTS_PATH, 'missing: the five constants cannot be read')
        elif not ci_entry.is_blob() or not dash_entry.is_blob():
            rep.fail(R_TC_MISE, TC_CONSTANTS_PATH, 'the five constants are unreadable: a file is not a regular file; unreadable counts as different')
        else:
            try:
                ci_source, dash_source = head.read(ci_entry, MAX_BLOB), head.read(dash_entry, MAX_BLOB)
            except CannotCheck as exc:
                rep.fail(R_TC_MISE, TC_CONSTANTS_PATH, 'the five constants cannot be read (%s); unreadable counts as different' % _reason(exc))
            else:
                ci_vals, ci_prob = read_constants(ci_source, MISE_CONSTANTS, MISE_KINDS)
                d_vals, d_prob = read_constants(dash_source, MISE_CONSTANTS, MISE_KINDS)
                for name in MISE_CONSTANTS:
                    if name in ci_prob:
                        rep.fail(R_TC_MISE, TC_CONSTANTS_PATH, '%s is unreadable (%s); unreadable counts as different' % (name, ci_prob[name]))
                    elif name in d_prob:
                        rep.fail(R_TC_MISE, 'tools/dashboard/toolchain.py', '%s is unreadable (%s)' % (name, d_prob[name]))
                    elif ci_vals[name] != d_vals[name]:
                        rep.fail(R_TC_MISE, TC_CONSTANTS_PATH, '%s differs from the dashboard copy: read the tools/ci diff and re-pin the dashboard copy'
                                 ' (one of the five constants)' % name)


# ---------------------------------------------------------------------------------------
# tree-inventory: the scratch node_modules tree against the reviewed lock, before any package code
# ---------------------------------------------------------------------------------------

R_TI_EXTRA = rule('TI-EXTRA', 'installed package directory or entry with no lock entry')
R_TI_MISSING = rule('TI-MISSING', 'lock entry missing from the tree and not platform-skipped')
R_TI_VERSION = rule('TI-VERSION', 'installed name or version differs from the lock')
R_TI_SCRIPTS = rule('TI-SCRIPTS', 'installed install-script marker differs from the lock hasInstallScript')
R_TI_FIELDS = rule('TI-FIELDS', 'installed bin, os, cpu or libc differs from the lock')
R_TI_BIN = rule('TI-BIN-LINK', '.bin link that does not resolve inside its own package, or collides')
R_TI_MCP = rule('TI-MCP', 'svelte-mcp bin is not exactly the canonical @sveltejs/mcp entry')
R_TI_SPECIAL = rule('TI-SPECIAL', 'link, device, FIFO or socket inside the installed tree')
R_TI_LOCK = rule('TI-LOCK', 'the lock cannot be read for the inventory')

BIN_COLLISION_NAMES = ('vite', 'vitest', 'svelte-kit', 'playwright', 'eslint', 'prettier', 'svelte-check', 'svelte-mcp')
HIDDEN_ALLOWED_IN_NODE_MODULES = ('.bin', '.package-lock.json')


def normalize_bin(bin_value, name):
    if bin_value is None:
        return {}
    if isinstance(bin_value, str):
        return {name.split('/')[-1]: os.path.normpath(bin_value)}
    if isinstance(bin_value, dict):
        return {k: os.path.normpath(v) for k, v in bin_value.items() if isinstance(v, str)}
    return {'?': '?'}


def platform_skipped(entry):
    if not entry.get('optional'):
        return False
    for key, want in (('os', 'linux'), ('cpu', 'x64'), ('libc', 'glibc')):
        values = entry.get(key)
        if not isinstance(values, list) or not values:
            continue
        negated = [v for v in values if isinstance(v, str) and v.startswith('!')]
        if negated:
            if '!' + want in values:
                return True
        elif want not in values:
            return True
    return False


def _read_json_nofollow(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 4 * 1024 * 1024:
            raise ValueError('not a bounded regular file')
        data = os.read(fd, st.st_size + 1)
    finally:
        os.close(fd)
    return strict_json(data, 4 * 1024 * 1024)


def walk_installed(root, rep):
    """Return {lock-style key: absolute dir} for package directories, reporting stray entries."""
    found = {}

    def walk_nm(nm, prefix):
        try:
            names = sorted(os.listdir(nm))
        except OSError as exc:
            rep.fail(R_TI_EXTRA, prefix or 'node_modules', 'cannot list: %s' % exc)
            return
        for name in names:
            full = os.path.join(nm, name)
            rel = (prefix + 'node_modules/' + name)
            st = os.lstat(full)
            if name.startswith('.'):
                if name not in HIDDEN_ALLOWED_IN_NODE_MODULES:
                    rep.fail(R_TI_EXTRA, rel, 'unexpected dot entry in node_modules')
                continue
            if not stat.S_ISDIR(st.st_mode):
                rep.fail(R_TI_SPECIAL if stat.S_ISLNK(st.st_mode) else R_TI_EXTRA, rel, 'not a package directory')
                continue
            if name.startswith('@'):
                for sub in sorted(os.listdir(full)):
                    sfull = os.path.join(full, sub)
                    srel = rel + '/' + sub
                    sst = os.lstat(sfull)
                    if not stat.S_ISDIR(sst.st_mode) or sub.startswith('.'):
                        rep.fail(R_TI_SPECIAL if stat.S_ISLNK(sst.st_mode) else R_TI_EXTRA, srel, 'not a package directory')
                        continue
                    found[srel] = sfull
                    inner = os.path.join(sfull, 'node_modules')
                    if os.path.isdir(inner) and not os.path.islink(inner):
                        walk_nm(inner, srel + '/')
                continue
            found[rel] = full
            inner = os.path.join(full, 'node_modules')
            if os.path.lexists(inner):
                if os.path.islink(inner) or not os.path.isdir(inner):
                    rep.fail(R_TI_SPECIAL, rel + '/node_modules', 'not a directory')
                else:
                    walk_nm(inner, rel + '/')

    nm = os.path.join(root, 'node_modules')
    if not os.path.isdir(nm) or os.path.islink(nm):
        raise CannotCheck('no node_modules directory in the scratch tree')
    walk_nm(nm, '')
    return found


def collect_tree_manifest(root):
    """Hash manifest of node_modules: {path, type, size, sha256 | target}. Refuses non-regular files."""
    entries = []
    nm = os.path.join(root, 'node_modules')
    stack = [nm]
    while stack:
        cur = stack.pop()
        for name in sorted(os.listdir(cur)):
            full = os.path.join(cur, name)
            rel = os.path.relpath(full, root)
            st = os.lstat(full)
            if stat.S_ISDIR(st.st_mode):
                entries.append({'path': rel, 'type': 'dir'})
                stack.append(full)
            elif stat.S_ISLNK(st.st_mode):
                entries.append({'path': rel, 'type': 'symlink', 'target': os.readlink(full)})
            elif stat.S_ISREG(st.st_mode):
                h = hashlib.sha256()
                fd = os.open(full, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                try:
                    while True:
                        chunk = os.read(fd, 1 << 20)
                        if not chunk:
                            break
                        h.update(chunk)
                finally:
                    os.close(fd)
                entries.append({'path': rel, 'type': 'file', 'size': st.st_size, 'sha256': h.hexdigest()})
            else:
                entries.append({'path': rel, 'type': 'special'})
    entries.sort(key=lambda e: e['path'].encode('utf-8', 'surrogateescape'))
    return {'version': 1, 'root': 'node_modules', 'entries': entries}


def tree_inventory(root, lock_obj, rep):
    root = str(root)
    if not isinstance(lock_obj, dict) or not isinstance(lock_obj.get('packages'), dict):
        rep.fail(R_TI_LOCK, 'package-lock.json', 'no packages object')
        return None
    packages = {k: v for k, v in lock_obj['packages'].items() if k.startswith('node_modules/') and isinstance(v, dict)}
    installed = walk_installed(root, rep)
    for key, directory in installed.items():
        if key not in packages:
            rep.fail(R_TI_EXTRA, key, 'package directory has no lock entry')
    for key, entry in packages.items():
        if key not in installed:
            if not platform_skipped(entry):
                rep.fail(R_TI_MISSING, key, 'lock entry is missing from the tree')
            continue
        directory = installed[key]
        try:
            manifest = _read_json_nofollow(os.path.join(directory, 'package.json'))
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            rep.fail(R_TI_VERSION, key, 'package.json cannot be read: %s' % str(exc)[:80])
            continue
        if not isinstance(manifest, dict):
            rep.fail(R_TI_VERSION, key, 'package.json is not an object')
            continue
        lock_name = key.split('node_modules/')[-1]
        if manifest.get('name') != lock_name or manifest.get('version') != entry.get('version'):
            rep.fail(R_TI_VERSION, key, 'installed %s@%s but the lock has %s@%s' % (
                ascii(manifest.get('name')), ascii(manifest.get('version')), ascii(lock_name), ascii(entry.get('version'))))
        scripts = manifest.get('scripts') if isinstance(manifest.get('scripts'), dict) else {}
        has_script = any(scripts.get(k) for k in ('preinstall', 'install', 'postinstall')) \
            or os.path.lexists(os.path.join(directory, 'binding.gyp'))
        if bool(entry.get('hasInstallScript')) != has_script:
            rep.fail(R_TI_SCRIPTS, key, 'install scripts: tree %s, lock %s' % (has_script, bool(entry.get('hasInstallScript'))))
        if normalize_bin(manifest.get('bin'), lock_name) != normalize_bin(entry.get('bin'), lock_name):
            rep.fail(R_TI_FIELDS, key, 'bin differs from the lock')
        for field in ('os', 'cpu', 'libc'):
            if manifest.get(field) != entry.get(field):
                rep.fail(R_TI_FIELDS, key, field + ' differs from the lock')
        for dirpath, dirnames, filenames in os.walk(directory, followlinks=False):
            if dirpath == directory:
                dirnames[:] = [d for d in dirnames if d != 'node_modules']
            for name in dirnames + filenames:
                st = os.lstat(os.path.join(dirpath, name))
                if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
                    rep.fail(R_TI_SPECIAL, os.path.relpath(os.path.join(dirpath, name), root), 'link, device, FIFO or socket in the tree')
    check_bin_links(root, packages, installed, rep)
    return collect_tree_manifest(root)


def check_bin_links(root, packages, installed, rep):
    """Every .bin link resolves inside its own package; no collision on the named tools; svelte-mcp is canonical."""
    declared = {}
    for key, entry in packages.items():
        for name in normalize_bin(entry.get('bin'), key.split('node_modules/')[-1]):
            declared.setdefault(name, []).append(key)
    for name in BIN_COLLISION_NAMES:
        keys = declared.get(name, [])
        if len(keys) > 1 and name != 'svelte-mcp':
            rep.fail(R_TI_BIN, name, 'the lock gives the name to %d packages' % len(keys))
    mcp_keys = declared.get('svelte-mcp', [])
    if mcp_keys != [MCP_LOCK_KEY]:
        rep.fail(R_TI_MCP, 'svelte-mcp', 'exactly one lock entry, @sveltejs/mcp, must declare the svelte-mcp bin (found %d)' % len(mcp_keys))
    else:
        entry = packages[MCP_LOCK_KEY]
        want = 'https://registry.npmjs.org/@sveltejs/mcp/-/mcp-%s.tgz' % entry.get('version')
        if entry.get('resolved') != want:
            rep.fail(R_TI_MCP, MCP_LOCK_KEY, 'resolved is not the canonical URL for its version')
    bin_dirs = [os.path.join(root, 'node_modules', '.bin')]
    for key, directory in installed.items():
        bin_dirs.append(os.path.join(directory, 'node_modules', '.bin'))
    for bin_dir in bin_dirs:
        if not os.path.isdir(bin_dir) or os.path.islink(bin_dir):
            continue
        owner_dir = os.path.dirname(bin_dir)
        for name in sorted(os.listdir(bin_dir)):
            link = os.path.join(bin_dir, name)
            rel = os.path.relpath(link, root)
            if not os.path.islink(link):
                rep.fail(R_TI_BIN, rel, 'not a link')
                continue
            target = os.readlink(link)
            if os.path.isabs(target):
                rep.fail(R_TI_BIN, rel, 'absolute link target')
                continue
            resolved = os.path.normpath(os.path.join(bin_dir, target))
            holders = [k for k, d in installed.items() if os.path.dirname(owner_dir) != '' and
                       (resolved == d or resolved.startswith(d + os.sep))]
            holder = max(holders, key=lambda k: len(installed[k])) if holders else None
            if holder is None:
                rep.fail(R_TI_BIN, rel, 'link does not resolve inside a package')
                continue
            wanted = normalize_bin(packages[holder].get('bin'), holder.split('node_modules/')[-1]).get(name)
            if wanted is None or os.path.normpath(os.path.join(installed[holder], wanted)) != resolved:
                rep.fail(R_TI_BIN, rel, 'link is not the bin the lock declares for its package')
            if name == 'svelte-mcp' and bin_dir == os.path.join(root, 'node_modules', '.bin'):
                canonical = os.path.join(root, 'node_modules', '@sveltejs', 'mcp', 'dist', 'index.mjs')
                if os.path.realpath(link) != os.path.realpath(canonical):
                    rep.fail(R_TI_MCP, rel, 'readlink -f does not equal node_modules/@sveltejs/mcp/dist/index.mjs')


# ---------------------------------------------------------------------------------------
# A restricted YAML reader for the workflow files (the standard library has none)
# ---------------------------------------------------------------------------------------

class YamlError(ValueError):
    pass


# The reader models a small part of YAML and refuses the rest. The test for "refuse" is exact: a construct is read only when this reader
# and every YAML parser that GitHub might use (YAML 1.1 and 1.2 parsers, libyaml-style scanners) give it the same meaning. Where parsers
# are known to differ (`?` explicit keys, a `:` without a space in a flow collection, comments inside a flow collection, octal-looking
# integers) the construct is an error, so a PR cannot hide a trigger or a permission in a spelling this reader reads as plain text.
PLAIN_KEY_RE = re.compile(r'[A-Za-z_][A-Za-z0-9_-]*')
# One plain scalar inside a flow collection: words, digits and a few path characters, single spaces between words. No `: `, `#`, `?`, quote,
# anchor, tag, alias, indicator or reserved character can start or occur in it, so it reads the same in every parser.
FLOW_PLAIN_RE = re.compile(r'(?:[A-Za-z0-9_./~+$]|-(?=[A-Za-z0-9_./~+]))[A-Za-z0-9_./~+*$=-]*(?: [A-Za-z0-9_./~+*$=-]+)*')
BLOCK_HEADER_RE = re.compile(r'[|>][-+]?(?:[ ]+#.*|[ ]*)')
INT_RE = re.compile(r'-?(?:0|[1-9][0-9]{0,17})')


class _Yaml:
    """Block mappings and sequences, plain, quoted and block scalars (literal and folded, with the chomping indicators only), one-line flow
    collections. Anchors, aliases, tags, merge keys, explicit (`?`) keys in any form, comments inside a flow collection, multi-line flow
    collections and scalars, an explicit indentation indicator, a nested compact sequence, tabs in indentation and duplicate keys are
    errors, as is a plain key outside [A-Za-z_][A-Za-z0-9_-]* and a plain flow scalar outside FLOW_PLAIN_RE, so a workflow file that
    needs more than this fails closed. Integers are plain decimal only (no leading zero), everything else typed (octal, hex, float,
    1.1 booleans) is read as the string it is spelled."""

    def __init__(self, text):
        if '\r' in text:
            raise YamlError('CR in a workflow file')
        self.lines = text.split('\n')
        if self.lines[-1] == '':
            self.lines.pop()                    # the text ends in a line break: the empty piece after it is not a line (it would count for `|+`)
        self.pos = 0

    # --- line helpers -------------------------------------------------------------------
    def _sig(self, start=None):
        i = self.pos if start is None else start
        while i < len(self.lines):
            raw = self.lines[i]
            body = raw.strip(' ')
            if body == '' or body.startswith('#'):
                i += 1
                continue
            lead = raw[:len(raw) - len(raw.lstrip(' \t'))]
            if '\t' in lead:
                raise YamlError('tab in indentation (line %d)' % (i + 1))
            return i
        return None

    def _indent(self, i):
        raw = self.lines[i]
        return len(raw) - len(raw.lstrip(' '))

    def parse(self):
        i = self._sig()
        if i is not None and self.lines[i].strip() == '---':
            self.pos = i + 1
        i = self._sig()
        if i is None:
            return None
        node = self._block(self._indent(i))
        j = self._sig()
        if j is not None:
            raise YamlError('unexpected content at line %d' % (j + 1))
        return node

    # --- blocks -------------------------------------------------------------------------
    def _block(self, indent):
        i = self._sig()
        if i is None or self._indent(i) != indent:
            raise YamlError('bad indentation near line %d' % ((i or 0) + 1))
        content = self.lines[i][indent:]
        if content == '-' or content.startswith('- '):
            return self._sequence(indent)
        if self._split_key(content) is not None:
            return self._mapping(indent)
        self.pos = i + 1
        return self._inline(content, i)

    def _sequence(self, indent):
        out = []
        while True:
            i = self._sig()
            if i is None or self._indent(i) < indent:
                return out
            if self._indent(i) > indent:
                raise YamlError('bad indentation at line %d' % (i + 1))
            content = self.lines[i][indent:]
            if not (content == '-' or content.startswith('- ')):
                return out
            rest = content[1:]
            lead = len(rest) - len(rest.lstrip(' '))
            rest = rest.lstrip(' ')
            if rest == '' or rest.startswith('#'):
                self.pos = i + 1
                j = self._sig()
                if j is not None and self._indent(j) > indent:
                    out.append(self._block(self._indent(j)))
                else:
                    out.append(None)
                continue
            offset = indent + 1 + lead
            if rest[0] in '|>' and BLOCK_HEADER_RE.fullmatch(rest):
                self.pos = i + 1
                out.append(self._block_scalar(rest, indent))
                continue
            if self._split_key(rest) is not None and rest[0] not in '\'"[{':
                self.lines[i] = ' ' * offset + rest
                out.append(self._mapping(offset))
                continue
            self.pos = i + 1
            out.append(self._inline(rest, i))

    def _split_key(self, content):
        """(key, rest of the line) when `content` starts a mapping entry, None when it does not (then `_inline` or `_mapping` refuses a `?`,
        a `,` and the other starts that are no scalar), YamlError for an anchor, a tag, an alias or a directive. A plain key is
        [A-Za-z_][A-Za-z0-9_-]*."""
        if content[0] in '\'"':
            q = content[0]
            j = 1
            while j < len(content):
                if content[j] == q:
                    if q == "'" and content[j + 1:j + 2] == "'":
                        j += 2
                        continue
                    break
                if q == '"' and content[j] == '\\':
                    j += 2
                    continue
                j += 1
            if j >= len(content) or content[j + 1:j + 2] != ':':
                return None
            if content[j + 2:j + 3] not in ('', ' '):
                return None
            return self._quoted(content[:j + 1], 0)[0], content[j + 2:].strip()
        if content[0] in '&*!%@`':
            raise YamlError('unsupported YAML construct: ' + content[:20])
        if content[0] in '[{|>#,]}:' or content == '-' or content.startswith('- '):
            return None
        m = re.fullmatch(r'(.*?)[ ]*:(?:[ ]+(.*))?', content)
        if not m or not PLAIN_KEY_RE.fullmatch(m.group(1)):
            return None
        return m.group(1), (m.group(2) or '').strip()

    def _mapping(self, indent):
        out = {}
        while True:
            i = self._sig()
            if i is None or self._indent(i) < indent:
                return out
            if self._indent(i) > indent:
                raise YamlError('bad indentation at line %d' % (i + 1))
            content = self.lines[i][indent:]
            kv = self._split_key(content)
            if kv is None:
                if content == '-' or content.startswith('- '):
                    return out
                raise YamlError('not a mapping entry at line %d' % (i + 1))
            key, rest = kv
            if key == '<<':
                raise YamlError('merge key at line %d' % (i + 1))
            if key in out:
                raise YamlError('duplicate key %s at line %d' % (ascii(key), i + 1))
            self.pos = i + 1
            if rest == '' or rest.startswith('#'):
                j = self._sig()
                if j is not None and self._indent(j) > indent:
                    out[key] = self._block(self._indent(j))
                elif j is not None and self._indent(j) == indent and \
                        (self.lines[j][indent:] == '-' or self.lines[j][indent:].startswith('- ')):
                    out[key] = self._sequence(indent)
                else:
                    out[key] = None
                continue
            if BLOCK_HEADER_RE.fullmatch(rest):
                out[key] = self._block_scalar(rest, indent)
                continue
            out[key] = self._inline(rest, i)

    def _block_scalar(self, header, parent_indent):
        """A literal or folded block scalar as YAML 1.2 defines it (the folding rules of the spec: a line break between two lines that
        do not start with a space or a tab becomes one space, k empty lines in between become k line breaks, a line that starts with a
        space or tab keeps its line breaks). No explicit indentation indicator (BLOCK_HEADER_RE does not match it)."""
        style = header[0]
        chomp = header[1] if len(header) > 1 and header[1] in '-+' else ''
        lines = []
        content_indent = None
        leading_blank = 0
        while self.pos < len(self.lines):
            raw = self.lines[self.pos]
            lead = len(raw) - len(raw.lstrip(' '))
            if raw.strip(' ') == '':
                if content_indent is None:
                    leading_blank = max(leading_blank, len(raw))
                    lines.append('')
                elif len(raw) > content_indent:
                    lines.append(raw[content_indent:])           # spaces beyond the indentation are content
                else:
                    lines.append('')
                self.pos += 1
                continue
            if content_indent is None:
                if lead <= parent_indent:
                    break
                content_indent = lead
                if leading_blank > content_indent:
                    raise YamlError('a blank line before the first line of a block scalar is more indented than it')
            if lead < content_indent:
                break
            lines.append(raw[content_indent:])
            self.pos += 1
        trailing = 0
        while lines and lines[-1] == '':
            lines.pop()
            trailing += 1
        if style == '|':
            text = '\n'.join(lines)
        else:
            parts = []
            previous = None
            empty = 0
            for ln in lines:
                if ln == '':
                    empty += 1
                    continue
                if previous is None:
                    parts.append('\n' * empty)
                elif ln[0] in ' \t' or previous[0] in ' \t':
                    parts.append('\n' * (empty + 1))
                elif empty == 0:
                    parts.append(' ')
                else:
                    parts.append('\n' * empty)
                parts.append(ln)
                previous = ln
                empty = 0
            text = ''.join(parts)
        if not lines:
            return ''
        if chomp == '-':
            return text
        if chomp == '+':
            return text + '\n' * (trailing + 1)
        return text + '\n'

    # --- inline values ------------------------------------------------------------------
    @staticmethod
    def _tail(rest, what, lineno):
        """What may follow a quoted scalar or a flow collection on its line: nothing, or a comment that starts after white space."""
        if rest.strip(' ') == '':
            return
        if rest[0] == ' ' and rest.lstrip(' ').startswith('#'):
            return
        raise YamlError('junk after %s at line %d' % (what, lineno + 1))

    def _inline(self, text, lineno):
        text = text.strip()
        if text[0] in '&*!%@`?,]}' or text == '-' or text.startswith('- '):
            raise YamlError('unsupported YAML construct at line %d' % (lineno + 1))
        if text[0] in '|>':
            raise YamlError('a block scalar header this reader does not model at line %d' % (lineno + 1))
        if text.startswith('<<'):
            raise YamlError('merge key at line %d' % (lineno + 1))
        if text[0] in '[{':
            value, rest = self._flow(text, 0, lineno)
            self._tail(rest, 'a flow collection', lineno)
            return value
        if text[0] in '\'"':
            value, rest = self._quoted(text, lineno)
            self._tail(rest, 'a quoted scalar', lineno)
            return value
        plain = re.split(r'[ \t]#', text, maxsplit=1)[0].rstrip()
        if re.search(r':(?:[ \t]|\Z)', mask_expressions(plain)):
            raise YamlError('mapping value not allowed here at line %d' % (lineno + 1))
        return self._scalar(plain, lineno)

    def _quoted(self, text, lineno):
        """A quoted scalar at the start of `text` and what follows it (one call per scalar: for a collection use _quoted_at)."""
        value, end = self._quoted_at(text, 0, lineno)
        return value, text[end:]

    def _quoted_at(self, text, start, lineno):
        """A quoted scalar that starts at text[start]: its value and the index after the closing quote. Nothing is copied: the items of a long
        flow collection are read in one pass."""
        q = text[start]
        out = []
        i = start + 1
        while i < len(text):
            c = text[i]
            if q == "'" and c == "'":
                if text[i + 1:i + 2] == "'":
                    out.append("'")
                    i += 2
                    continue
                return ''.join(out), i + 1
            if q == '"' and c == '"':
                return ''.join(out), i + 1
            if q == '"' and c == '\\':
                nxt = text[i + 1:i + 2]
                table = {'n': '\n', 't': '\t', '"': '"', '\\': '\\', '/': '/', '0': '\0', ' ': ' ', 'r': '\r'}
                if nxt in table:
                    out.append(table[nxt])
                    i += 2
                    continue
                if nxt == 'u' and re.fullmatch(r'[0-9a-fA-F]{4}', text[i + 2:i + 6]):
                    out.append(chr(int(text[i + 2:i + 6], 16)))
                    i += 6
                    continue
                raise YamlError('unsupported escape at line %d' % (lineno + 1))
            out.append(c)
            i += 1
        raise YamlError('unterminated quoted scalar at line %d' % (lineno + 1))

    def _flow(self, text, i, lineno):
        """One flow collection at text[i] and what follows it (one call per line: the items of a collection use _flow_at)."""
        value, end = self._flow_at(text, i, lineno)
        return value, text[end:]

    def _flow_at(self, text, i, lineno):
        """One flow collection that starts at text[i] and ends on this line, and the index after it. Every item is followed by a comma or the closing bracket, an
        empty item is an error (a trailing comma is not), a mapping key is a quoted string or a PLAIN_KEY_RE word, and `:` is followed by a
        space. A `#` outside a quoted scalar, a `?`, a tag, an anchor or an alias is an error (see FLOW_PLAIN_RE)."""
        sequence = text[i] == '['
        close = ']' if sequence else '}'
        out = [] if sequence else {}
        i += 1
        while True:
            i = self._skip_ws(text, i)
            if i >= len(text):
                raise YamlError('unterminated flow %s at line %d' % ('sequence' if sequence else 'mapping', lineno + 1))
            if text[i] == close:
                return out, i + 1
            if sequence:
                item, i = self._flow_item(text, i, lineno)
                out.append(item)
            else:
                key, i = self._flow_key(text, i, lineno)
                if key == '<<':
                    raise YamlError('merge key in a flow mapping at line %d' % (lineno + 1))
                i = self._skip_ws(text, i)
                if i >= len(text) or text[i] != ':':
                    raise YamlError('flow mapping entry without a value at line %d' % (lineno + 1))
                i += 1
                if i < len(text) and text[i] != ' ':
                    raise YamlError('a ":" in a flow mapping must be followed by a space (line %d)' % (lineno + 1))
                i = self._skip_ws(text, i)
                value, i = self._flow_item(text, i, lineno, allow_empty=True)
                if key in out:
                    raise YamlError('duplicate key in a flow mapping at line %d' % (lineno + 1))
                out[key] = value
            i = self._skip_ws(text, i)
            if i >= len(text):
                raise YamlError('unterminated flow %s at line %d' % ('sequence' if sequence else 'mapping', lineno + 1))
            if text[i] == ',':
                i += 1
            elif text[i] != close:
                raise YamlError('missing "," in a flow collection at line %d' % (lineno + 1))

    def _flow_key(self, text, i, lineno):
        if text[i] in '\'"':
            return self._quoted_at(text, i, lineno)
        j = i
        while j < len(text) and text[j] not in ':,]}':
            j += 1
        word = text[i:j].strip(' ')
        if not PLAIN_KEY_RE.fullmatch(word):
            raise YamlError('a flow mapping key this reader does not model at line %d' % (lineno + 1))
        return word, j

    def _flow_item(self, text, i, lineno, allow_empty=False):
        if i >= len(text):
            raise YamlError('unterminated flow collection at line %d' % (lineno + 1))
        if text[i] in '[{':
            return self._flow_at(text, i, lineno)
        if text[i] in '\'"':
            return self._quoted_at(text, i, lineno)
        j = i
        while j < len(text) and text[j] not in ',]}':
            j += 1
        word = text[i:j].strip(' ')
        if word == '' and allow_empty:
            return None, j
        if not FLOW_PLAIN_RE.fullmatch(word):
            raise YamlError('a flow scalar this reader does not model at line %d' % (lineno + 1))
        return self._scalar(word, lineno), j

    @staticmethod
    def _skip_ws(text, i):
        while i < len(text) and text[i] == ' ':
            i += 1
        return i

    @staticmethod
    def _scalar(text, lineno):
        if text in ('true', 'True', 'TRUE'):
            return True
        if text in ('false', 'False', 'FALSE'):
            return False
        if text in ('', '~', 'null', 'Null', 'NULL'):
            return None
        if INT_RE.fullmatch(text):
            return int(text)
        return text


def parse_yaml(text):
    try:
        return _Yaml(text).parse()
    except RecursionError:
        raise YamlError('nesting too deep') from None


# ---------------------------------------------------------------------------------------
# workflow-pin: dashboard.yml against the template, tags, shape and ordering
# ---------------------------------------------------------------------------------------

R_WF_PARSE = rule('WF-PARSE', 'workflow file is outside the restricted YAML subset or does not parse')
R_WF_TEMPLATE = rule('WF-TEMPLATE', 'dashboard.yml differs from the template after masking SHAs and version comments')
R_WF_USES = rule('WF-USES', 'uses is not actions/checkout pinned by a 40-hex SHA with a # vX.Y.Z comment')
R_WF_TAG = rule('WF-TAG', 'pinned SHA is not the upstream commit of its tag')
R_WF_TRIGGER = rule('WF-TRIGGER', 'workflow triggers outside the one allowed pull_request shape')
R_WF_PERMS = rule('WF-PERMISSIONS', 'permissions other than top-level {} and per-job contents: read')
R_WF_TIMEOUT = rule('WF-TIMEOUT', 'job without the required timeout-minutes')
R_WF_JOBS = rule('WF-JOBS', 'job set other than gate, toolchain-changed, checks and required')
R_WF_FORBIDDEN = rule('WF-FORBIDDEN', 'forbidden key or text (secrets, environment, continue-on-error, cache, setup-node, NODE_OPTIONS ...)')
R_WF_CHECKOUT = rule('WF-CHECKOUT', 'checkout without persist-credentials: false')
R_WF_NEEDS = rule('WF-NEEDS', 'required job needs, if, or the toolchain-changed wiring is wrong')
R_WF_JUDGE = rule('WF-JUDGE-ORDER', 'a base-run judge is missing or comes after the first step that runs head code')
R_WF_PLAN = rule('WF-PLAN-FIRST', 'job checks does not start with plan from base, or reads the gate job outputs')
R_WF_DOCKER = rule('WF-DOCKER-FLAGS', 'docker run without the required hardening flags, or with a forbidden flag or mount')
R_WF_ORDER = rule('WF-ORDER', 'a host step after the first package-code container other than the fixed cleanup')
R_WF_WORKSPACES = rule('WF-WORKSPACES', 'npm call without --workspaces=false')
R_WF_NODE_ENV = rule('WF-NODE-ENV', 'a NODE_* variable is set')
R_WF_MERGE_SHA = rule('WF-MERGE-SHA', 'the first run step of gate does not assert that HEAD^1 is the base commit')
R_WF_BOOTSTRAP = rule('WF-BOOTSTRAP', 'head gate.py used without the base-lacks-dashboard.yml condition')
R_WF_CHARS = rule('WF-CHARS', 'dashboard.yml or one of its templates holds a byte other than printable ASCII and LF')

TEMPLATE_PATH = 'tools/dashboard/dashboard.yml.template'
WORKFLOW_PATH = '.github/workflows/dashboard.yml'
TRUSTED_PATH = '.github/workflows/dashboard-trusted.yml'
GITHUB_DIR = '.github'
R_WF_OTHER_CHARS = rule('WF-OTHER-CHARS', 'a file under .github/ other than the two dashboard workflows (another workflow, a bot configuration, anything else) holds a byte other than printable ASCII and LF')
JUDGES = ('agent-config', 'exact-pins', 'workflow-pin', 'register', 'svelte-docs', 'plan')
PR_TYPES = ['opened', 'synchronize', 'reopened', 'edited']
USES_LINE_RE = re.compile(r'^(\s*(?:-\s+)?uses:\s*)([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([0-9a-f]{40})[ \t]+#[ \t]*(v[0-9]+(?:\.[0-9]+)*(?:-[0-9A-Za-z.]+)?)[ \t]*\Z')
SHA_MASK = '<SHA>'
TAG_MASK = '<TAG>'


def mask_workflow(text):
    """Mask the 40-hex SHAs and their # vX.Y.Z comments on `uses:` lines. Returns (masked, pins)."""
    out = []
    pins = []
    for line in text.split('\n'):
        m = USES_LINE_RE.match(line)
        if m:
            out.append('%s%s@%s # %s' % (m.group(1), m.group(2), SHA_MASK, TAG_MASK))
            pins.append((m.group(2), m.group(3), m.group(4)))
        else:
            out.append(line)
    return '\n'.join(out), pins


TOKEN_RE = re.compile(r'[A-Za-z0-9_.~+/=-]{1,4096}\Z')


def check_token(token):
    """A token goes into an Authorization header only when it is plain printable ASCII without white space (every GitHub token is). Anything
    else is refused without being shown: an exception raised for a bad header value would carry the value."""
    if token and not TOKEN_RE.match(token):
        raise CannotCheck('the GitHub token has a form that is not accepted (it is not shown); unset it or use a token of the usual form')
    return token


def scrub(text):
    """`text` without a `Bearer` value. No token is read here or anywhere on the way to a message: the token of the environment is read once, in
    `run`, and goes to the Authorization header of the one lookup and nowhere else, so there is no path from it to anything that is printed. An
    error of any other kind is reported by its type only."""
    return re.sub(r'Bearer [^\s\'"]+', 'Bearer ***', str(text))


def fetch_json(url, token=None):
    """GET a GitHub API URL with a generic user agent and no environment proxies."""
    check_token(token)
    req = urllib.request.Request(url, headers={'User-Agent': 'dashboard-gate', 'Accept': 'application/vnd.github+json'})
    if token:
        req.add_unredirected_header('Authorization', 'Bearer ' + token)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=30) as resp:
        if resp.status != 200:
            raise CannotCheck('GitHub API answered %s' % resp.status)
        return json.loads(resp.read(1 << 20).decode('utf-8'))


def tag_commit(owner_repo, tag, token=None, fetch=None):
    """Resolve a tag to the commit it points at, dereferencing annotated tags."""
    fetch = fetch or fetch_json
    parts = owner_repo.split('/')
    base = 'https://api.github.com/repos/%s/%s' % (parts[0], parts[1])
    obj = fetch('%s/git/ref/tags/%s' % (base, tag), token)['object']
    for _ in range(5):
        if obj.get('type') == 'commit':
            return obj['sha']
        if obj.get('type') != 'tag':
            raise CannotCheck('tag resolves to an object of type ' + ascii(obj.get('type')))
        obj = fetch('%s/git/tags/%s' % (base, obj['sha']), token)['object']
    raise CannotCheck('tag chain too long')


def check_pin_tags(pins, rep, token=None, fetch=None, where=WORKFLOW_PATH):
    seen = {}
    for owner_repo, sha, tag in pins:
        key = (owner_repo, tag)
        if key not in seen:
            try:
                seen[key] = tag_commit(owner_repo, tag, token, fetch)
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    rep.fail(R_WF_TAG, where, '%s tag %s does not exist upstream' % (ascii(owner_repo), ascii(tag)))
                    seen[key] = None
                    continue
                raise CannotCheck('GitHub API error %s' % exc.code)
            except (OSError, ValueError, KeyError) as exc:
                raise CannotCheck('GitHub tag lookup failed: %s' % type(exc).__name__)       # the type only: the text of a call that carries a token may hold it
        if seen[key] is not None and seen[key] != sha:
            rep.fail(R_WF_TAG, where, '%s@%s does not equal the commit of tag %s' % (ascii(owner_repo), sha[:12], ascii(tag)))


def _walk(node):
    if isinstance(node, dict):
        for k, v in node.items():
            yield k, v
            yield from _walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk(v)


def _steps(job):
    steps = job.get('steps') if isinstance(job, dict) else None
    return [s for s in steps if isinstance(s, dict)] if isinstance(steps, list) else []


def logical_lines(script):
    """The lines of a run script. A backslash-newline continuation is refused elsewhere, never joined."""
    return script.split('\n')


def _run(step):
    value = step.get('run')
    return value if isinstance(value, str) else ''


def chars_problem(data):
    """None when `data` (bytes, or text) is printable ASCII plus LF and nothing else, else a message naming the first offender.
    The four workflow files are read by YAML parsers that this reader is not: libyaml-style parsers break lines at NEL, LS and PS and
    fold them in block scalars, and a reader of one kind can see a step or a shell line where the other sees a comment. A byte
    that is not printable ASCII or LF (CR, TAB, NUL, BOM, NEL, LS, PS, VT, FF, DEL, any non-ASCII text) is refused outright."""
    if isinstance(data, str):
        data = data.encode('utf-8', 'surrogatepass')
    bad = re.search(rb'[^\x20-\x7e\n]', data)
    if bad is None:
        return None
    line = data.count(b'\n', 0, bad.start()) + 1
    column = bad.start() - (data.rfind(b'\n', 0, bad.start()) + 1) + 1
    return 'line %d column %d: byte %s is not printable ASCII or LF' % (line, column, ascii(bad.group()))


def _check_chars(data, rep, rule_obj, where):
    message = chars_problem(data)
    if message is not None:
        rep.fail(rule_obj, where, message)


def _strings(node):
    """Every key and every string value of a parsed document (a ${{ }} that YAML escapes build is seen here, not in the raw text)."""
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str):
                yield key
            yield from _strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from _strings(value)
    elif isinstance(node, str):
        yield node


# Keys whose string value GitHub hands to a shell or a working directory after substituting every ${{ }} in it. The substituted text
# can hold newlines, so an expression anywhere in such a string (a comment line, a trailing comment, a folded or quoted scalar, an
# expression split over two lines) is code from whoever controls the expression's value.
CODE_KEYS = ('run', 'shell', 'working-directory')


def run_expression_problems(doc):
    """The parsed values of every run, shell and working-directory key (at any depth) that hold `${{`."""
    return [key for key, value in _walk(doc) if key in CODE_KEYS and isinstance(value, str) and '${{' in value]


COMMON_FORBIDDEN_KEYS = ('secrets', 'environment', 'continue-on-error', 'workflow_call', 'workflow_dispatch',
                         'schedule', 'push', 'paths', 'paths-ignore', 'pull_request_target', 'workflow_run',
                         'services', 'container')
COMMON_FORBIDDEN_TEXT = (
    (re.compile(r'\$\{\{\s*secrets\.'), 'a secrets expression'),
    (re.compile(r'GITHUB_ENV'), 'GITHUB_ENV'),
    (re.compile(r'NODE_OPTIONS'), 'NODE_OPTIONS'),
    (re.compile(r'allow-unsafe-pr-checkout'), 'allow-unsafe-pr-checkout'),
    (re.compile(r'actions/(cache|upload-artifact|download-artifact|setup-node)'), 'a cache, artifact or setup-node action'),
)
NODE_ASSIGN_RE = re.compile(r'(?<![A-Za-z0-9_$\{])NODE_[A-Z0-9_]*\s*(?::|=(?!=))')


def _common_checks(doc, text, rep, where, rules):
    for key, _ in _walk(doc):
        if key in COMMON_FORBIDDEN_KEYS:
            rep.fail(rules['forbidden'], where, 'forbidden key ' + ascii(key))
    for rx, label in COMMON_FORBIDDEN_TEXT:
        if rx.search(text):
            rep.fail(rules['forbidden'], where, 'forbidden text: ' + label)


def _uses_checks(doc, rep, where, uses_rule, checkout_rule):
    jobs = doc.get('jobs') if isinstance(doc, dict) else None
    for job_id, job in (jobs or {}).items():
        if isinstance(job, dict) and 'uses' in job:
            rep.fail(uses_rule, where, 'job %s has a job-level uses' % ascii(job_id))
        for step in _steps(job):
            if 'uses' not in step:
                continue
            uses = step['uses']
            m = re.fullmatch(r'([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@([0-9a-f]{40})', str(uses))
            if not m or m.group(1) != 'actions/checkout':
                rep.fail(uses_rule, where, 'step uses %s: only actions/checkout pinned by a 40-hex SHA is allowed' % ascii(uses))
                continue
            with_ = step.get('with') if isinstance(step.get('with'), dict) else {}
            if with_.get('persist-credentials') is not False:
                rep.fail(checkout_rule, where, 'actions/checkout without persist-credentials: false')


def workflow_structure(doc, text, rep, where=WORKFLOW_PATH):
    """Shape and ordering rules for dashboard.yml (the text itself is held to the template)."""
    rules = {'forbidden': R_WF_FORBIDDEN}
    if not isinstance(doc, dict):
        rep.fail(R_WF_PARSE, where, 'top level is not a mapping')
        return
    _common_checks(doc, text, rep, where, rules)
    for label in forbidden_workflow_strings(text):
        rep.fail(R_WF_FORBIDDEN, where, 'forbidden command string: ' + label)
    for key in run_expression_problems(doc):
        rep.fail(R_WF_FORBIDDEN, where, 'a ${{ }} expression inside a %s string (comment lines included): pass the value through env instead' % key)
    for job_id, job in (doc.get('jobs') or {}).items() if isinstance(doc.get('jobs'), dict) else ():
        for step in _steps(job):
            run = _run(step)
            if '\\\n' in run:
                rep.fail(R_WF_FORBIDDEN, where, 'a backslash continuation in a run script of job %s' % ascii(job_id))
            for line in run.split('\n'):
                if '#' in line and not line.strip().startswith('#'):
                    rep.fail(R_WF_FORBIDDEN, where, 'a # inside a run line (only whole-line comments are allowed) in job %s' % ascii(job_id))
                    break
    if NODE_ASSIGN_RE.search(text):
        rep.fail(R_WF_NODE_ENV, where, 'a NODE_* variable is set')
    want_on = {'pull_request': {'branches': ['main'], 'types': PR_TYPES}}
    if doc.get('on') != want_on:
        rep.fail(R_WF_TRIGGER, where, 'on must be exactly pull_request with branches [main] and types %s' % PR_TYPES)
    if doc.get('permissions') != {}:
        rep.fail(R_WF_PERMS, where, 'top-level permissions must be {}')
    jobs = doc.get('jobs')
    if not isinstance(jobs, dict) or set(jobs) != {'gate', 'toolchain-changed', 'policy-changed', 'checks', 'required'}:
        rep.fail(R_WF_JOBS, where, 'jobs must be exactly gate, toolchain-changed, policy-changed, checks and required')
        return
    _uses_checks(doc, rep, where, R_WF_USES, R_WF_CHECKOUT)
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            rep.fail(R_WF_JOBS, where, 'job %s is not a mapping' % ascii(job_id))
            continue
        want = 25 if job_id == 'checks' else None
        timeout = job.get('timeout-minutes')
        if not isinstance(timeout, int) or isinstance(timeout, bool) or timeout <= 0 or (want and timeout != want):
            rep.fail(R_WF_TIMEOUT, where, 'job %s needs timeout-minutes%s' % (ascii(job_id), ' %d' % want if want else ''))
        if job.get('permissions') not in ({}, {'contents': 'read'}):
            rep.fail(R_WF_PERMS, where, 'job %s permissions must be {} or contents: read' % ascii(job_id))
        runs_on = job.get('runs-on')
        if runs_on != HOSTED_RUNNER:
            rep.fail(R_WF_JOBS, where, 'job %s must run on %s exactly' % (ascii(job_id), HOSTED_RUNNER))
    required = jobs['required']
    if required.get('name') != 'oc-sandbox dashboard / required':
        rep.fail(R_WF_NEEDS, where, 'the required job must be named "oc-sandbox dashboard / required"')
    needs = required.get('needs')
    if sorted(needs if isinstance(needs, list) else [needs]) != ['checks', 'gate'] or \
            str(required.get('if')).replace('${{', '').replace('}}', '').strip() != 'always()':
        rep.fail(R_WF_NEEDS, where, 'required must need exactly gate and checks and run if always()')
    _check_required_result(required, rep, where)
    tc_needs = jobs['toolchain-changed'].get('needs')
    if (tc_needs if isinstance(tc_needs, list) else [tc_needs]) != ['gate']:
        rep.fail(R_WF_NEEDS, where, 'toolchain-changed must need only gate')
    pc_needs = jobs['policy-changed'].get('needs')
    pc_lines = [l for st in _steps(jobs['policy-changed']) for l in significant_lines(_run(st))]
    if (pc_needs if isinstance(pc_needs, list) else [pc_needs]) != ['gate'] or pc_lines != [POLICY_CHANGED_LINE]:
        rep.fail(R_WF_NEEDS, where, 'policy-changed must need only gate and run exactly the one policy-changed line')
    _check_judge_order(_steps(jobs['gate']), rep, where)
    _check_checks_job(jobs['checks'], rep, where)
    for job_id, job in jobs.items():
        for step in _steps(job):
            for line in logical_lines(_run(step)):
                for part in re.split(r'&&|\|\||;|\|', line):
                    if re.search(r'\bnpm\s+(ci|install|i|ls|audit)\b', part) and '--workspaces=false' not in part:
                        rep.fail(R_WF_WORKSPACES, where, 'npm call without --workspaces=false in job ' + ascii(job_id))


CHECKOUT_PIN = ('actions/checkout', '3d3c42e5aac5ba805825da76410c181273ba90b1', 'v7.0.1')
HOSTED_RUNNER = 'ubuntu-24.04'
MERGE_ASSERT_LINE = ('[[ "$(git -C head rev-parse --verify HEAD)" == "$HEAD" && "$(git -C head rev-parse --verify HEAD^1)" == "$BASE" '
                     '&& "$(git -C base rev-parse --verify HEAD)" == "$BASE" ]] || { printf \'The merge commit or its first parent is not '
                     'the expected one (the base moved): push again, or close and reopen the pull request\\n\'; exit 1; }')
REQUIRED_ENV = {'GATE_RESULT': '${{ needs.gate.result }}', 'CHECKS_RESULT': '${{ needs.checks.result }}'}
REQUIRED_LINES = ["printf 'Gate %s, checks %s\\n' \"$GATE_RESULT\" \"$CHECKS_RESULT\"",
                  '[[ "$GATE_RESULT" == success && "$CHECKS_RESULT" == success ]]']


def _check_required_result(job, rep, where):
    """The aggregator: one step, the two results in its env, and the two exact lines that require both to be success."""
    steps = _steps(job)
    ok = len(steps) == 1 and 'env' not in job and set(steps[0]) <= {'name', 'env', 'run'} and steps[0].get('env') == REQUIRED_ENV \
        and significant_lines(_run(steps[0])) == REQUIRED_LINES
    if not ok:
        rep.fail(R_WF_NEEDS, where, 'required must be one step with the two result variables and the two exact lines that require success')


def judge_line(prefix, name):
    if name == 'plan':
        args = ' --repo head --base-rev "$BASE" --rev "$HEAD"'
    elif name == 'svelte-docs':      # the base so the 3-day window applies only to a PR that changes the docs; the summary of reviewed pages
        args = ' --repo head --base-rev "$BASE" --rev "$HEAD" --summary "$GITHUB_STEP_SUMMARY"'
    else:
        args = ' --repo head --rev "$HEAD"'
    return '/usr/bin/python3 -I -B %s/tools/dashboard/gate.py %s%s' % (prefix, name, args)


JUDGE_LINES = {judge_line('base', n): n for n in JUDGES}
POLICY_CHANGED_LINE = '/usr/bin/python3 -I -B base/tools/dashboard/gate.py policy-changed --repo head --base-rev "$BASE" --rev "$HEAD"'


def bootstrap_judge_line(name):
    """The head-run line of a judge in the bootstrap pull request. workflow-pin takes --no-tag-lookup there: the step holds no token, and the
    one lookup (api.github.com, for the checkout pin) is refused to unauthenticated callers on shared runner addresses; the authenticated base
    step keeps the lookup. No other judge makes a network call."""
    return judge_line('head', name) + (' --no-tag-lookup' if name == 'workflow-pin' else '')


BOOTSTRAP_HEAD_LINES = {bootstrap_judge_line(n) for n in JUDGES}
BOOTSTRAP_GUARD_LINE = 'if git -C base cat-file -e HEAD:.github/workflows/dashboard.yml; then exit 1; fi'


def significant_lines(script):
    out = []
    for line in logical_lines(script):
        stripped = line.strip()
        if stripped and not stripped.startswith('#'):
            out.append(stripped)
    return out


def judge_of(line):
    """The judge name when the logical line is exactly a base-run judge reading head's objects, else None."""
    return JUDGE_LINES.get(line)


def classify_gate_line(line):
    if judge_of(line):
        return 'judge'
    if re.fullmatch(r'set -[euo]+(?: pipefail)?', line) or line == BOOTSTRAP_GUARD_LINE or line == MERGE_ASSERT_LINE:
        return 'neutral'
    return 'head'


def _check_judge_order(steps, rep, where):
    first_head = None
    judge_steps = {name: [] for name in JUDGES}
    first_run = None
    for i, step in enumerate(steps):
        run = _run(step)
        lines = significant_lines(run)
        kinds = []
        for k, line in enumerate(lines):
            if line in BOOTSTRAP_HEAD_LINES:
                guarded = k > 0 and lines[k - 1] == BOOTSTRAP_GUARD_LINE
                if not guarded:
                    rep.fail(R_WF_BOOTSTRAP, where, 'a head gate.py judge line must follow the exact fail-closed guard line immediately')
                if any('TOKEN' in str(key).upper() for key in (step.get('env') or {})):
                    rep.fail(R_WF_BOOTSTRAP, where, 'the bootstrap head step must carry no token')
                kinds.append('neutral' if guarded else 'head')
            else:
                kinds.append(classify_gate_line(line))
        if run and first_run is None:
            first_run = i
        if 'working-directory' in step or 'shell' in step or 'head' in kinds:
            if first_head is None:
                first_head = i
        for line in lines:
            name = judge_of(line)
            if name:
                judge_steps[name].append(i)
        if re.search(r'head/tools/dashboard/gate\.py', run) and not any(l in BOOTSTRAP_HEAD_LINES for l in lines):
            rep.fail(R_WF_BOOTSTRAP, where, 'head gate.py appears outside an exact bootstrap judge line')
    if first_run is None or significant_lines(_run(steps[first_run])) != [MERGE_ASSERT_LINE]:
        rep.fail(R_WF_MERGE_SHA, where, 'the first run step of gate must be exactly the merge-commit assertion')
    for name in JUDGES:
        idx = judge_steps[name]
        if not idx:
            rep.fail(R_WF_JUDGE, where, 'job gate has no base-run %s judge with its exact option set' % name)
        elif first_head is not None and idx[0] >= first_head:
            rep.fail(R_WF_JUDGE, where, 'the %s judge runs after head code' % name)


def _check_checks_job(job, rep, where):
    steps = _steps(job)
    first_run = next((s for s in steps if _run(s)), None)
    lines = significant_lines(_run(first_run)) if first_run is not None else []
    if len(lines) != 1 or judge_of(lines[0]) != 'plan':
        rep.fail(R_WF_PLAN, where, 'the first run step of checks must be exactly the plan judge from base')
    if re.search(r'needs\.gate|steps\.[A-Za-z0-9_-]+\.outputs', json.dumps(job)):
        rep.fail(R_WF_PLAN, where, 'checks reads an output of the gate job or of a step')
    first_pkg = None
    for i, step in enumerate(steps):
        for line in significant_lines(_run(step)):
            inv = parse_docker(line)
            if inv is None:
                continue
            _check_docker(inv, rep, where)
            if inv['sub'] == 'run' and inv['package_code'] and first_pkg is None:
                first_pkg = i
    if first_pkg is None:
        return
    cleanup_ok = False
    for i in range(first_pkg + 1, len(steps)):
        step = steps[i]
        lines = significant_lines(_run(step))
        extra = {'working-directory', 'shell', 'uses', 'continue-on-error'} & set(step)
        if len(lines) == 1 and not extra and lines[0] == CLEANUP_LINE:
            if str(step.get('if')).replace('${{', '').replace('}}', '').strip() != 'always()':
                rep.fail(R_WF_ORDER, where, 'the cleanup step must run if always()')
            if i != len(steps) - 1:
                rep.fail(R_WF_ORDER, where, 'the cleanup step must be last')
            cleanup_ok = True
            continue
        inv = parse_docker(lines[0]) if len(lines) == 1 else None
        if extra or inv is None or inv['sub'] != 'run' or inv['compound'] or 'timeout' not in inv or not inv['package_code']:
            rep.fail(R_WF_ORDER, where, 'step %d runs something other than a package-code container after the first one' % (i + 1))
    if not cleanup_ok:
        rep.fail(R_WF_ORDER, where, 'the fixed cleanup step is missing')


CLEANUP_LINE = '/usr/bin/docker ps -aq --filter label=dashboard-run=$GITHUB_RUN_ID | /usr/bin/xargs -r /usr/bin/docker rm -f'
DOCKER_SUBCOMMANDS = ('run', 'build', 'rm', 'ps', 'inspect', 'images')
DOCKER_BOOL_FLAGS = ('--rm', '--read-only')
DOCKER_VALUE_FLAGS = ('--label', '--network', '--cap-drop', '--security-opt', '--tmpfs', '--pids-limit', '--memory', '--user',
                      '-v', '--volume', '-e', '--env', '-w', '--workdir', '--pull')
MOUNT_NAMES = ('node', 'node-rcheck', 'app', 'manifest', 'inst', 'rcheck', 'npmrc-user', 'npmrc-global', 'pins', 'record')
MOUNT_SRC_RE = re.compile(r'^\$\{?RUNNER_TEMP\}?/(%s)\Z' % '|'.join(MOUNT_NAMES))
MOUNT_DST_RE = re.compile(r'^/[A-Za-z0-9._/-]*\Z')
IMAGE_RE = re.compile(r'^(\$\{?image_id\}?|dashboard-userspace:ci)\Z')
PACKAGE_CODE_COMMANDS = ('node_modules/.bin/svelte-kit sync', 'npm run lint --workspaces=false', 'npm run check --workspaces=false',
                         'node_modules/.bin/vitest run --project server', '/usr/bin/sha256sum --check --quiet /manifest',
                         '/bin/sh /pins/extra-files.sh')
# The hygiene check that the writable /app holds no file the manifest does not list: one fixed script, written by the
# host from the reviewed workflow text before any container runs, run with exactly these three read-only mounts.
EXTRA_FILES_COMMAND = '/bin/sh /pins/extra-files.sh'
EXTRA_FILES_MOUNTS = ('$RUNNER_TEMP/app:/app:ro', '$RUNNER_TEMP/manifest:/manifest:ro', '$RUNNER_TEMP/pins:/pins:ro')
NODE_CHECK_COMMAND = '/opt/node/bin/node /pins/check-versions.js'
RECORD_COPY_COMMAND = '/bin/cp /usr/share/oc-dashboard/build-record /out/build-record'
INSPECTION_COMMANDS = (NODE_CHECK_COMMAND, RECORD_COPY_COMMAND)
ENV_VALUE_RE = re.compile(r'^(PATH|HOME|npm_config_(cache|userconfig|globalconfig|registry|replace_registry_host|ignore_scripts|engine_strict|audit|fund))=[A-Za-z0-9_./:@=+,-]*\Z')
WRITABLE_MOUNTS = ('app', 'inst', 'rcheck', 'record')      # every other named mount is read-only, the Node trees above all
NPM_RESOLVE_OPTIONS = (re.compile(r'--before=[0-9T:Z.-]+'), re.compile(r'--min-release-age-exclude=[@A-Za-z0-9._/-]+'))


def npm_command_ok(tokens):
    """The networked npm commands, as exact argv forms: ci and the lock resolve always carry --ignore-scripts and
    --workspaces=false, and nothing else but the listed options; audit signatures and ls are fixed."""
    if len(tokens) < 2 or tokens[0] != 'npm':
        return False
    sub, rest = tokens[1], tokens[2:]
    if sub == 'audit':
        return rest == ['signatures', '--workspaces=false']
    if sub == 'ls':
        return rest == ['--all', '--package-lock-only', '--workspaces=false']
    if sub not in ('ci', 'install'):
        return False
    fixed = {'--workspaces=false', '--ignore-scripts', '--no-audit', '--no-fund', '--engine-strict=false'}
    if sub == 'install':
        fixed.add('--package-lock-only')
    seen = set()
    for t in rest:
        if t in fixed:
            seen.add(t)
        elif sub == 'install' and any(rx.fullmatch(t) for rx in NPM_RESOLVE_OPTIONS):
            continue
        else:
            return False
    need = {'--workspaces=false', '--ignore-scripts'} | ({'--package-lock-only'} if sub == 'install' else set())
    return need <= seen and len(seen) == len([t for t in rest if t in fixed])
EXACT_MOUNT_SETS = {
    '/bin/sh /pins/extra-files.sh': ('$RUNNER_TEMP/app:/app:ro', '$RUNNER_TEMP/manifest:/manifest:ro', '$RUNNER_TEMP/pins:/pins:ro'),
    NODE_CHECK_COMMAND: ('$RUNNER_TEMP/node:/opt/node:ro', '$RUNNER_TEMP/pins:/pins:ro'),
    RECORD_COPY_COMMAND: ('$RUNNER_TEMP/record:/out',),
}
USER_FORMS = ('--user "$(id -u):$(id -g)"', '--user $(id -u):$(id -g)')


def parse_docker(line):
    """Parse one logical line that runs docker into argv facts, or None when it does not. Command substitution
    (other than the one exact --user form), backticks and expressions are not interpreted: they fail."""
    prepared = line
    for form in USER_FORMS:
        prepared = prepared.replace(form, '--user USERIDS')
    unsafe = '$(' in prepared or '`' in prepared or '${{' in prepared or '#' in prepared or '\\\n' in prepared
    try:
        lexer = shlex.shlex(prepared, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        lexer.commenters = ''
        tokens = list(lexer)
    except ValueError:
        return {'sub': '?', 'compound': True, 'tokens': [], 'package_code': False, 'bad': ['unparsable']}
    idx = next((i for i, t in enumerate(tokens) if t in ('docker', '/usr/bin/docker')), None)
    if idx is None:
        return None
    inv = {'tokens': tokens, 'prefix': tokens[:idx], 'sub': tokens[idx + 1] if idx + 1 < len(tokens) else '',
           'compound': unsafe or any(t in (';', '&&', '||', '|', '&', '<', '>', '>>', '(', ')', ';;') for t in tokens),
           'flags': {}, 'bool': set(), 'package_code': False, 'command': [], 'image': None, 'bad': []}
    if unsafe:
        inv['bad'].append('command substitution, backticks or an expression in a docker line')
    if re.fullmatch(r'timeout --signal=KILL [0-9]+', ' '.join(inv['prefix'])):
        inv['timeout'] = True
    elif inv['prefix']:
        inv['bad'].append('unexpected words before docker')
    if inv['sub'] not in DOCKER_SUBCOMMANDS:
        inv['bad'].append('docker subcommand %s' % ascii(inv['sub']))
        return inv
    if inv['sub'] != 'run':
        return inv
    rest = tokens[idx + 2:]
    i = 0
    while i < len(rest):
        tok = rest[i]
        if not tok.startswith('-'):
            inv['image'] = tok
            inv['command'] = rest[i + 1:]
            break
        name, eq, value = tok.partition('=')
        if name in DOCKER_BOOL_FLAGS and not eq:
            inv['bool'].add(name)
        elif name in DOCKER_VALUE_FLAGS:
            if not eq:
                i += 1
                value = rest[i] if i < len(rest) else ''
            inv['flags'].setdefault(name, []).append(value)
        else:
            inv['bad'].append('flag %s is not allowed' % ascii(name))
        i += 1
    inv['command_text'] = ' '.join(inv['command'])
    inv['package_code'] = inv['command_text'] in PACKAGE_CODE_COMMANDS
    return inv


def _check_docker(inv, rep, where):
    def fail(message):
        rep.fail(R_WF_DOCKER, where, message)
    for message in inv['bad']:
        fail(message)
    if inv['sub'] != 'run':
        return
    if inv['compound']:
        fail('docker run inside a compound command')
    if 'timeout' not in inv:
        fail('docker run lacks timeout --signal=KILL')
    if '--rm' not in inv['bool']:
        fail('docker run lacks --rm')
    if '--read-only' not in inv['bool'] or '--tmpfs' not in inv['flags']:
        fail('docker run lacks --read-only with --tmpfs')
    labels = inv['flags'].get('--label', [])
    if not any(re.fullmatch(r'dashboard-run=\$\{?GITHUB_RUN_ID\}?', v) for v in labels):
        fail('docker run lacks --label dashboard-run=$GITHUB_RUN_ID')
    if inv['flags'].get('--cap-drop') != ['all']:
        fail('docker run lacks --cap-drop=all')
    if inv['flags'].get('--security-opt') not in (['no-new-privileges'], ['no-new-privileges:true']):
        fail('docker run lacks exactly --security-opt no-new-privileges')
    if not all(re.fullmatch(r'[0-9]+', v) for v in inv['flags'].get('--pids-limit', ['x'])) or '--pids-limit' not in inv['flags']:
        fail('docker run lacks --pids-limit')
    if not all(re.fullmatch(r'[0-9]+[bkmg]', v) for v in inv['flags'].get('--memory', ['x'])) or '--memory' not in inv['flags']:
        fail('docker run lacks --memory')
    if inv['flags'].get('--user') != ['USERIDS']:
        fail('docker run needs exactly --user "$(id -u):$(id -g)"')
    if inv['image'] is None or not IMAGE_RE.match(inv['image']):
        fail('the image of a docker run must be "$image_id" or dashboard-userspace:ci')
    command = inv.get('command_text', '')
    networks = inv['flags'].get('--network', [])
    if networks == ['none']:
        if command not in PACKAGE_CODE_COMMANDS and command not in INSPECTION_COMMANDS:
            fail('a container with no network may run only the exact allowlisted package-code or inspection commands')
    elif networks or not npm_command_ok(inv['command']):
        fail('a container with a network may run only the exact npm argv forms (ci, the lock resolve, audit signatures, ls)')
    for value in inv['flags'].get('-e', []) + inv['flags'].get('--env', []):
        if not ENV_VALUE_RE.match(value) or (value.startswith('npm_config_ignore_scripts=') and value != 'npm_config_ignore_scripts=true') \
                or (value.startswith('npm_config_engine_strict=') and value != 'npm_config_engine_strict=true'):
            fail('environment entry %s is not on the closed list (PATH, HOME, a few npm_config_*)' % ascii(value))
    if command in EXACT_MOUNT_SETS:
        mounts = sorted(v.replace('${RUNNER_TEMP}', '$RUNNER_TEMP') for v in inv['flags'].get('-v', []) + inv['flags'].get('--volume', []))
        if mounts != sorted(EXACT_MOUNT_SETS[command]) or networks != ['none']:
            fail('this command runs with no network and exactly its fixed mounts: %s' % ', '.join(EXACT_MOUNT_SETS[command]))
    for value in inv['flags'].get('-v', []) + inv['flags'].get('--volume', []):
        parts = value.split(':')
        src, dst, opts = parts[0], parts[1] if len(parts) > 1 else '', parts[2].split(',') if len(parts) > 2 else []
        if len(parts) > 3 or not MOUNT_SRC_RE.match(src) or not MOUNT_DST_RE.match(dst) or set(opts) - {'ro', 'rw', 'z', 'Z', 'O'}:
            fail('mount %s is not one of the named $RUNNER_TEMP directories at an absolute path' % ascii(value))
        elif not src.rsplit('/', 1)[-1].rstrip('}') in WRITABLE_MOUNTS and 'ro' not in opts:
            fail('mount %s must be read-only (:ro): only app, inst, rcheck and record may be writable' % ascii(value))


def _unmask(text):
    return text.replace(SHA_MASK, CHECKOUT_PIN[1]).replace(TAG_MASK, CHECKOUT_PIN[2])


def read_template(path):
    """A template file of the base checkout, or None when it does not exist."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_BLOB:
            raise CannotCheck('the workflow template is not a bounded regular file')
        data = os.read(fd, st.st_size + 1)
    finally:
        os.close(fd)
    return data.decode('utf-8')


class Templates:
    """The base branch's accepted templates for one workflow: the current one and an optional next one,
    so a template change and the workflow change that follows it are two PRs, neither red in between."""

    def __init__(self, current, nxt=None, current_path=None, next_path=None):
        self.current, self.next = current, nxt
        self.current_path, self.next_path = current_path, next_path

    def accepted(self):
        return [t for t in (self.current, self.next) if t is not None]


def check_pinned_workflow(head, rep, templates, workflow_path, template_rule, structure, parse_rule, uses_rule,
                          token=None, fetch=None, skip_tags=False, chars_rule=None):
    """The shared judgment of dashboard.yml and dashboard-trusted.yml: present, equal to an accepted template
    after masking SHAs and version comments, shaped, pinned to real tags; and head's own templates are
    shape-judged whenever they differ from base's."""
    if templates is None or templates.current is None:
        if head.get(workflow_path) is not None:
            raise CannotCheck('no workflow template to compare %s with' % workflow_path)
        return
    for tpath, base_text in ((templates.current_path, templates.current), (templates.next_path, templates.next)):
        if base_text is not None:                  # the accepted templates of base are held to the same bytes as the workflow
            _check_chars(base_text, rep, chars_rule, tpath or workflow_path + '.template')
    entry = head.get(workflow_path)
    if entry is None:
        rep.fail(template_rule, workflow_path, 'the workflow is missing from head (deleted or renamed) while base has a template')
    else:
        raw = head.read(entry, MAX_BLOB)
        _check_chars(raw, rep, chars_rule, workflow_path)
        text = raw.decode('utf-8', 'replace')
        masked, pins = mask_workflow(text)
        if masked not in templates.accepted():
            rep.fail(template_rule, workflow_path, 'text differs from the accepted templates after masking SHAs and version comments')
        for i, line in enumerate(text.split('\n')):
            if re.match(r'^\s*(-\s+)?uses:', line) and not USES_LINE_RE.match(line):
                rep.fail(uses_rule, workflow_path, 'line %d: uses is not pinned by a 40-hex SHA with a # vX.Y.Z comment' % (i + 1))
        for pin in pins:
            if pin != CHECKOUT_PIN:
                rep.fail(uses_rule, workflow_path, 'the checkout pin must be the one constant pair of gate.py (actions/checkout, its SHA and tag)')
        _judge_text(text, rep, workflow_path, structure, parse_rule)
        if not skip_tags and pins and all(pin == CHECKOUT_PIN for pin in pins):
            check_pin_tags([CHECKOUT_PIN], rep, token, fetch, where=workflow_path)     # one lookup, only for a pin that passed
    for tpath, base_text in ((templates.current_path, templates.current), (templates.next_path, templates.next)):
        if tpath is None:
            continue
        he = head.get(tpath)
        if he is None:
            if base_text is not None and tpath == templates.current_path:
                rep.fail(template_rule, tpath, 'the current template is missing from head')
            continue
        hraw = head.read(he, MAX_BLOB)
        _check_chars(hraw, rep, chars_rule, tpath)         # head's own copy, equal to base's or not
        htext = hraw.decode('utf-8', 'replace')
        if htext != base_text:
            _judge_text(_unmask(htext), rep, tpath, structure, parse_rule)


def _judge_text(text, rep, where, structure, parse_rule):
    try:
        doc = parse_yaml(text)
    except YamlError as exc:
        rep.fail(parse_rule, where, str(exc)[:100])
        return
    structure(doc, text, rep, where)


def check_workflow_pin(head, rep, templates, token=None, fetch=None, skip_tags=False):
    if isinstance(templates, str) or templates is None:
        templates = None if templates is None else Templates(templates, None, None, None)
    check_pinned_workflow(head, rep, templates, WORKFLOW_PATH, R_WF_TEMPLATE, workflow_structure, R_WF_PARSE, R_WF_USES,
                          token, fetch, skip_tags, R_WF_CHARS)


# ---------------------------------------------------------------------------------------
# The option D workflow: .github/workflows/dashboard-trusted.yml (pull_request_target)
# ---------------------------------------------------------------------------------------

R_WT_PARSE = rule('WT-PARSE', 'dashboard-trusted.yml is outside the restricted YAML subset or does not parse')
R_WT_TEMPLATE = rule('WT-TEMPLATE', 'dashboard-trusted.yml is missing or differs from the accepted templates after masking SHAs and version comments')
R_WT_TRIGGER = rule('WT-TRIGGER', 'dashboard-trusted.yml triggers other than pull_request_target on main with the four types')
R_WT_PERMS = rule('WT-PERMISSIONS', 'dashboard-trusted.yml permissions other than top-level {} and per-job contents: read')
R_WT_TIMEOUT = rule('WT-TIMEOUT', 'a dashboard-trusted.yml job without timeout-minutes')
R_WT_CONCURRENCY = rule('WT-CONCURRENCY', 'no per-PR concurrency group')
R_WT_FORBIDDEN = rule('WT-FORBIDDEN', 'a key, env entry or text outside the closed sets (secrets, environment, workflow_call, job-level uses, caches, shell, working-directory ...)')
R_WT_CHECKOUT = rule('WT-CHECKOUT', 'checkout of anything but main at ${{ github.sha }} with persist-credentials: false and fetch-depth: 0, or any other action')
R_WT_RUN = rule('WT-RUN', 'run line outside the closed list of exact lines')
R_WT_GIT = rule('WT-GIT', 'the git lines of the test merge (check, fetch, check, merge-tree, commit-tree) are not exactly the required lines in order, or the data-only git env is missing')
R_WT_JUDGE = rule('WT-JUDGE', 'a main gate.py judge is missing, is not an exact line, or does not read --rev "$MERGE_SHA" with --base-rev "$MAIN_SHA"')
R_WT_NAME = rule('WT-NAME', 'workflow name, or the single required job that holds the judges, is not as required')
R_WT_CHARS = rule('WT-CHARS', 'dashboard-trusted.yml or one of its templates holds a byte other than printable ASCII and LF')
R_WT_EXPR = rule('WT-EXPRESSION', 'a ${{ }} expression of dashboard-trusted.yml outside the closed list, each at its fixed key (comments, names and run strings never hold one)')

TRUSTED_TEMPLATE_PATH = 'tools/dashboard/dashboard-trusted.yml.template'
TRUSTED_CONCURRENCY_GROUP = 'oc-sandbox-dashboard-trusted-${{ github.event.pull_request.number }}'
# The judge is main's code at the commit the event ran for: for pull_request_target github.sha is the current tip of
# the base branch. The pull request is never checked out; its merge into that commit is built as git objects only.
TRUSTED_CHECKOUT_REFS = ('${{ github.sha }}',)
TRUSTED_CHECKOUT_WITH = {'ref': '${{ github.sha }}', 'persist-credentials': False, 'fetch-depth': 0}
TRUSTED_TOP_KEYS = ('name', 'on', 'permissions', 'jobs')
TRUSTED_JOB_KEYS = ('name', 'runs-on', 'permissions', 'timeout-minutes', 'concurrency', 'env', 'steps')
TRUSTED_STEP_KEYS = ('name', 'uses', 'with', 'run')       # no step env: the job holds no token and no value but the closed job env
# The whole job env, every entry required, each with exactly this parsed value (the tuple of a flag lists the two parsed values that
# make git see the one byte string 1: the quoted string, or a plain integer; never a boolean, and never the three bytes '1', which
# git refuses as a boolean). What the env closes: no system or global git config (GIT_CONFIG_NOSYSTEM, GIT_CONFIG_GLOBAL=/dev/null),
# no system attributes file (GIT_ATTR_NOSYSTEM), no replace refs (GIT_NO_REPLACE_OBJECTS). It is NOT the whole of gate.py's own git
# settings (core.hooksPath=/dev/null and core.fsmonitor=false would need -c words in the exact git lines, and a merge driver cannot
# be refused by -c at all, only by naming it), and nothing here stops a hook or a driver that EXISTS: `git fetch` runs the
# reference-transaction hook, and `git merge-tree` runs a merge driver that main's attributes name and the repository config
# defines. What holds is that none exists: actions/checkout writes the .git (its `git init` copies only inert *.sample hooks from
# the runner image, and its config defines no driver and no fsmonitor), global and system config are off, the runner is the hosted
# image (HOSTED_RUNNER), and nothing from the pull request is written into .git (the fetch takes objects only; the head's
# .gitattributes and .gitmodules stay objects). A cached .git, a self-hosted runner or an earlier step that installs a hook would
# end that: add the -c words, and refuse drivers by name, then. The default global attributes file of the runner user belongs to
# the runner image. The identity is only there because `git commit-tree` needs one.
TRUSTED_ENV = {
    'GIT_CONFIG_NOSYSTEM': ('1', 1),
    'GIT_CONFIG_GLOBAL': '/dev/null',
    'GIT_ATTR_NOSYSTEM': ('1', 1),
    'GIT_NO_REPLACE_OBJECTS': ('1', 1),
    'GIT_AUTHOR_NAME': 'dashboard-trusted',
    'GIT_AUTHOR_EMAIL': 'dashboard-trusted@invalid',
    'GIT_COMMITTER_NAME': 'dashboard-trusted',
    'GIT_COMMITTER_EMAIL': 'dashboard-trusted@invalid',
    'MAIN_SHA': '${{ github.sha }}',
    'PR_HEAD_SHA': '${{ github.event.pull_request.head.sha }}',
    'PR_NUMBER': '${{ github.event.pull_request.number }}',
}
# The git lines, required once each and in this order, before the first judge. They test-merge the head into main
# without a work tree: merge-tree writes the merged tree as objects (a conflict, unrelated histories or a bad object
# is a non-zero exit, and bash -e stops the step), commit-tree gives that tree a commit whose parents are main and
# the head, so the judges and the merge-base logic of svelte_docs see a merge commit like the one GitHub would make.
TRUSTED_GIT_LINES = (
    'test "$(git rev-parse HEAD)" = "$MAIN_SHA"',
    'git fetch --no-tags --no-recurse-submodules origin "pull/$PR_NUMBER/head"',
    'test "$(git rev-parse FETCH_HEAD)" = "$PR_HEAD_SHA"',
    'MERGE_TREE="$(git merge-tree --write-tree --no-messages "$MAIN_SHA" "$PR_HEAD_SHA")"',
    'MERGE_SHA="$(git commit-tree "$MERGE_TREE" -p "$MAIN_SHA" -p "$PR_HEAD_SHA" -m test-merge)"',
)
# The one record line: after the check of the fetched head and before the merge, the job prints the pull request head it fetched and the
# commit of main it merges into. Both values are git's own output (rev-parse of the objects the two checks above just tied to the event),
# never text of the pull request, in one fixed form that the merge checklist of the README reads:
#   judged pr_head=<40 hex> base=<40 hex>
TRUSTED_RECORD_LINE = 'printf \'judged pr_head=%s base=%s\\n\' "$(git rev-parse FETCH_HEAD)" "$(git rev-parse HEAD)"'
TRUSTED_OTHER_LINES = (TRUSTED_RECORD_LINE,)
TRUSTED_RUN_LINES = TRUSTED_GIT_LINES[:3] + (TRUSTED_RECORD_LINE,) + TRUSTED_GIT_LINES[3:]      # the lines before the judges, in order
TRUSTED_JUDGES = JUDGES + ('lock-review',)
# workflow-pin takes --no-tag-lookup here and nowhere else: the trusted job holds no token (the unauthenticated tag lookup would
# meet the 60-an-hour limit of shared runner addresses), and the lookup only ever judged main's own constant CHECKOUT_PIN, which
# dashboard.yml's base judge (with its own token) still looks up.
TRUSTED_JUDGE_ARGS = {
    'agent-config': '--rev "$MERGE_SHA"', 'exact-pins': '--rev "$MERGE_SHA"', 'workflow-pin': '--rev "$MERGE_SHA" --no-tag-lookup',
    'register': '--rev "$MERGE_SHA"',
    'svelte-docs': '--base-rev "$MAIN_SHA" --rev "$MERGE_SHA" --summary "$GITHUB_STEP_SUMMARY"',
    'plan': '--base-rev "$MAIN_SHA" --rev "$MERGE_SHA"', 'lock-review': '--base-rev "$MAIN_SHA" --rev "$MERGE_SHA"',
}
# The only ${{ }} expressions of the file: the whole stripped line, and the parsed string the line makes, each exactly once. A name,
# a comment, a run string or a second expression anywhere is not on this list.
TRUSTED_EXPR_LINES = tuple(sorted(
    ['group: ' + TRUSTED_CONCURRENCY_GROUP, 'ref: ' + TRUSTED_CHECKOUT_WITH['ref']]
    + ['%s: %s' % (k, v) for k, v in TRUSTED_ENV.items() if isinstance(v, str) and '${{' in v]))
TRUSTED_EXPR_VALUES = tuple(sorted(
    [TRUSTED_CONCURRENCY_GROUP, TRUSTED_CHECKOUT_WITH['ref']] + [v for v in TRUSTED_ENV.values() if isinstance(v, str) and '${{' in v]))


def trusted_expression_problems(doc, text):
    """Messages for every ${{ }} of the file that is not one of the five on the closed list at its fixed key. GitHub substitutes
    an expression anywhere in a string, a shell comment inside a run block included, and the substituted text can hold newlines;
    so the raw text is held to the closed lines (no comment, name or second expression on them, no expression split over lines)
    and the parsed strings are held to the closed values (an escape such as \\u0024 cannot build one)."""
    problems = []
    lines = sorted(l.strip() for l in text.split('\n') if '${{' in l)
    if lines != list(TRUSTED_EXPR_LINES):          # a line with two expressions differs from every closed line
        problems.append('the ${{ }} expressions of the file are not exactly the five on the closed list, each alone on its own key line')
    if sorted(s for s in _strings(doc) if '${{' in s) != list(TRUSTED_EXPR_VALUES):
        problems.append('the parsed strings that hold ${{ are not exactly the five closed values (a name, a comment-like run line or an escape builds one)')
    return problems


def trusted_judge_line(name):
    return '/usr/bin/python3 -I -B tools/dashboard/gate.py %s %s' % (name, TRUSTED_JUDGE_ARGS[name])


# A line that starts like a git command: any number of `NAME=value ` assignments, then an optional path and the word git. One non-overlapping
# pattern applied in a loop (each application is linear and consumes input), not a repeated group: the repeated form has two ways to match the
# same text and takes exponential time on a hostile line (`a=b=c ` many times, then `!`).
GIT_ASSIGNMENT_RE = re.compile(r'[^\s=]+=(?:"[^"\n]*"|[^\s"]*)\s+')
GIT_WORD_RE = re.compile(r'(?:\S*/)?git\b')


def starts_with_git(line):
    pos = 0
    while True:
        match = GIT_ASSIGNMENT_RE.match(line, pos)
        if match is None or match.end() == pos:
            break
        pos = match.end()
    return GIT_WORD_RE.match(line, pos) is not None


def exact_line_problems(line):
    """A run line of dashboard-trusted.yml is one of a short list of exact lines; nothing else is parsed."""
    if line in TRUSTED_GIT_LINES or line in TRUSTED_OTHER_LINES:
        return [], None
    for name in TRUSTED_JUDGES:
        if line == trusted_judge_line(name):
            return [], name
    problems = [(R_WT_RUN, 'run line %s is not one of the exact lines' % ascii(line[:80]))]
    if starts_with_git(line) or re.match(r'^[A-Z_]+="\$\(git\b', line):
        problems.append((R_WT_GIT, 'git line outside the exact lines of the test merge'))
    if re.search(r'gate\.py|python', line):
        problems.append((R_WT_JUDGE, 'a judge line outside the exact form'))
    return problems, None


def trusted_workflow_structure(doc, text, rep, where=TRUSTED_PATH):
    if not isinstance(doc, dict):
        rep.fail(R_WT_PARSE, where, 'top level is not a mapping')
        return
    for field in doc:
        if field not in TRUSTED_TOP_KEYS:
            rep.fail(R_WT_FORBIDDEN, where, 'top-level key ' + ascii(field) + ' is not allowed')
    for field, _ in _walk(doc):
        if field in COMMON_FORBIDDEN_KEYS and field not in ('pull_request_target',):
            rep.fail(R_WT_FORBIDDEN, where, 'forbidden key ' + ascii(field))
    for rx, label in COMMON_FORBIDDEN_TEXT:
        if rx.search(text):
            rep.fail(R_WT_FORBIDDEN, where, 'forbidden text: ' + label)
    for message in trusted_expression_problems(doc, text):
        rep.fail(R_WT_EXPR, where, message)
    want_on = {'pull_request_target': {'branches': ['main'], 'types': PR_TYPES}}
    if doc.get('on') != want_on:
        rep.fail(R_WT_TRIGGER, where, 'on must be exactly pull_request_target with branches [main] and types %s' % PR_TYPES)
    if doc.get('permissions') != {}:
        rep.fail(R_WT_PERMS, where, 'top-level permissions must be {}')
    if doc.get('name') != 'oc-sandbox dashboard-trusted':
        rep.fail(R_WT_NAME, where, 'the workflow name must be oc-sandbox dashboard-trusted')
    jobs = doc.get('jobs')
    if not isinstance(jobs, dict) or set(jobs) != {'required'} or not isinstance(jobs['required'], dict):
        rep.fail(R_WT_NAME, where, 'the workflow has exactly one job, required, and it holds the judges')
        return
    job = jobs['required']
    if job.get('name') != 'oc-sandbox dashboard-trusted / required':
        rep.fail(R_WT_NAME, where, 'the job required must be named "oc-sandbox dashboard-trusted / required"')
    for field in job:
        if field not in TRUSTED_JOB_KEYS:
            rep.fail(R_WT_FORBIDDEN, where, 'job key ' + ascii(field) + ' is not allowed')
    if job.get('permissions') != {'contents': 'read'}:
        rep.fail(R_WT_PERMS, where, 'job permissions must be exactly contents: read')
    timeout = job.get('timeout-minutes')
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not 0 < timeout <= 30:
        rep.fail(R_WT_TIMEOUT, where, 'the job needs timeout-minutes between 1 and 30')
    conc = job.get('concurrency')
    group = conc.get('group') if isinstance(conc, dict) else None
    if group != TRUSTED_CONCURRENCY_GROUP:
        rep.fail(R_WT_CONCURRENCY, where, 'the concurrency group must be exactly ' + TRUSTED_CONCURRENCY_GROUP)
    elif set(conc) != {'group', 'cancel-in-progress'} or conc.get('cancel-in-progress') is not False:
        rep.fail(R_WT_CONCURRENCY, where, 'concurrency must be exactly the group and cancel-in-progress: false (an edit queues the required run)')
    runs_on = job.get('runs-on')
    if runs_on != HOSTED_RUNNER:
        rep.fail(R_WT_PARSE, where, 'the job must run on %s exactly' % HOSTED_RUNNER)
    _trusted_job_body(job, rep, where)


def _trusted_job_body(job, rep, where):
    """The environment, the two steps and the exact run lines of the one job. The merge variables live in one shell, so
    the job is the checkout of main followed by exactly one run step holding every line."""
    env_job = job.get('env') if isinstance(job.get('env'), dict) else {}
    for field, want in TRUSTED_ENV.items():
        if field not in env_job:
            rep.fail(R_WT_GIT if field.startswith('GIT_') else R_WT_FORBIDDEN, where, 'the job env lacks ' + ascii(field))
    for field, value in env_job.items():
        _check_closed_env(field, value, rep, where)   # no token anywhere: the job env is the closed list and no step has an env
    raw_steps = job.get('steps')
    steps = _steps(job)
    if not isinstance(raw_steps, list) or len(raw_steps) != 2 or len(steps) != 2 or 'uses' not in steps[0] or 'run' in steps[0] \
            or 'run' not in steps[1] or 'uses' in steps[1]:
        rep.fail(R_WT_RUN, where, 'the job is exactly two steps: the checkout of main, then one run step that holds every line')
    seen = []
    git_seen = []
    record_seen = []
    order = []
    for step in steps:
        for field in step:
            if field not in TRUSTED_STEP_KEYS:
                rep.fail(R_WT_FORBIDDEN, where, 'step key ' + ascii(field) + ' is not allowed')
        if 'with' in step and 'uses' not in step:
            rep.fail(R_WT_FORBIDDEN, where, 'step key with belongs to the checkout step only (the run step takes no input)')
        if 'uses' in step:
            m = re.fullmatch(r'([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@([0-9a-f]{40})', str(step['uses']))
            if not m or m.group(1) != 'actions/checkout':
                rep.fail(R_WT_CHECKOUT, where, 'step uses %s: only actions/checkout pinned by SHA is allowed' % ascii(step['uses']))
                continue
            with_ = step.get('with') if isinstance(step.get('with'), dict) else {}
            if with_.get('persist-credentials') is not False:
                rep.fail(R_WT_CHECKOUT, where, 'checkout without persist-credentials: false')
            if set(with_) != set(TRUSTED_CHECKOUT_WITH):
                rep.fail(R_WT_CHECKOUT, where, 'checkout options must be exactly ref, persist-credentials and fetch-depth')
            if with_.get('ref') not in TRUSTED_CHECKOUT_REFS:
                rep.fail(R_WT_CHECKOUT, where, 'checkout ref must be ${{ github.sha }}, the current commit of main')
            depth = with_.get('fetch-depth')
            if depth != 0 or isinstance(depth, bool) or not isinstance(depth, int):
                rep.fail(R_WT_CHECKOUT, where, 'checkout needs fetch-depth: 0 so the merge base of main and the head exists')
        if 'run' in step:
            if 'uses' in step or not isinstance(step['run'], str):
                rep.fail(R_WT_RUN, where, 'a step is either uses or run')
                continue
            if '\\\n' in step['run']:
                rep.fail(R_WT_RUN, where, 'a backslash continuation is not allowed in a trusted run script')
            for line in logical_lines(step['run'])[:-1] if step['run'].endswith('\n') else logical_lines(step['run']):
                if line.strip() == '' or line.lstrip().startswith('#'):
                    rep.fail(R_WT_RUN, where, 'a comment or blank line inside the run block (the block is exactly the closed lines; explain in YAML comments outside it)')
            for line in significant_lines(step['run']):
                problems, judge = exact_line_problems(line)
                for rule_id, message in problems:
                    rep.fail(rule_id, where, message)
                if line in TRUSTED_GIT_LINES:
                    git_seen.append(line)
                    order.append('git')
                if line == TRUSTED_RECORD_LINE:
                    record_seen.append(line)
                    order.append('record')
                if judge:
                    seen.append(judge)
                    order.append('judge')
    if record_seen != [TRUSTED_RECORD_LINE] or tuple(order[:4]) != ('git',) * 3 + ('record',):
        rep.fail(R_WT_RUN, where, 'the record line `judged pr_head=... base=...` is required once, exactly after the third git line (the check of the fetched head) and before the merge')
    first_judge = order.index('judge') if 'judge' in order else None
    if git_seen != list(TRUSTED_GIT_LINES) or (first_judge is not None and 'git' in order[first_judge:]):
        rep.fail(R_WT_GIT, where, 'the five exact git lines (the checkout is MAIN_SHA, fetch of the head, check against PR_HEAD_SHA, '
                                  'merge-tree, commit-tree) are required, once each, in order, before the first judge')
    if seen != list(TRUSTED_JUDGES):
        rep.fail(R_WT_JUDGE, where, 'the seven judges must each run once, in order, as exact lines of the job required')


def _check_closed_env(field, value, rep, where):
    want = TRUSTED_ENV.get(field)
    if isinstance(want, tuple):
        ok = not isinstance(value, bool) and value in want       # True == 1 in Python, and "'1'" (three bytes) is not the flag
    else:
        ok = value == want and not isinstance(value, bool)
    if want is None or not ok:
        rep.fail(R_WT_GIT if field.startswith('GIT_') and want is not None else R_WT_FORBIDDEN, where,
                 'env entry ' + ascii(field) + ' is not on the closed list or has another value')


def check_trusted_workflow(head, rep, templates=None, token=None, fetch=None, skip_tags=False):
    if templates is None:
        entry = head.get(TRUSTED_PATH)
        if entry is None:
            return
        raw = head.read(entry, MAX_BLOB)
        _check_chars(raw, rep, R_WT_CHARS, TRUSTED_PATH)
        text = raw.decode('utf-8', 'replace')
        _judge_text(text, rep, TRUSTED_PATH, trusted_workflow_structure, R_WT_PARSE)
        for pin in mask_workflow(text)[1]:
            if pin != CHECKOUT_PIN:
                rep.fail(R_WT_CHECKOUT, TRUSTED_PATH, 'the checkout pin must be the one constant pair of gate.py (actions/checkout, its SHA and tag)')
        for i, line in enumerate(text.split('\n')):
            if re.match(r'^\s*(-\s+)?uses:', line) and not USES_LINE_RE.match(line):
                rep.fail(R_WT_CHECKOUT, TRUSTED_PATH, 'line %d: uses is not pinned by a 40-hex SHA with a # vX.Y.Z comment' % (i + 1))
        return
    check_pinned_workflow(head, rep, templates, TRUSTED_PATH, R_WT_TEMPLATE, trusted_workflow_structure, R_WT_PARSE, R_WT_CHECKOUT,
                          token, fetch, skip_tags, R_WT_CHARS)


# ---------------------------------------------------------------------------------------
# svelte-docs: the body is tools.dashboard.svelte_docs.gate_check
# ---------------------------------------------------------------------------------------

R_SD_CHECK = rule('SD-GATE-CHECK', 'svelte_docs.gate_check reported a failure')


def load_svelte_docs():
    """svelte_docs.py of this script's own repository, loaded by box.load_module."""
    box = _box()
    try:
        return box.load_module('svelte_docs')
    except box.BoxError:
        raise CannotCheck('svelte_docs.py cannot be loaded')


def run_svelte_docs(tree, rep, repo_root, rev, today, summary=None, base_rev=None):
    """No docs directory is not a failure. Otherwise the one implementation in svelte_docs decides."""
    if not any(e.path.startswith(SVELTE_DOCS_DIR + '/') for e in tree.entries()):
        return
    try:
        svelte_docs = load_svelte_docs()
    except (ImportError, OSError, SyntaxError) as exc:
        raise CannotCheck('svelte_docs is not importable: %s' % exc)
    try:
        notes = []
        extra = {}
        try:
            if base_rev and 'base_rev' in inspect.signature(svelte_docs.gate_check).parameters:
                extra['base_rev'] = base_rev
        except (TypeError, ValueError):
            pass
        reviewed = []
        try:
            if 'reviewed' in inspect.signature(svelte_docs.gate_check).parameters:
                extra['reviewed'] = reviewed
        except (TypeError, ValueError):
            pass
        messages = svelte_docs.gate_check(repo_root, tree=tree, rev=rev, today=today, notices=notes, **extra)
    except CannotCheck:
        raise
    except Exception as exc:
        raise CannotCheck('svelte_docs.gate_check failed: %s: %s' % (type(exc).__name__, str(exc)[:100]))
    for message in messages or ():
        rep.fail(R_SD_CHECK, SVELTE_DOCS_DIR, message)
    for note in notes:
        rep.notice(note)
    if reviewed:
        rep.notice('reviewed pages (%d): %s' % (len(reviewed), ', '.join(ascii(p) for p in reviewed[:20])))
    if summary and (notes or reviewed):
        text_of = getattr(svelte_docs, 'summary_text', None)
        if text_of:
            _append(summary, text_of(reviewed, notes))         # it quotes every line itself: never re-quote
        else:
            block = getattr(svelte_docs, 'summary_block', None)
            _append(summary, (block(notes) if block else '```\n' + '\n'.join(clean(n) for n in notes) + '\n```\n'))


# ---------------------------------------------------------------------------------------
# Required-check name spoofing: no other workflow may report the controls' check names
# ---------------------------------------------------------------------------------------

R_WF_SPOOF = rule('WF-SPOOF', 'a workflow other than the owner could report the name of a required control, or post a status or check')

TRUSTED_CHECK_NAME = 'oc-sandbox dashboard-trusted / required'
DASHBOARD_CHECK_NAME = 'oc-sandbox dashboard / required'
CONTROL_NAME_PARTS = ('oc-sandbox dashboard', 'dashboard-trusted', 'dashboard / required')
# Job names that carry an expression on main at 23ba920 (the CodeQL matrix); nothing else may.
ALLOWED_DYNAMIC_JOB_NAMES = {('.github/workflows/ci-baselines.yml', 'codeql'): 'CodeQL baseline (${{ matrix.language }})'}
# Job-level `uses:` (reusable workflow callers) that exist on main at 23ba920: none.
ALLOWED_JOB_USES = ()
WRITE_PERMISSIONS = ('checks', 'statuses')

# The one workflow other than dashboard-trusted.yml that may use `workflow_run`, in exactly the shape main has (prd_k1 sections 4 and 5):
# it watches the one workflow named below and nothing else, runs on `completed` only, has top-level `permissions: {}`, and no job can
# write anything except the retry job's `actions: write` (below). Any other file with `workflow_run`, and this file in any other shape, is
# WF-SPOOF. Main's file also has a `workflow_dispatch` trigger with exactly two inputs (a retry names the producer run and its attempt).
SONAR_ANALYSIS_PATH = '.github/workflows/sonar-analysis.yml'
SONAR_ANALYSIS_ON = {
    'workflow_run': {'workflows': ['oc-sandbox sonar coverage'], 'types': ['completed']},
    'workflow_dispatch': {'inputs': {
        'producer_run': {'description': 'A successful pull request run of oc-sandbox sonar coverage', 'required': True, 'type': 'string'},
        'attempt': {'description': 'Retry number, set by the retry job', 'required': False, 'default': '1', 'type': 'string'},
    }},
}
# The jobs of the consumer and what each may hold. Only `scan` has the environment and the one secret; only `retry` has a write, `actions: write`
# beside `pull-requests: read`, no checkout and no action, and runs two commands of `gh`: a read of the pull request and the dispatch of
# this workflow on main.
SONAR_ENVIRONMENT_JOB = ('scan', 'sonar-analysis')
SONAR_SCOPE_BODY = 'secrets.SONAR_TOKEN'
SONAR_RETRY_JOB = 'retry'
SONAR_RETRY_PERMISSIONS = {'actions': 'write', 'pull-requests': 'read'}
# The retry job is held to main's job, key for key and byte for byte of every script and value: the sha256 of its canonical JSON must be
# `current` or `next` (a new copy of the job is admitted by the tools change that lists its hash as `next`, then the copy, as for the
# pinned code). The refusals of _sonar_retry_problems below are diagnostics that name what changed; this equality is the check, because a
# list of refused forms cannot be closed. `gate.py sonar-pins --dir DIR` prints this line with the two tables.
SONAR_RETRY_JOB_HASHES = ('ddce57d7fae2daf5e01e59ece679a275164b83450a242486fa295183d9a20e57', None)


def _fold(text):
    return unicodedata.normalize('NFKC', str(text)).casefold()


def _permission_problems(perms):
    if perms in (None, {}, 'read-all'):
        return []
    if perms == 'write-all' or not isinstance(perms, dict):
        return ['permissions write-all or a form that is not a mapping']
    return ['%s: write' % k for k, v in perms.items() if k in WRITE_PERMISSIONS and v != 'read' and v != 'none']


# The workflow name that sonar-analysis.yml listens for is reserved: only sonar-coverage.yml may carry it (compared after the folding of the
# control names: NFKC, case folding, and runs of white space squashed), and sonar-coverage.yml must carry exactly it.
SONAR_COVERAGE_PATH = '.github/workflows/sonar-coverage.yml'
SONAR_COVERAGE_NAME = SONAR_ANALYSIS_ON['workflow_run']['workflows'][0]


def _squash(text):
    return ' '.join(_fold(text).split())


def sonar_analysis_problems(doc):
    """Why `doc` (the parsed sonar-analysis.yml) is not the one shape that may use `workflow_run`; [] when it is."""
    out = []
    if doc.get('on') != SONAR_ANALYSIS_ON:
        out.append('the trigger must be exactly workflow_run of the workflow "oc-sandbox sonar coverage" with types [completed], and workflow_dispatch with exactly its two declared inputs (producer_run, attempt), and nothing else')
    if doc.get('permissions') != {}:
        out.append('the top-level permissions must be exactly {}')
    jobs = doc.get('jobs')
    for job_id, job in (jobs.items() if isinstance(jobs, dict) else ()):
        perms = job.get('permissions') if isinstance(job, dict) else None
        if job_id == SONAR_RETRY_JOB:
            if retry_job_hash(job) not in [h for h in SONAR_RETRY_JOB_HASHES if h is not None]:
                out.append('job %s: differs from main\'s retry job, which is held exactly (its steps, scripts, env, permissions and every other key): the change is listed in '
                           'SONAR_RETRY_JOB_HASHES by a tools change first' % ascii(job_id))
            if perms != SONAR_RETRY_PERMISSIONS:
                out.append('job %s: permissions must be exactly actions: write and pull-requests: read' % ascii(job_id))
        elif perms is None or perms in ({}, 'read-all'):
            pass
        elif not isinstance(perms, dict):
            out.append('job %s: permissions must be a mapping of read values' % ascii(job_id))
        else:
            for key, value in perms.items():
                if value == 'none' or (value == 'read' and key != 'id-token'):
                    continue
                out.append('job %s: permission %s: %s writes or is not a read value' % (ascii(job_id), ascii(key), ascii(value)))
        if isinstance(job, dict):
            out.extend(_sonar_job_problems(job_id, job))
    return out


def _sonar_job_problems(job_id, job):
    """The environment, the secret and the retry job's commands: each held by one job only. The same rules as scope_problems hold for every
    job of the consumer, except the one place where `scan` has them: keys `environment` and `secrets` at any depth (compared after NFKC and
    case folding), expressions of any scalar and the bare expression of an `if:` at any depth that name the secrets or environment context."""
    out = []
    env_job, env_name = SONAR_ENVIRONMENT_JOB
    keys, bare_ifs = [], []
    stack = [(job, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict):
            for key, value in node.items():
                folded = _fold(key).strip() if isinstance(key, str) else ''
                keys.append((depth, key, folded))
                if folded == 'if' and isinstance(value, str):
                    bare_ifs.append(value)
                stack.append((value, depth + 1))
        elif isinstance(node, list):
            stack.extend((value, depth + 1) for value in node)
    is_env_job = job_id == env_job
    env_keys = sorted((depth, repr(key)) for depth, key, folded in keys if folded == 'environment')
    if env_keys != ([(0, repr('environment'))] if is_env_job else []) or (is_env_job and job.get('environment') != env_name):
        out.append('job %s: the environment %s belongs to the job %s alone, as the one key environment of the job' % (ascii(job_id), ascii(env_name), ascii(env_job)))
    bodies = []
    for text in _strings(job):
        for body in expression_bodies(text):
            names = _context_names(body)
            if 'secrets' in names:
                bodies.append(body.strip())
            if 'environment' in names:
                bodies.append('the environment context: ' + body.strip())
    for text in bare_ifs:
        names = _context_names(text)
        if 'secrets' in names or 'environment' in names:
            bodies.append('a bare if: ' + text.strip())
    wanted = [SONAR_SCOPE_BODY] if is_env_job else []
    if sorted(bodies) != wanted or any(folded == 'secrets' for _depth, _key, folded in keys):
        out.append('job %s: the secrets context belongs to the job %s alone, once, as %s (no secrets key at any depth, no bare if, no environment context)'
                   % (ascii(job_id), ascii(env_job), ascii(SONAR_SCOPE_BODY)))
    if job_id == SONAR_RETRY_JOB:
        out.extend(_sonar_retry_problems(job_id, job))
    return out


def _sonar_retry_problems(job_id, job):
    out = []
    steps = job.get('steps')
    if not isinstance(steps, list) or not steps or any(not isinstance(s, dict) or 'run' not in s or 'uses' in s or not isinstance(s['run'], str) for s in steps):
        return ['job %s: every step is a run step (no checkout and no action)' % ascii(job_id)]
    text = '\n'.join(s['run'] for s in steps)
    commands = re.findall(r'(?<![A-Za-z0-9_./-])gh[ \t]+([a-z-]+)[ \t]*([a-z-]*)', text)
    if sorted(commands) != [('api', ''), ('workflow', 'run')]:
        out.append('job %s: the only commands of gh are one read of the pull request and one dispatch of the consumer' % ascii(job_id))
    dispatch = re.findall(r'gh[ \t]+workflow[ \t]+run[ \t]+sonar-analysis\.yml[ \t]+--repo[ \t]+"\$GITHUB_REPOSITORY"[ \t]+--ref[ \t]+main(?=[ \t\\\n]|\Z)', text)
    if len(dispatch) != 1 or re.search(r'--ref(?![ \t]+main(?=[ \t\\\n]|\Z))', text):
        out.append('job %s: the consumer is dispatched once, on main (--ref main), and nowhere else' % ascii(job_id))
    read = re.search(r'gh[ \t]+api[ \t][^\n]*', text)
    if read is None or re.search(r'(?:^|[ \t])(?:-X|--method|-f|-F|--field|--raw-field|--input)(?![A-Za-z-])', read.group(0)):
        out.append('job %s: the gh api call only reads' % ascii(job_id))
    for word in ('curl', 'wget', 'git ', 'eval', 'source', 'bash -c', 'sh -c'):
        if re.search(r'(?<![A-Za-z0-9_-])' + re.escape(word), text):
            out.append('job %s: %s is not part of the retry job' % (ascii(job_id), ascii(word.strip())))
    return out


R_WF_SONAR_SCOPE = rule('WF-SECRETS', 'a workflow other than sonar-analysis.yml has an environment key, a secrets key, or an expression that names the secrets or '
                                  'environment context (the Sonar environment and token belong to sonar-analysis.yml alone)')
CONTEXT_RE = re.compile(r'(?<![A-Za-z0-9_])(secrets|environment)(?![A-Za-z0-9_])')


def expression_spans(text):
    """[(start, end, terminated)] of every `${{ ... }}` of `text`, in one forward pass: each character is read at most once, so the time is
    linear in the text whatever it holds (a lazy pattern from the opener to the first closer rescans to the end of the text from every opener that has no end).
    `start` is the index of `${{` and `end` the index after `}}` (the end of the text when there is none). Inside the expression a single
    quote opens a string literal, in which `''` is an escaped quote and `}}` does not end anything; this is GitHub's grammar for string
    literals. An expression that never ends takes the rest of the text, and so does a string that never closes: the ambiguous case is
    judged as expression (fail closed)."""
    spans = []
    position = text.find('${{')
    while position >= 0:
        cursor = position + 3
        end, terminated = len(text), False
        close = text.find('}}', cursor)
        while True:
            if close >= 0 and close < cursor:              # a string ran past it: look again, from here (each `}}` is looked for once)
                close = text.find('}}', cursor)
            quote = text.find("'", cursor, close if close >= 0 else len(text))
            if quote < 0:
                if close >= 0:
                    end, terminated = close + 2, True
                break
            cursor = quote + 1                     # inside a string literal: find its end, skipping `''`
            while True:
                close_quote = text.find("'", cursor)
                if close_quote < 0:
                    cursor = len(text)
                    break
                if text.startswith("''", close_quote):
                    cursor = close_quote + 2
                    continue
                cursor = close_quote + 1
                break
            if cursor >= len(text):
                break
        spans.append((position, end, terminated))
        position = text.find('${{', end) if terminated else -1
    return spans


def mask_expressions(text, mask='X'):
    """`text` with every `${{ ... }}` (see expression_spans) replaced by `mask`."""
    out, last = [], 0
    for start, end, _terminated in expression_spans(text):
        out.append(text[last:start])
        out.append(mask)
        last = end
    out.append(text[last:])
    return ''.join(out)


def expression_bodies(text):
    """The text between `${{` and `}}` of every expression of `text` (to the end of the text for one that never ends)."""
    return [text[start + 3:end - 2 if terminated else end] for start, end, terminated in expression_spans(text)]


def _context_names(expression):
    return sorted(set(CONTEXT_RE.findall(_fold(expression))))


def scope_problems(doc, text):
    """Why a workflow other than sonar-analysis.yml reaches an environment or a secret: a key `environment` or `secrets` at any depth (compared
    after NFKC and case folding), an expression `${{ ... }}` in any scalar that names the secrets or environment context, a bare expression
    of an `if:` that does (also a folded multi-line one), and the `${{ }}` expressions of the raw text (comments included: fail closed). `vars` is not judged: a repository variable
    is not a secret, and an environment's variables reach only a job that names that environment."""
    problems = set()
    stack = [doc]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for field, value in node.items():
                folded = _fold(field).strip()
                if folded in ('environment', 'secrets'):
                    problems.add('the key %s' % ascii(field))
                if folded == 'if' and isinstance(value, str):
                    problems.update('an if expression names %s' % n for n in _context_names(value))
                stack.append(value)
        elif isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, str):
            for body in expression_bodies(node):
                problems.update('an expression names %s' % n for n in _context_names(body))
    for body in expression_bodies(text):
        problems.update('an expression in the file text names %s' % n for n in _context_names(body))
    return sorted(problems)


def _on_triggers(doc):
    """The trigger names of every key of the workflow that folds to `on` (case and Unicode compatibility), each folded the same way."""
    out = []
    for key, value in doc.items():
        if _fold(key).strip() == 'on':
            out.extend(_fold(t).strip() for t in _triggers(value))
    return out


# Job-level permissions of every editable workflow are `read` or `none`, except the (workflow, job, permission) triples listed here. main's
# workflows have exactly one write: the CodeQL job uploads its results (checked against main on 2026-12-01). The pull request that adds a
# write adds it here first, in a tools change.
JOB_WRITE_ALLOWED = (('.github/workflows/ci-baselines.yml', 'codeql', 'security-events'), (SONAR_ANALYSIS_PATH, SONAR_RETRY_JOB, 'actions'))


def _job_permission_problems(path, job_id, perms):
    """Why the job-level `permissions` of a job is not read or none, other than the listed writes."""
    problems = list(_permission_problems(perms))
    if isinstance(perms, dict):
        for key, value in perms.items():
            if value in ('read', 'none') and not (key == 'id-token' and value == 'read'):
                continue
            if value == 'write' and (path, job_id, key) in JOB_WRITE_ALLOWED:
                continue
            problems.append('permission %s: %s is not read or none (a job-level write is allowed only for a listed workflow, job and permission)'
                            % (ascii(key), ascii(value)))
    return problems


def _triggers(on):
    if isinstance(on, str):
        return [on]
    if isinstance(on, list):
        return [str(t) for t in on]
    if isinstance(on, dict):
        return [str(t) for t in on]
    return []


def _check_trusted_unchanged(head, entry, rep, templates):
    """Head's dashboard-trusted.yml is the one workflow that may use pull_request_target, so it is never skipped: its
    trigger must be exactly that, and its text must equal an accepted template of base (the file is changed by a tools
    PR that changes the template first)."""
    text = head.read(entry, MAX_BLOB).decode('utf-8', 'replace')
    try:
        doc = parse_yaml(text)
    except YamlError:
        rep.fail(R_WF_SPOOF, entry.path, 'the trusted workflow cannot be read by the restricted YAML reader')
        return
    if not isinstance(doc, dict) or doc.get('on') != {'pull_request_target': {'branches': ['main'], 'types': PR_TYPES}}:
        rep.fail(R_WF_SPOOF, entry.path, 'the trusted workflow must trigger on exactly pull_request_target (main, the four types)')
    if templates is not None and templates.current is not None and mask_workflow(text)[0] not in templates.accepted():
        rep.fail(R_WF_SPOOF, entry.path, 'head changed the trusted workflow: it must equal the base template exactly')


R_SA_PIN = rule('SA-PIN', 'sonar-analysis.yml differs from the accepted pinned copy (current or next) of main, byte for byte, or is not a regular file, '
                          'or was deleted or renamed')

# The consumer holds the Sonar token, so its file is pinned the way dashboard-trusted.yml is: byte for byte (action SHAs included, so
# unpinning or changing an action is red), against main's committed copy and an optional next copy. Both are read from the repository of
# this script, which both the required and the advisory job run from base, so the two jobs give the same verdict. A change to the file is
# two pull requests: the tools change that adds the new copy as `.next` (reviewed as plain text, and shape-judged below), then the workflow
# change that equals it. The pinned files are a table, so another workflow can be pinned by one more line and one more copy.
SONAR_ANALYSIS_TEMPLATE_PATH = 'tools/dashboard/sonar-analysis.yml.template'
PINNED_WORKFLOWS = ((SONAR_ANALYSIS_PATH, SONAR_ANALYSIS_TEMPLATE_PATH),)


def check_pinned_files(head, rep, templates_of=None):
    """Every file of PINNED_WORKFLOWS that is in head is a regular file (mode 100644) equal to an accepted copy of base, whatever its
    spelling of mode or type; head's own copies that differ from base's are shape-judged (sonar_analysis_problems) so that a pin
    change cannot admit a consumer outside the one shape. A file that main has and head lacks is judged by plan (pinned_files_kept)."""
    for path, template_path in PINNED_WORKFLOWS:
        templates = templates_of(path) if templates_of else load_templates(None, None, template_path)
        accepted = [t.encode('utf-8') for t in templates.accepted()]
        entry = head.get(path)
        if entry is not None:
            if entry.mode != '100644':
                rep.fail(R_SA_PIN, path, 'the pinned workflow must be a regular file (mode 100644), not mode %s' % ascii(entry.mode))
            elif not accepted:
                rep.fail(R_SA_PIN, path, 'main holds no pinned copy of this workflow, so no version of it is accepted')
            elif head.read(entry, MAX_BLOB) not in accepted:
                rep.fail(R_SA_PIN, path, 'differs from the pinned copies of main (current and next), byte for byte: change the pin in a tools '
                         'pull request first, then the workflow in a later one')
        for tpath, base_text in ((template_path, templates.current), (template_path + '.next', templates.next)):
            he = head.get(tpath)
            if he is not None and he.mode != '100644':
                rep.fail(R_SA_PIN, tpath, 'the pinned copy must be a regular file (mode 100644), not mode %s: the gate refuses it' % ascii(he.mode))
                continue
            if he is None:
                if tpath == template_path and base_text is not None and head.get(path) is not None:
                    # the current copy is what main compares the workflow with; deleting it while the workflow stays would leave every later pull request red
                    # (the next copy may be removed: that is the promotion of `.next`)
                    rep.fail(R_SA_PIN, tpath, 'the current pinned copy is in main and missing from head (deleted or renamed)')
                continue
            raw = head.read(he, MAX_BLOB)
            problem = chars_problem(raw)
            if problem is not None:
                rep.fail(R_SA_PIN, tpath, 'the pinned copy %s (the workflow it becomes is held to printable ASCII and LF)' % problem)
                continue
            htext = raw.decode('utf-8', 'replace')
            if htext == base_text:
                continue
            try:
                doc = parse_yaml(htext)
            except YamlError:
                rep.fail(R_SA_PIN, tpath, 'the new pinned copy cannot be read by the restricted YAML reader')
                continue
            for problem in (sonar_analysis_problems(doc) if isinstance(doc, dict) else ['the new pinned copy is not a mapping']):
                rep.fail(R_SA_PIN, tpath, 'the new pinned copy: ' + problem)


R_SA_CHANGED = rule('SA-CHANGED', 'a pull request changes the Sonar consumer workflow, or a copy that decides which version of it main accepts '
                                  '(advisory: reported by the non-required toolchain-changed job only; the list of what it names is not a list of everything '
                                  'that runs with the Sonar token)')


def pinned_changes(base, head):
    """(path, what, kind, meaning) for each of three files that differ between base and head: the consumer workflow (kind `workflow`) and its current
    and next pinned copies (kind `copy`). Decided by object id and mode only, never by reading. It names these three files and no others."""
    out = []
    for path, template_path in PINNED_WORKFLOWS:
        for where, label in ((template_path, 'the pinned copy'), (template_path + '.next', 'the next pinned copy'), (path, 'the workflow')):
            if not changed_files(base, head, exact=(where,)):
                continue
            b, h = base.get(where), head.get(where)
            how = 'added' if b is None else 'removed' if h is None else 'mode changed' if base.blob_id(where) == head.blob_id(where) else 'changed'
            kind = 'workflow' if where == path else 'copy'
            out.append((where, '%s %s' % (label, how), kind, _pinned_meaning(kind, how, b, h)))
    out.extend(_pinned_code_changes(base, head))
    return out


def _pinned_code_changes(base, head):
    """The pinned code files (main's SONAR_CODE_PINS) that differ between base and head, and the paths whose accepted versions differ
    between main's table and the table in head's gate.py (read as data)."""
    out = []
    for path in sorted(SONAR_CODE_PINS):
        if not changed_files(base, head, exact=(path,)):
            continue
        b, h = base.get(path), head.get(path)
        how = 'added' if b is None else 'removed' if h is None else 'mode changed' if base.blob_id(path) == head.blob_id(path) else 'changed'
        if how == 'mode changed':
            meaning = ('its mode changed from %s to %s and its content did not; the required check (SA-CODE) accepts it only if main\'s table lists '
                       'this mode' % (ascii(b.mode), ascii(h.mode)))
        else:
            meaning = ('the code that the Sonar consumer workflow runs from main\'s checkout changes after merge; the required check (SA-CODE) '
                       'accepts it only if main\'s table already lists this version')
        out.append((path, 'the pinned code file %s' % how, 'code', meaning))
    entry = head.get('tools/dashboard/gate.py')
    if entry is None or base.blob_id('tools/dashboard/gate.py') == head.blob_id('tools/dashboard/gate.py'):
        return out                       # no gate.py in head, or the same file as base: the table cannot differ from main's
    table = read_pin_table(head.read(entry, MAX_BLOB)) if entry.is_blob() else None
    retry = _retry_hash_changes(head.read(entry, MAX_BLOB)) if entry.is_blob() else []
    if table is None:
        out.append(('tools/dashboard/gate.py', 'the pin table', 'table', 'the table of pinned Sonar code files cannot be read from head\'s gate.py as one '
                                                                         'dict literal, so which versions main will accept cannot be compared'))
        return out + retry
    for path in sorted(set(SONAR_CODE_PINS) | set(table)):
        mine, theirs = SONAR_CODE_PINS.get(path), table.get(path)
        norm = lambda pin: None if pin is None else tuple(None if v is None else tuple(v) for v in pin)      # noqa: E731
        if norm(mine) != norm(theirs):
            what = 'the pin table: the pinned code file %s' % ('added to the table' if mine is None else 'removed from the table' if theirs is None
                                                                else 'has other accepted versions')
            out.append((path, what, 'table', 'the versions of this file that main\'s gate will accept change'))
    listing = read_pin_table(head.read(entry, MAX_BLOB), 'SONAR_CI_LISTING')
    if listing is None:
        out.append(('tools/dashboard/gate.py', 'the admitted listing of tools/ci', 'table', 'the table of paths that main\'s gate admits under tools/ci/ cannot be '
                                                                                            'read from head\'s gate.py as one dict literal, so which paths main will admit cannot be compared'))
        return out + retry
    for path in sorted(set(SONAR_CI_LISTING) | set(listing)):
        mine, theirs = SONAR_CI_LISTING.get(path), listing.get(path)
        norm = lambda pin: None if pin is None else tuple(pin)      # noqa: E731
        if norm(mine) != norm(theirs):
            what = 'the admitted listing of tools/ci: the path %s' % ('added to the listing' if mine is None else 'removed from the listing' if theirs is None
                                                                      else 'has another admitted type')
            out.append(('tools/ci/' + path, what, 'table', 'the paths that main\'s gate admits under tools/ci/ change'))
    return out + retry


def _pinned_meaning(kind, how, b, h):
    """What the change means, from what the gate knows: a pinned file is read only as a regular file of mode 100644 (SA-PIN refuses any
    other mode or type in head), and a change of mode alone leaves the content, and so the accepted versions, as they were."""
    if h is not None and h.mode != '100644':
        return ('its mode is %s: the gate refuses a pinned %s that is not a regular file of mode 100644 (SA-PIN)'
                % (ascii(h.mode), 'workflow' if kind == 'workflow' else 'copy'))
    if how == 'mode changed':
        return ('its mode changed from %s to %s and its content did not: %s'
                % (ascii(b.mode), ascii(h.mode), 'the workflow is the same text' if kind == 'workflow'
                   else 'the versions of the Sonar consumer workflow that main\'s gate will accept do not change'))
    if kind == 'workflow':
        return 'the Sonar consumer workflow changes after merge'
    return 'the versions of the Sonar consumer workflow that main\'s gate will accept change'


def pinned_files_kept(base, head, rep):
    """A pinned workflow that base has must be in head (a deletion or a rename is red; the old path is gone)."""
    for path, _template in PINNED_WORKFLOWS:
        if base.get(path) is not None and head.get(path) is None:
            rep.fail(R_SA_PIN, path, 'the pinned workflow is in base and missing from head (deleted or renamed)')


# ---------------------------------------------------------------------------------------
# The repository code that sonar-analysis.yml runs with the Sonar token (operator decision on N27, "Pin the code too")
# ---------------------------------------------------------------------------------------

R_SA_CODE = rule('SA-CODE', 'a file under tools/ci/ that sonar-analysis.yml\'s code runs differs from the versions main accepts (a table of sha256 and mode in '
                            'gate.py), is missing, or is reached by that code (an import, a string literal naming a tools/ci file, a MODULES stem) without being in the table')

SONAR_CODE_ENTRY = 'tools/ci/sonar_ci.py'
# path -> (current, next); each is (sha256 of the content, git mode) or None. The set of paths is the closure of SONAR_CODE_ENTRY computed by
# sonar_code_closure (under tools/ci/ only: imports at any depth, files named by a string literal, the stems of a module-level MODULES tuple;
# a file it names elsewhere in the repository is not followed or pinned here, see below). A change to a pinned
# file is two pull requests: a tools change that adds the new (sha256, mode) as `next` here, then the change to the file; a later tools change
# promotes `next` to `current`. `gate.py sonar-pins --dir DIR` prints this table for a tree (see tests/test_gate_sonar_pins_print.py).
SONAR_CODE_PINS = {
    'tools/ci/core_coverage.py': (('fe62bf9902e16e2861e04246e8550ab9269da624c86dfa3dc46bcc988b75e5f7', '100644'), None),
    'tools/ci/sonar-project.properties': (('06ce77cb00495117aa8bc33f7cabb957f54f09dc5b2abe4933d2c79eb12ce3ae', '100644'), None),
    'tools/ci/sonar_checkout.py': (('c3bddf5dfaebbe95384d879bcd52bd10085ce1a0e6305a99ed8d083a1ab3480b', '100644'), None),
    'tools/ci/sonar_ci.py': (('4e990037b913e1760f23d00cd98c2053ef529b13657c179692dfecd5cb17e0ab', '100644'), None),
    'tools/ci/sonar_cloud.py': (('d4131a8f98df7928f6f1659f5ac62932d1ddf76e536a2ec9fbe8df1e2643c753', '100644'), None),
    'tools/ci/sonar_coverage.py': (('4d1fea1613a38ad37babb5b01c5161072d2d460aa44d5908bd7ebe2be3d07c44', '100644'), None),
    'tools/ci/sonar_exec.py': (('1e5c9bb017aeb8b6aa90ad2edb363c896ae93ebd79ac0ee9cde1837d411d0561', '100644'), None),
    'tools/ci/sonar_http.py': (('18b04a1f68fba0f9e8923b6240c33b9aaeb923457242c904cfd4660a62bbce49', '100644'), None),
    'tools/ci/sonar_publish.py': (('e1f233d1757701ce76c4e71d7e66ad21d4397b70f7e848e0747c36afc53ed436', '100644'), None),
    'tools/ci/sonar_sandbox.py': (('eef43961de18043126bd683c544b5d0439688324de77861ca3105d0d8117620e', '100644'), None),
    'tools/ci/sonar_state.py': (('33f8758f5de81dad12e96b6886c79e15d905d5b779c4680e18dc7095a3e6e418', '100644'), None),
}
# String literals of the closure that name a repository file outside tools/ci/ are neither followed nor pinned by this table: the two Sonar
# workflows (the consumer by SA-PIN, the producer by nothing), .sonarcloud.properties (agent-config) and the two measured root cores. A staleness
# test (tests/test_gate_round21.py, EXPECTED_OTHER) decides each one; a new one fails it until it is decided there.

R_SA_LISTING = rule('SA-LISTING', 'a path under tools/ci/ that main\'s admitted listing does not have (or has with another type), or a path there named like a '
                                  'module that the pinned code imports or like a pinned file, other than that pinned file itself')
# The whole recursive listing of tools/ci/, because the code that the consumer runs lives there: every path under it that may
# exist, as {path relative to tools/ci/: (current, next)}, each `file`, `symlink` or `gitlink` (an executable bit is not a type) or None. A path
# that is not here, or has another type, is SA-LISTING; a path named like a standard-library module, like a module the pinned code imports or
# like a pinned file in any form (a package directory, an extension module, anything under __pycache__) is SA-LISTING even if it is listed (the
# pinned files themselves are exempt from the name rule, not from the listing). Adding
# a path is two pull requests (a tools change that lists it as `next`, then the file); removing one is not red (it adds nothing) but its row
# must go in the same change. Regenerate with `gate.py sonar-pins --dir DIR`.
SONAR_CI_LISTING = {
    'core_coverage.py': ('file', None),
    'coverage_check.py': ('file', None),
    'mise.lock': ('file', None),
    'mise.toml': ('file', None),
    'run.py': ('file', None),
    'sonar-project.properties': ('file', None),
    'sonar_checkout.py': ('file', None),
    'sonar_ci.py': ('file', None),
    'sonar_cloud.py': ('file', None),
    'sonar_coverage.py': ('file', None),
    'sonar_exec.py': ('file', None),
    'sonar_http.py': ('file', None),
    'sonar_publish.py': ('file', None),
    'sonar_sandbox.py': ('file', None),
    'sonar_state.py': ('file', None),
    'supervisor.py': ('file', None),
    'toolchain.py': ('file', None),
}


def _sonar_files(tree):
    """The names of the files directly under tools/ci/ in `tree`."""
    return {e.path[len('tools/ci/'):] for e in tree.entries() if e.path.startswith('tools/ci/') and '/' not in e.path[len('tools/ci/'):]}


def _sonar_refs(source, files, exists):
    """(tools/ci file names, other repository paths) that one pinned .py names: imports at any depth, string literals that are a sibling's
    file name or `tools/ci/<name>`, the stems in a module-level MODULES tuple; a literal that is an existing file elsewhere is `other`."""
    stems = {n[:-3] for n in files if n.endswith('.py')}
    found, other = set(), set()
    module = ast.parse(source)
    for node in ast.walk(module):
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts = alias.name.split('.')
                if parts[0] in stems:
                    found.add(parts[0] + '.py')
                elif parts[:2] == ['tools', 'ci'] and len(parts) > 2 and parts[2] in stems:
                    found.add(parts[2] + '.py')
        elif isinstance(node, ast.ImportFrom):
            base = (node.module or '').split('.')
            if node.level >= 1 and not node.module:
                names = [a.name for a in node.names]
            elif node.level >= 1:
                names = [base[0]]
            elif base[:2] == ['tools', 'ci']:
                names = [base[2]] if len(base) > 2 else [a.name for a in node.names]
            elif base == ['tools']:
                names = []
            else:
                names = [base[0]]
            found.update(n + '.py' for n in names if n in stems)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            text = node.value
            if text in files:
                found.add(text)
            elif text.startswith('tools/ci/') and text[len('tools/ci/'):] in files:
                found.add(text[len('tools/ci/'):])
            elif '.' in text and 0 < len(text) < 200 and not re.search(r'[\s*?\[\]{}$]', text) and not text.startswith('/') and exists(text):
                other.add(text)
    for node in module.body:
        if (isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'MODULES' for t in node.targets)
                and isinstance(node.value, (ast.Tuple, ast.List)) and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in node.value.elts)):
            found.update(e.value + '.py' for e in node.value.elts if e.value in stems)
    return found, other


def sonar_code_closure(tree, entry=SONAR_CODE_ENTRY):
    """(paths, other, problems): the files of tools/ci that `entry` reaches by the rules of _sonar_refs, transitively; the other repository
    files its closure names by a string literal; and why a file could not be analysed. Reads head's own bytes, never imports anything."""
    files = _sonar_files(tree)
    seen, other, problems, queue = set(), set(), [], [entry]
    exists = lambda p: tree.get(p) is not None and tree.get(p).is_blob()          # noqa: E731
    while queue:
        path = queue.pop()
        if path in seen:
            continue
        e = tree.get(path)
        if e is None or not e.is_blob():
            if path == entry or e is not None:
                problems.append('%s is not a regular file' % ascii(path))
            continue
        seen.add(path)
        if not path.endswith('.py'):
            continue
        try:
            found, outside = _sonar_refs(tree.read(e, MAX_BLOB), files, exists)
        except (SyntaxError, ValueError, RecursionError) as exc:
            problems.append('%s cannot be parsed (%s)' % (ascii(path), type(exc).__name__))
            continue
        other.update(outside)
        queue.extend('tools/ci/' + name for name in sorted(found))
    return seen, other, problems


def sonar_code_table(tree, entry=SONAR_CODE_ENTRY):
    """{path: (sha256, mode)} of the closure of `entry` in `tree`, the current column of SONAR_CODE_PINS."""
    paths, _other, problems = sonar_code_closure(tree, entry)
    if problems:
        raise CannotCheck('; '.join(problems))
    return {p: (hashlib.sha256(tree.read(tree.get(p), MAX_BLOB)).hexdigest(), tree.get(p).mode) for p in sorted(paths)}


def format_sonar_pins(table):
    lines = ['SONAR_CODE_PINS = {']
    for path in sorted(table):
        lines.append('    %r: ((%r, %r), None),' % (path, table[path][0], table[path][1]))
    lines.append('}')
    return lines


def _listing_kind(entry):
    return {'100644': 'file', '100755': 'file', '120000': 'symlink', '160000': 'gitlink'}.get(entry.mode, 'other:' + entry.mode)


def sonar_ci_listing(tree):
    """{path relative to tools/ci/: kind} for every non-directory entry under tools/ci/, at any depth."""
    prefix = 'tools/ci/'
    return {e.path[len(prefix):]: _listing_kind(e) for e in tree.entries() if e.path.startswith(prefix)}


def retry_job_hash(job):
    """sha256 of the canonical JSON of a parsed job (sorted keys, no white space, ASCII): equal parsed jobs have equal hashes, and the hash
    prints as one plain line, which the text of a job (quotes, backslashes, line breaks) does not."""
    try:
        text = json.dumps(job, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
    except (TypeError, ValueError, RecursionError):
        return None
    return hashlib.sha256(text.encode('ascii')).hexdigest()


def format_retry_hashes(tree):
    """`SONAR_RETRY_JOB_HASHES = ('<sha256>', None)` for the retry job of the consumer workflow of `tree`."""
    entry = tree.get(SONAR_ANALYSIS_PATH)
    if entry is None or not entry.is_blob():
        raise CannotCheck('%s is not a regular file in the tree' % SONAR_ANALYSIS_PATH)
    job = parse_yaml(tree.read(entry, MAX_BLOB).decode('utf-8', 'replace'))['jobs'][SONAR_RETRY_JOB]
    return ["SONAR_RETRY_JOB_HASHES = (%r, None)" % retry_job_hash(job)]


def format_sonar_listing(listing):
    lines = ['SONAR_CI_LISTING = {']
    for path in sorted(listing):
        lines.append('    %r: (%r, None),' % (path, listing[path]))
    lines.append('}')
    return lines


def sonar_imported_names(tree, entry=SONAR_CODE_ENTRY):
    """The top-level names that the files of the closure of `entry` import (absolute imports, any depth)."""
    paths, _other, _problems = sonar_code_closure(tree, entry)
    names = set()
    for path in paths:
        if not path.endswith('.py'):
            continue
        try:
            module = ast.parse(tree.read(tree.get(path), MAX_BLOB))
        except (SyntaxError, ValueError, RecursionError):
            continue
        for node in ast.walk(module):
            if isinstance(node, ast.Import):
                names.update(a.name.split('.')[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names.add(node.module.split('.')[0])
    return names


def listing_name_problem(rel, reserved, pinned_files):
    """Why the path `rel` (relative to tools/ci/) is named like a module that the pinned code could be given, or None. `reserved` holds the
    standard-library names and the names the pinned code imports; `pinned_files` the pinned paths relative to tools/ci/."""
    parts = rel.split('/')
    if '__pycache__' in parts:
        return 'anything under __pycache__ is refused'
    top = parts[0]
    if len(parts) > 1:
        name = top
    elif top.endswith('.py'):
        name = top[:-3]
    else:
        name = top.split('.')[0]
    stems = {p[:-3] for p in pinned_files if p.endswith('.py') and '/' not in p}
    if rel in pinned_files:
        return None
    if name in reserved:
        return 'its name %s is a standard-library module or a module that the pinned code imports' % ascii(name)
    if name in stems:
        return 'its name %s is the name of a pinned module' % ascii(name)
    return None


def check_ci_listing(head, rep, listing=None, pins=None):
    """Every path under tools/ci/ in head is in main's admitted listing with an admitted type (current or next), and none is named like a
    module that the pinned code imports or like a pinned file. Judged from head's own listing and bytes; reads no file but the closure's."""
    listing = SONAR_CI_LISTING if listing is None else listing
    pins = SONAR_CODE_PINS if pins is None else pins
    reserved = set(sys.stdlib_module_names)
    if head.get(SONAR_CODE_ENTRY) is not None:
        reserved |= sonar_imported_names(head)
    pinned_files = {p[len('tools/ci/'):] for p in pins if p.startswith('tools/ci/') and _accepted(pins[p])}
    for rel, kind in sorted(sonar_ci_listing(head).items()):
        path = 'tools/ci/' + rel
        admitted = _accepted(listing.get(rel, (None, None)))
        if kind not in admitted:
            rep.fail(R_SA_LISTING, path, 'is %s under tools/ci/ and main\'s admitted listing does not have it with this type (current and next): '
                     'add it to the listing in a tools pull request first, then the file in a later one' % ('a ' + kind if not kind.startswith('other') else ascii(kind)))
        problem = listing_name_problem(rel, reserved, pinned_files)
        if problem:
            rep.fail(R_SA_LISTING, path, problem + '; no such path may exist under tools/ci/, listed or not')


def read_pin_table(source, name='SONAR_CODE_PINS'):
    """A module-level table (default SONAR_CODE_PINS) as data from the bytes of a gate.py (never imported); None when it is not one dict literal."""
    try:
        module = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return None
    found = [n for n in module.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets)]
    if len(found) != 1:
        return None
    try:
        value = ast.literal_eval(found[0].value)
    except (ValueError, SyntaxError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def read_retry_hashes(source):
    """SONAR_RETRY_JOB_HASHES from the bytes of a gate.py as data (never imported): a tuple of two items, each a sha256 string or None; None when it is not that."""
    try:
        module = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return None
    found = [n for n in module.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'SONAR_RETRY_JOB_HASHES' for t in n.targets)]
    if len(found) != 1:
        return None
    try:
        value = ast.literal_eval(found[0].value)
    except (ValueError, SyntaxError, RecursionError):
        return None
    if not isinstance(value, tuple) or len(value) != 2 or any(v is not None and not isinstance(v, str) for v in value):
        return None
    return value


def _retry_hash_changes(source):
    """The advisory line for SONAR_RETRY_JOB_HASHES in head's gate.py (`source`): what main's gate accepts of the retry job changes, or cannot be read."""
    try:
        ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return []                        # a gate.py that does not parse is named once, by the table line
    theirs = read_retry_hashes(source)
    if theirs is None:
        return [('tools/dashboard/gate.py', 'the retry job hashes', 'table', 'SONAR_RETRY_JOB_HASHES cannot be read from head\'s gate.py as a tuple of two '
                                                                             'hashes (or None), so which versions of the retry job main will accept cannot be compared')]
    if tuple(theirs) == tuple(SONAR_RETRY_JOB_HASHES):
        return []
    return [('tools/dashboard/gate.py', 'the retry job hashes: the accepted versions of the retry job differ from main\'s',
             'table', 'the versions of the retry job that main\'s gate will accept change')]


def _accepted(pin):
    return [v for v in pin if v is not None]


def check_pinned_code(head, rep, pins=None):
    """Every pinned file in head has (sha256, mode) equal to the current or next version of main's table (a symlink, a submodule, another
    mode and any other byte are red), and the closure of the entry in head (files under tools/ci/ only) reaches no file that the table does not pin. A file that base has
    and head lacks is judged by plan (pinned_code_kept)."""
    pins = SONAR_CODE_PINS if pins is None else pins
    for path in sorted(pins):
        accepted = _accepted(pins[path])
        entry = head.get(path)
        if entry is None or not accepted:
            continue
        if not entry.is_blob():
            rep.fail(R_SA_CODE, path, 'the pinned file must be a regular file, not mode %s' % ascii(entry.mode))
            continue
        version = (hashlib.sha256(head.read(entry, MAX_BLOB)).hexdigest(), entry.mode)
        if tuple(version) not in [tuple(a) for a in accepted]:
            rep.fail(R_SA_CODE, path, 'differs from the versions main accepts (current and next: sha256 and mode): change the table in gate.py in a '
                     'tools pull request first, then this file in a later one')
    if head.get(SONAR_CODE_ENTRY) is not None:
        paths, _other, problems = sonar_code_closure(head)
        for problem in problems:
            rep.fail(R_SA_CODE, SONAR_CODE_ENTRY, 'the code the consumer runs cannot be analysed: ' + problem)
        for path in sorted(paths):
            if not _accepted(pins.get(path, (None, None))):
                rep.fail(R_SA_CODE, path, 'is reached from %s (imported, or named by a string literal) and main\'s table does not pin it' % SONAR_CODE_ENTRY)


def pinned_code_kept(base, head, rep, pins=None):
    """A pinned file that base has must be in head (a deletion or a rename is red; the old path is gone)."""
    pins = SONAR_CODE_PINS if pins is None else pins
    for path in sorted(pins):
        if _accepted(pins[path]) and base.get(path) is not None and head.get(path) is None:
            rep.fail(R_SA_CODE, path, 'the pinned file is in base and missing from head (deleted or renamed)')


def check_name_spoofing(head, rep, trusted_templates=None, sonar_templates=None):
    """Defence in depth, judged from base over head: in every workflow other than dashboard-trusted.yml no name can
    report, contain or fold to a control's check name, names are literals, no reusable-workflow caller outside the
    closed list, and no permission that can post a status or a check. A ruleset "required workflow" would bind the control to
    one file, but it is not offered for a user-owned repository (checked 2026-11-30), so the trusted job is matched by its
    check name and this function is defence in depth: it narrows who can report that name.

    Every blob under `.github/` other than the two dashboard workflows is held to printable ASCII plus LF first (WF-OTHER-CHARS), before
    any text of it is read: another workflow, the bot configuration files `.github/dependabot.yml` and `.github/renovate.json`
    (read by bots that hold write access), the issue form, CODEOWNERS and anything under `.github/actions/`. This reader splits lines
    at LF only, and a YAML or JSON5 parser that also breaks at NEL, LS or PS (or CR) can see a trigger, a permission or a key in what
    this reader takes for a comment. A workflow that fails is not parsed at all. The two dashboard files have their own rules
    (WF-CHARS, WT-CHARS) in check_workflow_pin and check_trusted_workflow.

    What is NOT covered, exactly: a composite action (`action.yml`) outside `.github/` (an action can live at any path and be used as
    `uses: ./path`), CODEOWNERS outside `.github/`, and every other file of the tree. A composite action under `.github/actions/` is
    also refused by path (`agent-config`, AC-DOT-ENTRY). An action elsewhere runs only when a workflow says `uses: ./...`; the
    workflows that a PR may edit (pr.yml and ci-baselines.yml; agent-config refuses any other name) already run head code with a read-only
    token, so a hidden step adds nothing there; the two sonar workflows are held to the closed list of agent-config and to this function (the analysis file to its one shape); and
    dashboard-trusted.yml is held to its template, which uses no local action."""
    check_pinned_files(head, rep, None if sonar_templates is None else (lambda path: sonar_templates))
    check_pinned_code(head, rep)
    check_ci_listing(head, rep)
    refused = set()
    for e in head.entries():
        if e.is_blob() and e.path.startswith(GITHUB_DIR + '/') and e.path not in (WORKFLOW_PATH, TRUSTED_PATH):
            message = chars_problem(head.read(e, MAX_BLOB))
            if message is not None:
                rep.fail(R_WF_OTHER_CHARS, e.path, message)
                refused.add(e.path)
    for e in head.entries():
        if not e.is_blob() or e.path in refused or not re.fullmatch(r'\.github/workflows/[^/]+\.ya?ml', e.path, re.IGNORECASE):
            continue
        if e.path == TRUSTED_PATH:
            _check_trusted_unchanged(head, e, rep, trusted_templates)
            continue
        owner = e.path == WORKFLOW_PATH
        raw = head.read(e, MAX_BLOB)
        text = raw.decode('utf-8', 'replace')
        folded = _fold(text)
        for part in CONTROL_NAME_PARTS if not owner else ():
            if part in folded:
                rep.fail(R_WF_SPOOF, e.path, 'the file text holds %s' % ascii(part))
        try:
            doc = parse_yaml(text)
        except YamlError:
            rep.fail(R_WF_SPOOF, e.path, 'the workflow cannot be read by the restricted YAML reader, so its names cannot be checked')
            continue
        if not isinstance(doc, dict):
            continue
        for problem in _permission_problems(doc.get('permissions')):
            rep.fail(R_WF_SPOOF, e.path, 'top-level ' + problem)
        if 'permissions' not in doc or doc.get('permissions') not in ({}, 'read-all') and not (
                isinstance(doc.get('permissions'), dict) and all(v in ('read', 'none') for v in doc['permissions'].values())):
            rep.fail(R_WF_SPOOF, e.path, 'a top-level permissions key with {} or read-only values is required')
        sonar_shape = e.path == SONAR_ANALYSIS_PATH       # this file is held to its one shape whatever its trigger
        if sonar_shape:
            for problem in sonar_analysis_problems(doc):
                rep.fail(R_WF_SPOOF, e.path, problem)
        if e.path != SONAR_ANALYSIS_PATH:
            for problem in scope_problems(doc, text):
                rep.fail(R_WF_SONAR_SCOPE, e.path, problem)
        for trigger in _on_triggers(doc):
            if trigger == 'workflow_run' and sonar_shape and doc.get('on') == SONAR_ANALYSIS_ON:
                continue
            if trigger in ('pull_request_target', 'workflow_run'):
                rep.fail(R_WF_SPOOF, e.path, 'the trigger %s is reserved for the trusted workflow' % ascii(trigger))
        wname = doc.get('name')
        if wname is not None and (not isinstance(wname, str) or '${{' in wname):
            rep.fail(R_WF_SPOOF, e.path, 'the workflow name must be a literal')
        if isinstance(wname, str) and e.path != SONAR_COVERAGE_PATH and _squash(wname) == _squash(SONAR_COVERAGE_NAME):
            rep.fail(R_WF_SPOOF, e.path, 'the workflow name %s is reserved for sonar-coverage.yml, the one workflow sonar-analysis.yml listens for' % ascii(wname))
        if e.path == SONAR_COVERAGE_PATH and wname != SONAR_COVERAGE_NAME:
            rep.fail(R_WF_SPOOF, e.path, 'the workflow name must be exactly %s' % ascii(SONAR_COVERAGE_NAME))
        jobs = doc.get('jobs') if isinstance(doc.get('jobs'), dict) else {}
        for job_id, job in jobs.items():
            if not isinstance(job, dict):
                continue
            jname = job.get('name', job_id)
            allowed = ALLOWED_DYNAMIC_JOB_NAMES.get((e.path, job_id))
            if not isinstance(jname, str) or ('${{' in jname and jname != allowed):
                rep.fail(R_WF_SPOOF, e.path, 'the name of job %s must be a literal' % ascii(job_id))
            reported = {_fold(jname), _fold(job_id)}
            if isinstance(wname, str):
                reported.add(_fold('%s / %s' % (wname, jname)))
            if any(_fold(n) in reported for n in (TRUSTED_CHECK_NAME,) + (() if owner else (DASHBOARD_CHECK_NAME,))):
                rep.fail(R_WF_SPOOF, e.path, 'job %s reports a required-check name' % ascii(job_id))
            if 'uses' in job and (e.path, job_id, job['uses']) not in ALLOWED_JOB_USES:
                rep.fail(R_WF_SPOOF, e.path, 'job %s calls a reusable workflow' % ascii(job_id))
            for problem in _job_permission_problems(e.path, job_id, job.get('permissions')):
                rep.fail(R_WF_SPOOF, e.path, 'job %s: %s' % (ascii(job_id), problem))
            if isinstance(job.get('strategy'), dict) and 'matrix' in job['strategy'] and 'name' not in job:
                rep.fail(R_WF_SPOOF, e.path, 'job %s is a matrix job without an explicit name' % ascii(job_id))


# ---------------------------------------------------------------------------------------
# lock-review: main's lock_review.py, offline, over head's files read as data
# ---------------------------------------------------------------------------------------

R_LR_BLOCK = rule('LR-BLOCK', 'main lock_review.py blocked the head lock, stamp, package.json or policy (offline S rules)')
R_LR_INPUT = rule('LR-INPUT', 'a file the offline lock review needs is missing in head')
R_LR_WIDEN = rule('LR-POLICY-WIDEN', "head's review policy adds or changes licences, registry keys or exceptions in a PR that also changes the lock, stamp or package.json")

POLICY_PATH = 'tools/dashboard/review-policy.json'
LOCK_REVIEW_FILES = (('package-lock.json', APP_LOCK, 'lock'), ('package-lock.review.json', STAMP, 'stamp'), ('package.json', APP_PKG, 'package-json'))


def policy_widening(base_obj, head_obj):
    """What head's policy has that base's has not, as (kind, message): kind `licence` for a blanket licence addition,
    `key` for a registry key (new or changed), `exception` for an exception record (new or changed; a per-(name, version)
    licence record is an exception). Narrowing is not widening."""
    out = []
    if not isinstance(base_obj, dict) or not isinstance(head_obj, dict):
        return out
    base_lic, head_lic = base_obj.get('licences'), head_obj.get('licences')
    if isinstance(head_lic, list):
        extra = sorted(set(map(str, head_lic)) - set(map(str, base_lic if isinstance(base_lic, list) else [])))
        if extra:
            out.append(('licence', 'licences added: ' + ', '.join(ascii(x) for x in extra[:5])))
    base_keys = [json.dumps(k, sort_keys=True) for k in (base_obj.get('registry_keys') or []) if isinstance(k, (dict, str))]
    for k in head_obj.get('registry_keys') or []:
        if json.dumps(k, sort_keys=True) not in base_keys:
            out.append(('key', 'a registry key is new or changed'))
            break
    base_ex = {json.dumps(r, sort_keys=True) for r in (base_obj.get('exceptions') or [])}
    if any(json.dumps(r, sort_keys=True) not in base_ex for r in (head_obj.get('exceptions') or [])):
        out.append(('exception', 'an exception record is new or changed'))
    return out


def policy_inputs(base, head):
    """(base policy object or None, head policy object or None), strict JSON from the git objects."""
    objs = []
    for tree in (base, head):
        entry = tree.get(POLICY_PATH)
        if entry is None or not entry.is_blob():
            objs.append(None)
            continue
        try:
            objs.append(strict_json(tree.read(entry, MAX_BLOB), MAX_BLOB))
        except (ValueError, UnicodeDecodeError, RecursionError):
            objs.append(False)
    return objs[0], objs[1]


R_PC_WIDEN = rule('PC-WIDEN', "head's review policy widens in some form (licence, registry key or exception) compared with base's")


def policy_changed(base, head, rep):
    """The non-required `policy-changed` job: a fixed FAIL line when the policy widens in any form, so a widening
    is visibly red without blocking the merge."""
    base_obj, head_obj = policy_inputs(base, head)
    if base_obj is None or head_obj is None:
        return
    if base_obj is False or head_obj is False:
        rep.fail(R_PC_WIDEN, POLICY_PATH, 'a review policy is not strict JSON')
        return
    for kind, message in policy_widening(base_obj, head_obj):
        rep.fail(R_PC_WIDEN, POLICY_PATH, 'policy widened (%s): a person reads the policy diff before this merges' % kind)


def run_lock_review(base, head, rep, today, script=None):
    """The offline structural (S rule) judgment of head's lock, stamp, package.json and policy by main's
    lock_review.py. Head's objects are copied out as data files into a private scratch directory; nothing of
    head is executed, no network is opened, npm is not run, and head's copy of the reviewer is never used."""
    script = script or REPO_ROOT / 'tools' / 'dashboard' / 'lock_review.py'
    if not os.path.isfile(script):
        raise CannotCheck('lock_review.py is not present in this checkout')
    scratch = tempfile.mkdtemp(prefix='gate-lock-review-')
    try:
        def put(tree, path, where, name):
            entry = tree.get(path)
            if entry is None:
                return None
            if not entry.is_blob():
                rep.fail(R_LR_INPUT, path, 'a symbolic link, gitlink or other non-file entry is not a review input')
                return None
            target = os.path.join(scratch, where, name)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                os.write(fd, tree.read(entry, MAX_BLOB))
            finally:
                os.close(fd)
            return target
        policy = put(head, POLICY_PATH, 'head', 'review-policy.json')
        if policy is None:
            if head.get(POLICY_PATH) is None:
                rep.fail(R_LR_INPUT, POLICY_PATH, 'missing in head')
            return
        base_policy = put(base, POLICY_PATH, 'base', 'review-policy.json')
        argv = ['/usr/bin/python3', '-I', '-B', str(script), '--offline', '--ci', '--today', today, '--policy', policy]
        if base_policy is not None:
            argv += ['--base-policy', base_policy]
        unchanged = True
        for name, path, option in LOCK_REVIEW_FILES:
            head_file, base_file = put(head, path, 'head', name), put(base, path, 'base', name)
            argv += ['--' + option, head_file or 'none', '--base-' + option, base_file or 'none']
            if base.blob_id(path) != head.blob_id(path):
                unchanged = False
        if base_policy is not None:
            try:
                with open(base_policy, 'rb') as base_fh, open(policy, 'rb') as head_fh:
                    widening = policy_widening(strict_json(base_fh.read(), MAX_BLOB), strict_json(head_fh.read(), MAX_BLOB))
            except (ValueError, UnicodeDecodeError, OSError):
                widening = [('exception', 'a policy is not strict JSON')]
                unchanged = False
            kinds = {k for k, _ in widening}
            if not widening:
                pass
            elif 'licence' in kinds or not unchanged:
                for kind, message in widening:
                    if kind == 'licence' or not unchanged:
                        rep.fail(R_LR_WIDEN, POLICY_PATH, message + (' (a blanket licence addition fails in every PR; use a per-package exception record)'
                                                                   if kind == 'licence' else ' in a PR that also changes the lock, stamp or package.json'))
            if unchanged and any(k != 'licence' for k in kinds):
                rep.notice('policy-only change: %d widening(s) (%s): the reviewed route of Appendix A; nothing in it is used by itself, '
                           'the lock is judged from base' % (len(widening), '; '.join(m for k, m in widening if k != 'licence')))
        box = _box()
        try:
            proc = box.run_program(argv, cwd=scratch, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, stdin=box.DEVNULL,
                                   stdout=box.PIPE, stderr=box.PIPE, timeout=300)
        except (OSError, box.SubprocessError, box.BoxError) as exc:
            raise CannotCheck('lock_review.py could not run: %s' % exc)
        out = proc.stdout.decode('utf-8', 'replace').splitlines()
        if proc.returncode == 0:
            return
        if proc.returncode != 1:
            raise CannotCheck('lock_review.py exited %d: %s' % (proc.returncode, ' | '.join(out[:3])[:160]))
        lines = [l for l in out if l.startswith('FAIL ')] or ['FAIL (no detail)']
        for line in lines[:50]:
            rep.fail(R_LR_BLOCK, 'lock_review', line[:200])
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


# ---------------------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------------------

def open_tree(args, which='head'):
    repo = args.repo or str(REPO_ROOT)
    rev = args.rev if which == 'head' else args.base_rev
    directory = args.dir if which == 'head' else args.base_dir
    if directory:
        return DirTree(directory)
    return GitTree(repo, rev)


def load_templates(current_arg, next_arg, relative):
    current_path = current_arg or str(REPO_ROOT / relative)
    next_path = next_arg or current_path + '.next'
    return Templates(read_template(current_path), read_template(next_path), relative, relative + '.next')


def build_parser():
    p = argparse.ArgumentParser(prog='gate.py', description=__doc__.split('\n')[0])
    p.add_argument('command', choices=['agent-config', 'exact-pins', 'workflow-pin', 'register', 'svelte-docs',
                                       'tree-inventory', 'plan', 'workflow-template', 'lock-review', 'policy-changed', 'sonar-pins'])
    p.add_argument('--repo', help='repository whose git objects are read (default: the repository of this script)')
    p.add_argument('--rev', help='revision whose committed content is judged (default: the index)')
    p.add_argument('--dir', help='judge a directory instead of git objects')
    p.add_argument('--base-rev', help='base revision (plan)')
    p.add_argument('--base-dir', help='base directory (plan)')
    p.add_argument('--template', help='dashboard.yml template (default: tools/dashboard/dashboard.yml.template of this script)')
    p.add_argument('--template-next', help='the next dashboard.yml template (default: the current one plus .next)')
    p.add_argument('--trusted-template', help='dashboard-trusted.yml template (default: tools/dashboard/dashboard-trusted.yml.template)')
    p.add_argument('--trusted-template-next', help='the next dashboard-trusted.yml template (default: the current one plus .next)')
    p.add_argument('--no-tag-lookup', action='store_true',
                   help='workflow-pin: skip the one api.github.com lookup of the checkout pin (the trusted job holds no token); the pin is still compared with CHECKOUT_PIN')
    p.add_argument('--today', help='the run date YYYY-MM-DD (tests only; the default is the UTC date of the system clock)')
    p.add_argument('--summary', help='append the plan summary (markdown) to this file')
    p.add_argument('--output', help='append key=value plan lines to this file')
    p.add_argument('--toolchain-changed', action='store_true', help='plan: the non-required toolchain-changed report')
    p.add_argument('--root', help='tree-inventory: the scratch directory that holds node_modules')
    p.add_argument('--lock', help='tree-inventory: the reviewed package-lock.json')
    p.add_argument('--manifest-out', help='tree-inventory: write the tree hash manifest here')
    p.add_argument('--source', help='workflow-template: the workflow file to mask')
    p.add_argument('--out', help='workflow-template: where to write the template')
    return p


def _append(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, text.encode())
    finally:
        os.close(fd)


PATH_ARGUMENTS = ('repo', 'dir', 'base_dir', 'root', 'lock', 'manifest_out', 'summary', 'output', 'source', 'out',
                  'template', 'template_next', 'trusted_template', 'trusted_template_next')


def absolute_arguments(args):
    """Every path argument of the command line, made absolute once against the current directory (a relative `--repo head` of the workflow
    reaches the executor, which refuses a relative repository). A link is not followed here: the guard still refuses a path reached through one."""
    values = vars(args)
    for name in PATH_ARGUMENTS:
        if isinstance(values.get(name), str) and values[name]:
            values[name] = os.path.abspath(values[name])
    return args


def run(args):
    rep = Report()
    trees = []
    absolute_arguments(args)
    try:
        guard = [REPO_ROOT, os.getcwd(), args.repo or REPO_ROOT, args.dir or REPO_ROOT, args.root or REPO_ROOT]
        refuse_under_sandbox(guard)
        if args.today is not None and parse_iso_day(args.today) is None:
            raise CannotCheck('--today must be a calendar day YYYY-MM-DD')
        cmd = args.command
        if args.no_tag_lookup and cmd != 'workflow-pin':
            raise CannotCheck('--no-tag-lookup belongs to workflow-pin only')
        if cmd == 'workflow-template':
            if not args.source:
                raise CannotCheck('--source is required')
            with open(args.source, encoding='utf-8') as fh:
                masked, _ = mask_workflow(fh.read())
            if args.out:
                with open(args.out, 'w', encoding='utf-8', newline='\n') as fh:
                    fh.write(masked)
            else:
                sys.stdout.write(masked)
            return rep, 0
        if cmd == 'tree-inventory':
            if not args.root or not args.lock:
                raise CannotCheck('--root and --lock are required')
            with open(args.lock, 'rb') as fh:
                lock = strict_json(fh.read(), 64 * 1024 * 1024)
            manifest = tree_inventory(args.root, lock, rep)
            if manifest is not None and not rep.findings and args.manifest_out:
                with open(args.manifest_out, 'w', encoding='utf-8') as fh:
                    json.dump(manifest, fh, sort_keys=True, indent=0)
                    fh.write('\n')
            return rep, None
        head = open_tree(args)
        trees.append(head)
        if cmd == 'agent-config':
            agent_config(head, rep)
        elif cmd == 'exact-pins':
            exact_pins(head, rep)
        elif cmd == 'register':
            register(head, rep)
        elif cmd == 'workflow-pin':
            token = os.environ.get('GH_TOKEN') or os.environ.get('GITHUB_TOKEN')
            trusted = load_templates(args.trusted_template, args.trusted_template_next, TRUSTED_TEMPLATE_PATH)
            check_name_spoofing(head, rep, trusted)
            check_workflow_pin(head, rep, load_templates(args.template, args.template_next, TEMPLATE_PATH), token=token,
                               skip_tags=args.no_tag_lookup)
            check_trusted_workflow(head, rep, trusted, token=token, skip_tags=args.no_tag_lookup)
        elif cmd == 'svelte-docs':
            run_svelte_docs(head, rep, str(args.repo or REPO_ROOT), args.rev, args.today or utc_today(), args.summary, args.base_rev)
        elif cmd == 'sonar-pins':
            rep.info.extend(format_sonar_pins(sonar_code_table(head)))
            rep.info.extend(format_sonar_listing(sonar_ci_listing(head)))
            rep.info.extend(format_retry_hashes(head))
        elif cmd == 'policy-changed':
            base = open_tree(args, 'base')
            trees.append(base)
            policy_changed(base, head, rep)
        elif cmd == 'lock-review':
            base = open_tree(args, 'base')
            trees.append(base)
            run_lock_review(base, head, rep, args.today or utc_today())
        elif cmd == 'plan':
            base = open_tree(args, 'base')
            trees.append(base)
            if args.toolchain_changed:
                toolchain_changed(base, head, rep)
            else:
                result = plan(base, head, rep)
                rep.info.extend(format_plan(result))
                if args.summary:
                    _append(args.summary, plan_summary(result))
                if args.output:
                    _append(args.output, '\n'.join(format_plan(result)) + '\n')
    except CannotCheck as exc:
        rep.cannot(scrub(exc))
    except Exception as exc:
        rep.cannot('internal error %s' % type(exc).__name__)
    finally:
        for t in trees:
            t.close()
    return rep, None


def main(argv=None):
    args = build_parser().parse_args(argv)
    rep, code = run(args)
    for line in rep.lines():
        print(line)
    if code is not None:
        return code
    code = rep.exit_code()
    if code == 0:
        print('OK %s' % args.command)
    return code


if __name__ == '__main__':
    sys.exit(main())
