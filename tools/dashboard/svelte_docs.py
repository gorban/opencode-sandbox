#!/usr/bin/python3 -I -B
"""Local Svelte docs tooling (decision 2, Step 2a, Appendix C): the boxed refresh, the tag-to-upstream
binding, the offline check `gate.py svelte-docs` calls, and the second party's compare.

    svelte_docs.py resolve   --app-lock FILE [--sv-version V] [--svelte-dev-commit SHA]     step 0, GitHub API only
    svelte_docs.py refresh   --lock FILE --app-lock FILE --out DIR [...]                     C.2 steps 0-5 (operator machine)
    svelte_docs.py rederive  --repo DIR --head SHA --verdict-out FILE [...]                  the second party's run
    svelte_docs.py check     [--repo DIR --rev REV --today D | --dir DIR] [--refresh-report FILE]
    svelte_docs.py compare   --repo DIR --head SHA --verdict FILE --verdict-sha256 HEX

Standard library only. Nothing here runs a Node package on the host: pnpm, the install and `sync-docs` run in
throwaway rootless Podman boxes built by `box.py`'s one argv builder. Network calls use a generic User-Agent, no
credentials and no environment proxies. A tree under judgment is data: it is read, never imported or executed.
"""

import argparse
import base64
import collections
import contextlib
import datetime
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.append(str(REPO_ROOT))

from tools.dashboard import gate  # noqa: E402  (the one implementation of the shared constants and rules)

DOCS_REL = 'apps/dashboard/svelte-docs'
APP_LOCK_REL = 'apps/dashboard/package-lock.json'
LOCK_FILE = 'svelte-docs.lock'
MANIFEST_FILE = 'manifest.json'
SECTIONS_FILE = 'sections.json'
GENERATOR_REL = 'tools/dashboard/generate.py'
GENERATOR_SV_CONSTANT = 'SV_VERSION'

TOPICS = gate.SVELTE_DOCS_TOPICS            # a constant of gate.py, never a field of the lock
ALL_TOPICS = ('ai',) + TOPICS               # the sync output also holds the `ai` topic, which is dropped
CLASSES = ('opt2', 'raw', 'reviewed')

SVELTE_DEV_NAME = 'svelte.dev'      # the svelte.dev repository's name: its checkout directory, its key in the commit tables, its host
KIT_PACKAGE = '@sveltejs/kit'
MCP_PACKAGE = '@sveltejs/mcp'
PNPM_LOCK_FILE = 'pnpm-lock.yaml'
PACKAGE_JSON = 'package.json'
EQUAL_NO = 'equal=NO'
NOTICE_PREFIX = 'NOTICE '
DOCS_PREFIX = 'docs/'
PAGES_PREFIX = 'pages/'
LICENSE_PATTERN = 'LICENSES/%s.txt'
NAME_AT_VERSION = '%s@%s'

# Source repositories: (key in the lock, GitHub repo, npm name, docs topic in svelte.dev's content/docs)
SOURCES = (
    ('svelte', 'sveltejs/svelte', 'svelte', 'svelte'),
    ('kit', 'sveltejs/kit', KIT_PACKAGE, 'kit'),
    ('cli', 'sveltejs/cli', 'sv', 'cli'),
    ('ai-tools', 'sveltejs/ai-tools', MCP_PACKAGE, 'ai'),
)
SOURCE_KEYS = tuple(s[0] for s in SOURCES)
SOURCE_REPO = {s[0]: s[1] for s in SOURCES}
SOURCE_NPM = {s[0]: s[2] for s in SOURCES}
SOURCE_TOPIC = {s[0]: s[3] for s in SOURCES}
RESOLVED_NAMES = tuple(s[2] for s in SOURCES)   # svelte, @sveltejs/kit, sv, @sveltejs/mcp
SVELTE_DEV = 'sveltejs/svelte.dev'
DOCS_SUBDIR = 'documentation/docs'
SVELTE_DEV_DOCS = 'apps/svelte.dev/content/docs'
COOLDOWN_DAYS = 7
WINDOW_DAYS = 3
MAX_TOTAL_BYTES = 2 * 1024 * 1024           # "about 2 MiB; the full set is 1.36 MB"
MAX_PAGE_BYTES = 1024 * 1024
MAX_LOCK_BYTES = 64 * 1024
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_FILES = 1000

USER_AGENT = 'oc-dashboard-docs-tool'
GITHUB_API = 'https://api.github.com'
REGISTRY = 'https://registry.npmjs.org'
OSV_API = 'https://api.osv.dev'
LIVE_DOCS = 'https://svelte.dev/docs'
RESPONSE_LIMIT = 64 * 1024 * 1024

# Every validator of a value that comes from a file or a network answer ends in `\Z` (a `$` also matches before a trailing
# newline, so '2026-12-04\n' or a 40-hex SHA plus a newline would be a second spelling of the same value) and counts ASCII
# digits only (`\d` matches every Unicode decimal digit, so fullwidth digits would parse as a day or a version).
HEX40 = re.compile(r'^[0-9a-f]{40}\Z')
HEX64 = re.compile(r'^[0-9a-f]{64}\Z')
HEX128 = re.compile(r'^[0-9a-f]{128}\Z')
DAY_RE = re.compile(r'^([0-9]{4})-([0-9]{2})-([0-9]{2})\Z')
TIME_RE = re.compile(r'^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z\Z')
VERSION_RE = re.compile(r'^([0-9]+)\.([0-9]+)\.([0-9]+)\Z')
PNPM_VERSION_RE = re.compile(r'^[0-9]+\.[0-9]+\.[0-9]+\Z')


class DocsError(Exception):
    """A rule of the refresh or the check was not met: stop, print the message, exit 1."""


class CannotCheck(Exception):
    """The tool could not read what it must judge (network, git, files): exit 2, never pass."""


# --------------------------------------------------------------------------------------------------------
# Small helpers: canonical JSON, hashes, dates
# --------------------------------------------------------------------------------------------------------

def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def canonical_bytes(obj):
    """Canonical JSON: sorted keys, no spaces, UTF-8, one LF. Two honest runs hash the same."""
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False) + '\n').encode('utf-8')


def pretty_bytes(obj):
    """The committed form of the lock and the manifest: sorted keys, one space of indent, one LF."""
    return (json.dumps(obj, sort_keys=True, indent=1, ensure_ascii=False) + '\n').encode('utf-8')


def js_json(obj):
    """JSON.stringify without spaces, as svelte.dev's route emits sections.json."""
    return json.dumps(obj, separators=(',', ':'), ensure_ascii=False).encode('utf-8')


def parse_day(text):
    if not isinstance(text, str):
        return None
    m = DAY_RE.match(text)
    if not m:
        return None
    try:
        return datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None


def parse_time(text):
    """An ISO UTC time with a trailing Z, or None. Fractions are kept to the microsecond."""
    if not isinstance(text, str):
        return None
    m = TIME_RE.match(text)
    if not m:
        return None
    frac = (m.group(7) or '').ljust(6, '0')[:6]
    try:
        return datetime.datetime(*(int(m.group(i)) for i in range(1, 7)), int(frac or 0),
                                 tzinfo=datetime.timezone.utc)
    except ValueError:
        return None


def before_for(review_day):
    """00:00Z of the review day minus 7 days: the one cooldown instant."""
    day = parse_day(review_day)
    if day is None:
        raise DocsError('review_date is not a YYYY-MM-DD day')
    return (day - datetime.timedelta(days=COOLDOWN_DAYS)).isoformat() + 'T00:00:00Z'


def strict_load(data, limit, what):
    try:
        return gate.strict_json(data, limit)
    except (ValueError, RecursionError) as exc:                  # UnicodeDecodeError is a ValueError
        raise DocsError('%s is not strict JSON: %s' % (what, str(exc)[:80]))


def clean(text):
    return gate.clean(text)


# --------------------------------------------------------------------------------------------------------
# The renderer: svelte.dev's own content pipeline for sections.json and llms.txt, in standard library only.
# A port of site-kit create_index, content.ts create_docs and the two route transforms. Its own check is the
# refresh-time comparison with the live endpoints (recorded in the lock), not a committed fixture.
# --------------------------------------------------------------------------------------------------------

JS_SPACE = '\t\n\x0b\x0c\r \xa0            ' \
           '    　﻿'
JS_DOT = '[^\\n\\r\\u2028\\u2029]'
FRONT_RE = re.compile(r'---\r?\n([\s\S]+?)\r?\n---')
KEYVAL_RE = re.compile(r'^(\w+):[' + re.escape(JS_SPACE) + r']*(' + JS_DOT + r'*)$', re.ASCII)
KEYVAL_BARE_RE = re.compile(r'^(\w+):', re.ASCII)
PREFIX_RE = re.compile(r'(^|/)[0-9-]+-', re.ASCII)
INDEX_RE = re.compile(r'(/index)?\.md$')
SECTION_RE = re.compile(r'/[^/]+(/[^/]+)$')
LLM_IGNORE_RE = re.compile(r'<!--\s*llm-ignore-start\s*-->[\s\S]*?<!--\s*llm-ignore-end\s*-->')
LINE_END_RE = re.compile('[\n\r  ]')           # the four characters JavaScript's `.` does not match
PLAYGROUND_HOST = 'https://svelte.dev'
PLAYGROUND_WORD = '/playground'
INCLUDE_RE = re.compile(r'^@include[ \t]+([^\n]*)$', re.M)
MAX_INCLUDE_DEPTH = 3


def js_trim(text):
    return text.strip(JS_SPACE)


def extract_frontmatter(text):
    """site-kit `extract_frontmatter`: the first `---`/`---` block anywhere, `key: value` lines, quotes stripped."""
    m = FRONT_RE.search(text)
    if not m:
        return {}, text
    body = js_trim(text[m.end():])
    meta = {}
    key = ''
    value = ''
    for line in m.group(1).split('\n'):
        kv = KEYVAL_RE.match(line)
        if kv:
            if key:
                meta[key] = value
            key, value = kv.group(1), kv.group(2)
        else:
            value += '\n' + line
    if key:
        meta[key] = value
    for k, v in list(meta.items()):
        v = js_trim(v)
        if len(v) >= 2 and v[0] == v[-1] and v[0] in '"\'':
            v = v[1:-1]
        meta[k] = v
    return meta, body


def remove_llm_ignore_blocks(text):
    return LLM_IGNORE_RE.sub('', text)


class _PlaygroundScan:
    """The links of upstream's pattern `\\[([^\\]]+)\\]\\((https://svelte\\.dev)?/playground.+\\)` (`.` is any character but a line
    terminator), found left to right in time linear in the text. A link is `[` text `]` `(` an optional host `/playground`, then one
    or more characters of the same line up to the LAST `)` of that line; the text is everything up to the first `]` after the `[`
    (and has at least one character). What the pattern does by backtracking is done by looking each place up once: the first `]`
    after a position and the last `)` of a line are remembered, so a line with many `[` is not rescanned for each of them."""

    def __init__(self, text):
        self.text = text
        self.at = 0                    # the next attempt starts at the first `[` from here
        self.close = -1                # the first `]` found for an earlier attempt (valid for a later start while it is still ahead)
        self.line = None               # (index of the end of a line, index of the last `)` found at or after the body it was made for)

    def next(self):
        """(start of the `[`, index of its `]`, index of the closing `)`) of the next link, or None."""
        while True:
            start = self.text.find('[', self.at)
            if start < 0:
                return None
            self.at = start + 1
            if self.close < start + 1:
                self.close = self.text.find(']', start + 1)
            if self.close < 0:
                return None                # no `]` anywhere after: no later `[` can begin a link either
            if self.close < start + 2:
                continue                   # `[]`: the text needs one character
            end = self._link_end(self.close)
            if end >= 0:
                self.at = end + 1
                return start, self.close, end

    def _link_end(self, close):
        text = self.text
        pos = close + 1
        if not text.startswith('(', pos):
            return -1
        pos += 1
        if text.startswith(PLAYGROUND_HOST, pos):
            pos += len(PLAYGROUND_HOST)
        if not text.startswith(PLAYGROUND_WORD, pos):
            return -1
        return self._last_paren(pos + len(PLAYGROUND_WORD))

    def _last_paren(self, body):
        """The last `)` of the line that holds `body`, with one character or more between `body` and it; -1 if there is none."""
        if self.line is None or body > self.line[0]:
            found = LINE_END_RE.search(self.text, body)
            end = found.start() if found else len(self.text)
            self.line = (end, self.text.rfind(')', body, end))
        last = self.line[1]
        return last if last >= body + 1 else -1


def remove_playground_links(text):
    """`[words](/playground/...)` and `[words](https://svelte.dev/playground/...)` become `words`."""
    scan = _PlaygroundScan(text)
    pieces = []
    pos = 0
    while True:
        link = scan.next()
        if link is None:
            break
        start, close, end = link
        pieces.append(text[pos:start])
        pieces.append(text[start + 1:close])
        pos = end + 1
    pieces.append(text[pos:])
    return ''.join(pieces)


def page_text(body):
    return remove_playground_links(remove_llm_ignore_blocks(body))


def remove_section(slug):
    return SECTION_RE.sub(r'\1', slug)


def safe_relpath(rel):
    """A relative path inside a pristine root: no absolute path, no `..`, no `.`, no empty part, no NUL or backslash."""
    if not isinstance(rel, str) or not rel or '\0' in rel or '\\' in rel or rel.startswith('/'):
        return False
    return all(part not in ('', '.', '..') for part in rel.split('/'))


def decode_utf8(data, what):
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        raise DocsError('%s is not valid UTF-8' % clean(what))


def resolve_includes(text, doc_rel, files, depth=0):
    """Replace each `@include <path>` line by the file it names, resolved against the including file's directory
    inside `files` (the pristine copy: a dict of root-relative path to bytes). An absolute path, `..`, NUL, a path
    that leaves the root or one that is not in the copy is refused; nothing outside the copy is ever read."""
    if depth > MAX_INCLUDE_DEPTH:
        raise DocsError('@include nesting is too deep in %s' % clean(doc_rel))

    def replace(m):
        target = m.group(1).rstrip(' \t')
        if not safe_relpath(target):
            raise DocsError('@include path refused in %s: %s' % (clean(doc_rel), clean(target)))
        base = doc_rel.rsplit('/', 1)[0] if '/' in doc_rel else ''
        joined = (base + '/' + target) if base else target
        if not safe_relpath(joined) or joined not in files:
            raise DocsError('@include target is not in the pristine copy: %s' % clean(joined))
        inner = decode_utf8(files[joined], joined)
        return resolve_includes(inner, joined, files, depth + 1)

    return INCLUDE_RE.sub(replace, text)


def doc_keys(files, topics):
    """The `.md` keys the vite glob would see: not under a dot entry or `+assets`, in sorted key order."""
    keys = []
    for rel in files:
        parts = rel.split('/')
        if len(parts) < 2 or parts[0] not in topics or not rel.endswith('.md'):
            continue
        if any(p.startswith('.') for p in parts) or '+assets' in rel:
            continue
        keys.append(DOCS_PREFIX + rel)
    return sorted(keys)


def render_docs(files, topics=TOPICS, include_from=None):
    """files: root-relative path (`<topic>/<rel>.md`) to bytes. Returns (sections: {slug: {metadata:{title}, slug}},
    pages: {slug: llms.txt text}). `include_from`: a dict used to resolve `@include` lines (raw tag markdown only);
    its keys are the same root-relative paths."""
    content = {}
    for key in doc_keys(files, topics):
        rel = key[len(DOCS_PREFIX):]
        text = decode_utf8(files[rel], rel)
        if include_from is not None:
            text = resolve_includes(text, rel, include_from)
        slug = INDEX_RE.sub('', PREFIX_RE.sub(r'\1', key))
        meta, body = extract_frontmatter(text)
        if not meta.get('title'):
            raise DocsError('missing title in %s' % clean(key))
        content[slug] = {'slug': slug, 'file': key, 'title': meta['title'], 'body': body, 'children': []}
    _attach_children(content)
    pages = _collect_pages(content)
    sections = {slug: {'metadata': {'title': p['title']}, 'slug': slug} for slug, p in pages.items()}
    texts = {slug: page_text(p['body']) for slug, p in pages.items()}
    return sections, texts


def _attach_children(content):
    """Each document is a child of the document one path level up (unless its slug marks it as excluded with `xx-`)."""
    for slug, doc in content.items():
        parts = slug.split('/')
        parts.pop()
        parent = content.get('/'.join(parts))
        if parent is not None and 'xx-' not in slug:
            parent['children'].append(doc)


def _collect_pages(content):
    """{output slug: page}: the pages two levels below each topic; two pages with one output slug are refused."""
    pages = {}
    for slug, topic in content.items():
        if slug.count('/') == 1 and slug.startswith(DOCS_PREFIX):
            _add_topic_pages(pages, topic)
    return pages


def _add_topic_pages(pages, topic):
    """Add the pages of one topic (the children of its sections) to `pages`, keyed by output slug."""
    for section in topic['children']:
        for page in section['children']:
            out = remove_section(page['slug'])
            if out in pages:
                raise DocsError('%s conflicts with %s' % (clean(pages[out]['file']), clean(page['file'])))
            pages[out] = page


def page_path(slug):
    """docs/<topic>/<name> -> pages/docs/<topic>/<name>.txt (the preload's layout)."""
    if not gate.SLUG_RE.fullmatch(slug):
        raise DocsError('slug outside the allowed pattern: %s' % clean(slug))
    return PAGES_PREFIX + slug + '.txt'


def render_files(sections, texts):
    """The snapshot files of one rendering: path -> bytes. The `ai` topic is dropped here (a constant of gate.py)."""
    keep = {s for s in texts if s.split('/')[1] in TOPICS}
    files = {SECTIONS_FILE: js_json({s: sections[s] for s in sorted(keep)})}
    for slug in sorted(keep):
        files[page_path(slug)] = texts[slug].encode('utf-8')
    return files


# --------------------------------------------------------------------------------------------------------
# The snapshot: manifest, classes, the canonical cross-check report
# --------------------------------------------------------------------------------------------------------

def classify(option1, option2, raw):
    """Class per file of option 1: `opt2` when equal to svelte.dev's committed rendering, else `raw` when equal to the
    rendering of the raw tag markdown, else `reviewed` (a person reads it)."""
    out = {}
    for path, data in option1.items():
        if option2.get(path) == data:
            out[path] = 'opt2'
        elif raw.get(path) == data:
            out[path] = 'raw'
        else:
            out[path] = 'reviewed'
    return out


def build_manifest(files, classes):
    entries = []
    for path in sorted(files):
        entries.append({'bytes': len(files[path]), 'class': classes[path], 'path': path,
                        'sha256': sha256_hex(files[path])})
    return pretty_bytes({'files': entries})


def report_from_entries(entries, licenses):
    """The one form of the report: {files: [{class, path, sha256}] by path, licenses: {key: sha256}, schema: 1}."""
    entries = sorted(({'class': e['class'], 'path': e['path'], 'sha256': e['sha256']} for e in entries),
                     key=lambda e: e['path'])
    return canonical_bytes({'files': entries, 'licenses': dict(licenses or {}), 'schema': 1})


def build_report(files, classes, licenses=None):
    """Canonical report: sorted keys, per file {path, class, sha256} and the sha256 of each licence notice; no times, no
    host paths, no OSV data. The second party's hash of it covers the licences too."""
    return report_from_entries(({'class': classes[p], 'path': p, 'sha256': sha256_hex(files[p])} for p in files), licenses)


def derived_report_sha256(manifest_data, licenses):
    """The report hash that the committed data implies: the manifest's {class, path, sha256} entries and the licence hashes.
    The lock's `report_sha256` must equal it (the gate and `compare` both check), because the report is what the second
    party's re-derivation hashes; so a changed manifest entry or licence file cannot keep the honest report hash.
    Raises DocsError when the manifest is not usable (the caller has already reported that)."""
    obj = strict_load(manifest_data, MAX_MANIFEST_BYTES, MANIFEST_FILE)
    entries = obj.get('files') if isinstance(obj, dict) else None
    if not isinstance(entries, list) or not all(
            isinstance(e, dict) and all(isinstance(e.get(k), str) for k in ('class', 'path', 'sha256')) for e in entries):
        raise DocsError('manifest.json has no usable entries')
    return sha256_hex(report_from_entries(entries, licenses))


def reviewed_paths(manifest_obj):
    return sorted(e['path'] for e in manifest_obj.get('files', ()) if e.get('class') == 'reviewed')


def quote_line(text):
    """One line of text for the job summary: ascii-escaped (no newline, no control or non-ASCII character survives),
    single-quoted (a `$` is data, and the line never starts with a backtick or a Markdown or HTML character)."""
    quoted = ascii(str(text))
    inner = quoted[1:-1]
    if quoted[0] != "'":                       # the string held a single quote: ascii() chose double quotes
        inner = inner.replace("'", '\\x27')
    return "'" + inner + "'"


def summary_block(paths):
    """The `reviewed` paths for the job summary: a fenced block, each path on its own single-quoted line."""
    lines = ['reviewed pages (%d):' % len(paths), '```']
    lines.extend(quote_line(p) for p in paths)
    lines.append('```')
    return '\n'.join(lines)


def summary_text(reviewed, notices=()):
    """The whole job-summary text of the docs judge: the reviewed pages and the notices, both in fenced blocks of
    quoted lines, so no page name and no lock value can inject Markdown, HTML or a shell expansion."""
    parts = [summary_block(list(reviewed))]
    if notices:
        parts.append('\n'.join(['notices (%d):' % len(notices), '```', *(quote_line(n) for n in notices), '```']))
    return '\n'.join(parts) + '\n'


# --------------------------------------------------------------------------------------------------------
# The lock (apps/dashboard/svelte-docs/svelte-docs.lock): shape
# --------------------------------------------------------------------------------------------------------

SEMVER_EXACT = re.compile(r'^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?\Z')
LOCK_TOP_KEYS = ('schema', 'review_date', 'before', 'refresh_node', 'resolved', 'sources', 'svelte_dev', 'pnpm',
                 'osv', 'registry_time_check', 'port_check', 'licenses', 'source_resolution_sha256', 'manifest_sha256',
                 'report_sha256')
# The licence notices are exactly these four files, named by upstream repository; the lock records each one's sha256.
LICENSE_FILES = tuple(LICENSE_PATTERN % key for key in SOURCE_KEYS)
SOURCE_KEYS_FIELDS = ('repo', 'tag', 'commit', 'registry_time')
SVELTE_DEV_FIELDS = ('repo', 'commit', 'date', 'committer', 'verified', 'reason', 'compare_status', 'behind_by')
GITHUB_COMMITTER = 'GitHub'
COMPARE_OK = ('identical', 'ahead')


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 2 ** 53


def _obj(value, keys, where, problems):
    if not isinstance(value, dict) or set(value) != set(keys):
        problems.append('%s must be an object with exactly the keys %s' % (where, ', '.join(keys)))
        return False
    return True


def lock_problems(lock):
    """Shape of the docs lock: closed keys at every level, exact types. A field that is not listed is a failure, so a
    lock can never carry an `exception` or any other grant."""
    problems = []
    if not _obj(lock, LOCK_TOP_KEYS, 'lock', problems):
        if isinstance(lock, dict):
            extra = sorted(set(lock) - set(LOCK_TOP_KEYS))
            missing = sorted(set(LOCK_TOP_KEYS) - set(lock))
            problems.append('lock keys: extra %s, missing %s' % (extra[:5], missing[:5]))
        return problems
    _lock_scalar_problems(lock, problems)
    _lock_resolved_problems(lock['resolved'], problems)
    _lock_sources_problems(lock['sources'], problems)
    _lock_svelte_dev_problems(lock['svelte_dev'], problems)
    _lock_pnpm_problems(lock['pnpm'], problems)
    _lock_osv_problems(lock['osv'], problems)
    _lock_registry_check_problems(lock['registry_time_check'], problems)
    _lock_port_check_problems(lock['port_check'], problems)
    _lock_hash_problems(lock, problems)
    return problems


def _lock_scalar_problems(lock, problems):
    if type(lock['schema']) is not int or lock['schema'] != 1:
        problems.append('schema must be the integer 1')
    if parse_day(lock['review_date']) is None:
        problems.append('review_date must be a YYYY-MM-DD day')
    if parse_time(lock['before']) is None:
        problems.append('before must be an ISO UTC time')
    if not isinstance(lock['refresh_node'], str) or not VERSION_RE.match(lock['refresh_node']):
        problems.append('refresh_node must be x.y.z')


def _lock_resolved_problems(resolved, problems):
    if _obj(resolved, RESOLVED_NAMES, 'resolved', problems):
        for name, value in resolved.items():
            if not isinstance(value, str) or not SEMVER_EXACT.match(value):
                problems.append('resolved version of %s is not exact' % clean(name))


def _lock_source_problems(key, entry, problems):
    if entry['repo'] != SOURCE_REPO[key]:
        problems.append('sources.%s.repo must be %s' % (key, SOURCE_REPO[key]))
    if not isinstance(entry['tag'], str) or not entry['tag']:
        problems.append('sources.%s.tag must be a string' % key)
    if not isinstance(entry['commit'], str) or not HEX40.match(entry['commit']):
        problems.append('sources.%s.commit must be 40 hex digits' % key)
    if parse_time(entry['registry_time']) is None:
        problems.append('sources.%s.registry_time must be an ISO UTC time' % key)


def _lock_sources_problems(sources, problems):
    if _obj(sources, SOURCE_KEYS, 'sources', problems):
        for key, entry in sources.items():
            if _obj(entry, SOURCE_KEYS_FIELDS, 'sources.' + key, problems):
                _lock_source_problems(key, entry, problems)


def _lock_svelte_dev_problems(dev, problems):
    if not _obj(dev, SVELTE_DEV_FIELDS, 'svelte_dev', problems):
        return
    if dev['repo'] != SVELTE_DEV:
        problems.append('svelte_dev.repo must be %s' % SVELTE_DEV)
    if not isinstance(dev['commit'], str) or not HEX40.match(dev['commit']):
        problems.append('svelte_dev.commit must be 40 hex digits')
    if parse_time(dev['date']) is None:
        problems.append('svelte_dev.date must be an ISO UTC time')
    if not isinstance(dev['committer'], str) or not isinstance(dev['reason'], str) \
            or not isinstance(dev['compare_status'], str):
        problems.append('svelte_dev committer, reason and compare_status must be strings')
    if not isinstance(dev['verified'], bool):
        problems.append('svelte_dev.verified must be a boolean')
    if not _is_int(dev['behind_by']):
        problems.append('svelte_dev.behind_by must be an integer')


def _lock_pnpm_problems(pnpm, problems):
    if not _obj(pnpm, ('version', 'tarball_sha512', 'registry_time'), 'pnpm', problems):
        return
    if parse_time(pnpm['registry_time']) is None:
        problems.append('pnpm.registry_time must be an ISO UTC time')
    if not isinstance(pnpm['version'], str) or not PNPM_VERSION_RE.match(pnpm['version']):
        problems.append('pnpm.version must be x.y.z')
    if not isinstance(pnpm['tarball_sha512'], str) or not HEX128.match(pnpm['tarball_sha512']):
        problems.append('pnpm.tarball_sha512 must be 128 hex digits')


def _lock_osv_problems(osv, problems):
    if not _obj(osv, ('mal', 'packages', 'pnpm_lock_sha256', 'result_sha256'), 'osv', problems):
        return
    if osv['mal'] not in ('none', 'HIT'):
        problems.append('osv.mal must be none or HIT')
    if not _is_int(osv['packages']):
        problems.append('osv.packages must be an integer')
    for field in ('pnpm_lock_sha256', 'result_sha256'):
        if not isinstance(osv[field], str) or not HEX64.match(osv[field]):
            problems.append('osv.%s must be 64 hex digits' % field)


def _lock_registry_check_problems(reg, problems):
    if not _obj(reg, ('count', 'newest', 'newest_time', 'sha256'), 'registry_time_check', problems):
        return
    if not _is_int(reg['count']) or reg['count'] < 1:
        problems.append('registry_time_check.count must be a positive integer')
    if not isinstance(reg['newest'], str) or not reg['newest']:
        problems.append('registry_time_check.newest must be a name@version')
    if parse_time(reg['newest_time']) is None:
        problems.append('registry_time_check.newest_time must be an ISO UTC time')
    if not isinstance(reg['sha256'], str) or not HEX64.match(reg['sha256']):
        problems.append('registry_time_check.sha256 must be 64 hex digits')


def _lock_port_check_problems(port, problems):
    if not _obj(port, ('inputs_sha256', 'outputs_sha256', 'live_checked', 'live_equal'), 'port_check', problems):
        return
    for field in ('inputs_sha256', 'outputs_sha256'):
        if not isinstance(port[field], str) or not HEX64.match(port[field]):
            problems.append('port_check.%s must be 64 hex digits' % field)
    if not isinstance(port['live_checked'], bool):
        problems.append('port_check.live_checked must be a boolean')
    if not isinstance(port['live_equal'], bool):
        problems.append('port_check.live_equal must be a boolean')


def _lock_hash_problems(lock, problems):
    licenses = lock['licenses']
    if _obj(licenses, SOURCE_KEYS, 'licenses', problems):
        for key, value in licenses.items():
            if not isinstance(value, str) or not HEX64.match(value):
                problems.append('licenses.%s must be 64 hex digits' % key)
    for field in ('source_resolution_sha256', 'manifest_sha256', 'report_sha256'):
        if not isinstance(lock[field], str) or not HEX64.match(lock[field]):
            problems.append('%s must be 64 hex digits' % field)


def expected_tag(key, version):
    """The tag a source key and a recorded version imply: `<name>@<version>`."""
    return NAME_AT_VERSION % (SOURCE_NPM[key], version)


# --------------------------------------------------------------------------------------------------------
# gate_check: what `gate.py svelte-docs` judges (C.3), offline, on one tree
# --------------------------------------------------------------------------------------------------------

CHECK_CODES = ('SD-SET', 'SD-LOCK', 'SD-MANIFEST', 'SD-NAMES', 'SD-CONTENT', 'SD-SECTIONS', 'SD-TOPICS', 'SD-TAGS',
               'SD-VERSIONS', 'SD-COOLDOWN', 'SD-SIZE', 'SD-GITHUB', 'SD-APPLOCK', 'SD-CLASS', 'SD-LICENSE')


class Findings:
    def __init__(self, notices=None):
        self.failures = []
        self.notices = notices if notices is not None else []

    def fail(self, code, message):
        if code not in CHECK_CODES:
            raise ValueError('unregistered check code ' + code)
        self.failures.append('%s: %s' % (code, clean(message)))

    def notice(self, text):
        self.notices.append(clean(text))


def _tree_text(tree, entry, limit, found):
    """Read one entry strictly as UTF-8 text without hidden characters; None (and a failure) otherwise."""
    try:
        data = tree.read(entry, limit)
    except gate.CannotCheck as exc:
        if 'too large' not in str(exc):
            raise
        found.fail('SD-SIZE', '%s: %s' % (entry.path, exc))
        return None, None
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        found.fail('SD-CONTENT', '%s is not valid UTF-8' % entry.path)
        return data, None
    problems = gate.hidden_char_problems(text)
    if problems:
        found.fail('SD-CONTENT', '%s holds a hidden character: %s' % (entry.path, '; '.join(problems)))
    return data, text


def generator_pin(tree, repo_root):
    """The `sv` generator pin and why it is missing: (version, None) or (None, reason). The pin is the `SV_VERSION` string
    constant of tools/dashboard/generate.py, read by `ast` through gate.read_constants (never imported). The tree under
    judgment first, then the repository's own working copy. gate.read_constants refuses the whole module when it mentions
    a name that can rebind a constant (getattr, compile, `.modules` ...), so the reason is kept for the notice."""
    data = None
    try:
        entry = tree.get(GENERATOR_REL) if tree is not None else None
        if entry is not None:
            data = tree.read(entry, 1024 * 1024)
        elif repo_root is not None:
            data = read_regular_file(pathlib.Path(repo_root) / GENERATOR_REL, 1024 * 1024)
    except (OSError, gate.CannotCheck, DocsError) as exc:
        return None, 'cannot read %s: %s' % (GENERATOR_REL, clean(exc))
    if data is None:
        return None, '%s is not in the tree' % GENERATOR_REL
    values, problems = gate.read_constants(data, [GENERATOR_SV_CONSTANT], {GENERATOR_SV_CONSTANT: str})
    value = values.get(GENERATOR_SV_CONSTANT)
    if isinstance(value, str) and SEMVER_EXACT.match(value):
        return value, None
    return None, clean(problems.get(GENERATOR_SV_CONSTANT) or '%s is not an exact version' % GENERATOR_SV_CONSTANT)


def generator_sv_version(tree, repo_root):
    """The `sv` generator pin, or None when it cannot be read (see generator_pin for the reason)."""
    return generator_pin(tree, repo_root)[0]


def read_regular_file(path, limit):
    """One regular file, opened without following a link, at most `limit` bytes."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise DocsError('cannot open %s: %s' % (clean(path), exc.strerror))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise DocsError('%s is not a regular file' % clean(path))
        if info.st_size > limit:
            raise DocsError('%s is larger than %d bytes' % (clean(path), limit))
        with os.fdopen(fd, 'rb', closefd=False) as fh:
            data = fh.read(limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise DocsError('%s is larger than %d bytes' % (clean(path), limit))
    return data


def app_lock_versions(tree):
    """Resolved versions of svelte, @sveltejs/kit and @sveltejs/mcp from the app lock in the tree. Returns (dict,
    problem)."""
    entry = tree.get(APP_LOCK_REL)
    if entry is None:
        return {}, 'the app lock %s is missing' % APP_LOCK_REL
    try:
        data = tree.read(entry, 32 * 1024 * 1024)
    except gate.CannotCheck as exc:
        return {}, str(exc)
    return versions_from_app_lock(data)


def minor_key(version):
    parts = version.split('-')[0].split('.')
    return int(parts[0]), int(parts[1])


def gate_check(repo_root, tree=None, rev=None, today=None, base_rev=None, notices=None, app_lock=None, reviewed=None):
    """The offline judgment of `apps/dashboard/svelte-docs/` on one tree. Returns a list of failure messages (empty =
    pass). The tree comes from gate.py (`gate.Tree`: entries(), get(path), read(entry, limit)); without one, the
    committed tree of `rev` (or the index) of `repo_root` is read.

    today: a `YYYY-MM-DD` string (gate.py: the UTC system clock; tests: a fixed day), or None for a runtime start
    (box.py), which skips every run-date rule. With a `today`, a review date after it always fails.
    base_rev: the base of the pull request (the base branch tip or its merge-base; `git merge-base base_rev rev` is
    taken in `repo_root`). The 3-day window (review date at most 3 days before `today`) applies when the head's
    svelte-docs/ tree differs from the merge-base's, so a docs-only refresh needs no re-stamp and an unrelated PR is not
    judged by an old date. It is skipped only when the two trees are proven equal: with no `base_rev`, or when the
    merge-base cannot be computed (a shallow clone), the window applies.
    notices: an optional list that receives the non-failing reports (patch drift, `sv` drift, port check).
    reviewed: an optional list that receives the paths of the pages of class `reviewed` (print them with
    `summary_text`; never re-quote them).
    app_lock: bytes of an alternative app lock (tests); normally the tree's own."""
    own = tree is None
    if own:
        tree = gate.GitTree(repo_root, rev)
    window = True
    if today is not None and base_rev is not None and rev is not None and repo_root is not None:
        window = docs_changed_since_merge_base(repo_root, rev, base_rev) is not False
    try:
        return _gate_check(repo_root, tree, today, window, notices, app_lock, reviewed)
    finally:
        if own:
            tree.close()


REV_SPELLING = re.compile(r'[0-9A-Za-z][0-9A-Za-z_./@^~{}-]{0,200}')


def docs_changed_since_merge_base(repo_root, rev, base_rev):
    """True when the svelte-docs/ tree of `rev` differs from the one at `git merge-base base_rev rev`, False when the two
    are identical, None when it cannot be told (no history, a bad revision)."""
    if not (isinstance(rev, str) and isinstance(base_rev, str) and REV_SPELLING.fullmatch(rev)
            and REV_SPELLING.fullmatch(base_rev)):
        return None
    try:
        git = gate.Git(repo_root)
        base = git.run('merge-base', base_rev, rev, check=False)
        base_id = base.stdout.decode().strip()
        if base.returncode != 0 or not HEX40.match(base_id):
            return None
        theirs = git.run('rev-parse', '--verify', '--quiet', '--end-of-options', '%s:%s' % (rev, DOCS_REL), check=False)
        ours = git.run('rev-parse', '--verify', '--quiet', '--end-of-options', '%s:%s' % (base_id, DOCS_REL), check=False)
    except (gate.CannotCheck, ValueError):
        return None
    if theirs.returncode != 0 or not HEX40.match(theirs.stdout.decode().strip()):
        return None
    if ours.returncode != 0:
        return True
    return ours.stdout.strip() != theirs.stdout.strip()


def _gate_check(repo_root, tree, today, window, notices, app_lock, reviewed=None):
    found = Findings(notices)
    prefix = DOCS_REL + '/'
    entries = [e for e in tree.entries() if e.path.startswith(prefix)]
    if not entries:
        return []
    by_rel = _closed_set_entries(entries, prefix, found)
    for name in gate.SVELTE_DOCS_FIXED:
        if name not in by_rel:
            found.fail('SD-SET', 'missing ' + name)
    if any(name not in by_rel for name in gate.SVELTE_DOCS_FIXED):
        return found.failures

    raw = _read_snapshot_files(tree, by_rel, found)
    _check_total_size(entries, prefix, raw, found)

    lock = _read_lock(raw, found)
    if lock is not None:
        _check_manifest_hash(raw, lock, found)
        _check_licence_files(raw, lock, found)

    files = _check_manifest(raw, by_rel, found)
    if lock is not None and MANIFEST_FILE in raw:
        _check_report_hash(raw[MANIFEST_FILE], lock, found)
    if SECTIONS_FILE in raw:
        _check_sections(raw[SECTIONS_FILE], files, found)
    if files is not None:
        _check_topics(files, found)
        _note_reviewed(files, reviewed, found)
    if lock is not None:
        _check_lock_semantics(lock, tree, repo_root, today, window, found, app_lock)
    return found.failures


def _check_total_size(entries, prefix, raw, found):
    """Every file counted, the unread ones by their listed size, is within MAX_TOTAL_BYTES."""
    sizes = [e.size if e.size is not None else len(raw.get(e.path[len(prefix):], b'')) for e in entries]
    total_all = sum(sizes)
    if total_all > MAX_TOTAL_BYTES:
        found.fail('SD-SIZE', 'svelte-docs/ holds %d bytes (bound %d, every file counted)' % (total_all, MAX_TOTAL_BYTES))


def _check_manifest_hash(raw, lock, found):
    """The manifest file is the one the lock hashes."""
    if MANIFEST_FILE not in raw:
        return
    manifest_hash = sha256_hex(raw[MANIFEST_FILE])
    if lock['manifest_sha256'] != manifest_hash:
        found.fail('SD-MANIFEST', 'sha256(manifest.json) %s is not the lock\'s manifest_sha256' % manifest_hash)


def _read_snapshot_files(tree, by_rel, found):
    """Every file: strict UTF-8, no hidden character, within its size bound. The lock, manifest and sections are read once and kept."""
    raw = {}
    for rest, entry in sorted(by_rel.items()):
        if entry.size is not None and entry.size > MAX_PAGE_BYTES:
            found.fail('SD-SIZE', '%s is %d bytes (bound %d)' % (entry.path, entry.size, MAX_PAGE_BYTES))
            continue
        data, _ = _tree_text(tree, entry, MAX_PAGE_BYTES, found)
        if data is not None:
            raw[rest] = data
    return raw


def _closed_set_entries(entries, prefix, found):
    """{path below the snapshot directory: entry} of the entries inside the closed set of regular files (mode 100644)."""
    by_rel = {}
    for e in entries:
        rest = e.path[len(prefix):]
        if not (rest in gate.SVELTE_DOCS_FIXED or gate.PAGE_RE.fullmatch(rest) or rest in LICENSE_FILES):
            found.fail('SD-SET', 'outside the closed set (lock, manifest, sections.json, pages, the four LICENSES files): '
                       + e.path)
            if rest.startswith('pages/docs/ai/'):
                found.fail('SD-TOPICS', 'an ai page is not allowed: ' + e.path)
            continue
        if e.mode != '100644':
            found.fail('SD-SET', 'must be a regular file of mode 100644 (no link, no executable bit): ' + e.path)
            continue
        by_rel[rest] = e
    return by_rel


def _read_lock(raw, found):
    """The parsed lock when it is strict JSON of the closed shape and in the canonical form, else None (with findings)."""
    if LOCK_FILE not in raw:
        return None
    lock = None
    try:
        lock = strict_load(raw[LOCK_FILE], MAX_LOCK_BYTES, LOCK_FILE)
    except DocsError as exc:
        found.fail('SD-LOCK', str(exc))
    if lock is None:
        return None
    shape = lock_problems(lock)
    for problem in shape:
        found.fail('SD-LOCK', problem)
    if shape:
        return None
    if pretty_bytes(lock) != raw[LOCK_FILE]:
        found.fail('SD-LOCK', 'the lock is not in the canonical form (sorted keys, one-space indent, one LF)')
    return lock


def _check_licence_files(raw, lock, found):
    """Each of the four licence files is present, is the notice the lock records and is the MIT notice."""
    for key, name in zip(SOURCE_KEYS, LICENSE_FILES):
        if name not in raw:
            found.fail('SD-LICENSE', 'missing the licence file ' + name)
        elif sha256_hex(raw[name]) != lock['licenses'][key]:
            found.fail('SD-LICENSE', '%s is not the notice the lock records (sha256 differs)' % name)
        elif mit_notice_problem(raw[name]) is not None:
            found.fail('SD-LICENSE', '%s is not the MIT notice (an optional title, copyright lines of a closed form, the '
                       'MIT text, nothing else): %s' % (name, mit_notice_problem(raw[name])))


def _check_report_hash(manifest_bytes, lock, found):
    """The lock's report hash is the one value the second party's re-derivation reproduces; it must be what the
    committed manifest entries and licence hashes imply, or an edit of either keeps the honest hash."""
    try:
        derived = derived_report_sha256(manifest_bytes, lock['licenses'])
    except DocsError:
        derived = None                    # an unusable manifest is already a failure
    if derived is not None and derived != lock['report_sha256']:
        found.fail('SD-LOCK', 'report_sha256 is not the hash of the report that manifest.json and the lock\'s licenses '
                   'imply (%s)' % derived)


def _note_reviewed(files, reviewed, found):
    """The pages of class reviewed go to the caller's list and into a notice."""
    marked = sorted(e['path'] for e in files if e['class'] == 'reviewed')
    if reviewed is not None:
        reviewed.extend(marked)
    if marked:
        found.notice('%d page(s) of class reviewed need a person\'s reading (see the job summary)' % len(marked))


def _manifest_object(data, found):
    """The parsed manifest when it is strict JSON of the shape {"files": [1 to MAX_FILES entries]}, else None (with a finding)."""
    try:
        obj = strict_load(data, MAX_MANIFEST_BYTES, MANIFEST_FILE)
    except DocsError as exc:
        found.fail('SD-MANIFEST', str(exc))
        return None
    if not isinstance(obj, dict) or set(obj) != {'files'} or not isinstance(obj['files'], list):
        found.fail('SD-MANIFEST', 'manifest.json must be {"files": [...]}')
        return None
    entries = obj['files']
    if len(entries) < 1 or len(entries) > MAX_FILES:
        found.fail('SD-MANIFEST', 'manifest.json lists %d files (1 to %d allowed)' % (len(entries), MAX_FILES))
        return None
    return obj


def _check_manifest_entry(item, raw, seen, ok, found):
    """One manifest entry against its file: the path, the size and digest, the class."""
    path = item['path']
    if not isinstance(path, str) or not (path == SECTIONS_FILE or gate.PAGE_RE.fullmatch(path)):
        found.fail('SD-NAMES', 'manifest path outside the entry pattern: ' + ascii(path))
        return
    if path in seen:
        found.fail('SD-MANIFEST', 'duplicate manifest path ' + path)
        return
    seen.add(path)
    ok.append(item)            # a declared page stays declared when its own entry is wrong (no cascade into sections)
    if not _is_int(item['bytes']) or not isinstance(item['sha256'], str) or not HEX64.match(item['sha256']):
        found.fail('SD-MANIFEST', 'bad size or digest for ' + path)
        return
    if item['class'] not in CLASSES:
        found.fail('SD-CLASS', '%s has class %s (opt2, raw or reviewed)' % (path, ascii(item['class'])))
    content = raw.get(path)
    if content is None:
        found.fail('SD-MANIFEST', 'manifest entry has no file: ' + path)
        return
    if len(content) != item['bytes'] or sha256_hex(content) != item['sha256']:
        found.fail('SD-MANIFEST', 'file differs from its manifest entry (size or sha256): ' + path)


def _check_manifest_listing(by_rel, seen, found):
    """The manifest lists sections.json and every page of the snapshot (the lock, the manifest and the licence files excepted)."""
    if SECTIONS_FILE not in seen:
        found.fail('SD-MANIFEST', 'the manifest has no sections.json entry')
    for rest in by_rel:
        if rest in gate.SVELTE_DOCS_FIXED[:2] or rest in LICENSE_FILES:
            continue
        if rest not in seen:
            found.fail('SD-MANIFEST', 'file not listed in the manifest: ' + rest)


def _check_manifest(raw, by_rel, found):
    data = raw.get(MANIFEST_FILE)
    if data is None:
        return None
    obj = _manifest_object(data, found)
    if obj is None:
        return None
    entries = obj['files']
    ok = []
    seen = set()
    for item in entries:
        if not isinstance(item, dict) or set(item) != {'bytes', 'class', 'path', 'sha256'}:
            found.fail('SD-MANIFEST', 'a manifest entry must hold exactly bytes, class, path and sha256')
            return None
        _check_manifest_entry(item, raw, seen, ok, found)
    _check_manifest_listing(by_rel, seen, found)
    if [e['path'] for e in entries] != sorted(e['path'] for e in entries) or pretty_bytes(obj) != raw[MANIFEST_FILE]:
        found.fail('SD-MANIFEST', 'manifest.json is not in the canonical form (sorted entries and keys, one LF)')
    return ok


def _check_sections(data, files, found):
    try:
        obj = strict_load(data, MAX_PAGE_BYTES, SECTIONS_FILE)
    except DocsError as exc:
        found.fail('SD-SECTIONS', str(exc))
        return
    for problem in gate.sections_json_problems(obj):
        found.fail('SD-SECTIONS', problem)
    if not isinstance(obj, dict):
        found.fail('SD-SECTIONS', 'sections.json must be an object keyed by slug')
        return
    if js_json(obj) != data:
        found.fail('SD-SECTIONS', 'sections.json is not in svelte.dev\'s compact JSON form')
    for key, value in obj.items():
        if isinstance(value, dict) and value.get('slug') != key:
            found.fail('SD-SECTIONS', 'key and slug differ: ' + ascii(key))
    if files is not None:
        manifest_slugs = {e['path'][len(PAGES_PREFIX):-len('.txt')] for e in files if e['path'] != SECTIONS_FILE}
        if set(obj) != manifest_slugs:
            only_s = sorted(set(obj) - manifest_slugs)[:3]
            only_m = sorted(manifest_slugs - set(obj))[:3]
            found.fail('SD-SECTIONS', 'sections.json and the manifest name different pages (only in sections %s, '
                                      'only in manifest %s)' % (only_s, only_m))


def _check_topics(files, found):
    topics = {e['path'].split('/')[2] for e in files if e['path'] != SECTIONS_FILE}
    if topics != set(TOPICS):
        found.fail('SD-TOPICS', 'the manifest topics %s must equal the constant %s' % (sorted(topics), list(TOPICS)))


def _check_lock_semantics(lock, tree, repo_root, today, window, found, app_lock):
    # tags and versions: every tag is <name>@<recorded version>; the recorded versions come from the app lock
    resolved = lock['resolved']
    for key in SOURCE_KEYS:
        want = expected_tag(key, resolved[SOURCE_NPM[key]])
        if lock['sources'][key]['tag'] != want:
            found.fail('SD-TAGS', 'sources.%s.tag is %s, expected %s' % (key, ascii(lock['sources'][key]['tag']), want))
    _check_app_versions(resolved, tree, app_lock, found)
    pin, why = generator_pin(tree, repo_root)
    if pin is None:
        found.notice('sv: the generator pin is not readable (%s); the docs lock records %s' % (why, resolved['sv']))
    elif pin != resolved['sv']:
        found.notice('sv drift: generator pin %s, docs lock %s' % (pin, resolved['sv']))
    _check_cooldown(lock, today, window, found)
    _check_recorded_facts(lock, found)


def _check_app_versions(resolved, tree, app_lock, found):
    """The docs lock's versions against the app lock's: @sveltejs/mcp exactly, svelte and kit in major and minor."""
    if app_lock is not None:
        versions, problem = versions_from_app_lock(app_lock)
    else:
        versions, problem = app_lock_versions(tree)
    if problem:
        found.fail('SD-APPLOCK', problem)
        return
    if resolved[MCP_PACKAGE] != versions[MCP_PACKAGE]:
        found.fail('SD-VERSIONS', '@sveltejs/mcp %s differs from the app lock\'s %s (exact match required)'
                   % (resolved[MCP_PACKAGE], versions[MCP_PACKAGE]))
    for name in ('svelte', KIT_PACKAGE):
        if resolved[name] == versions[name]:
            continue
        if minor_key(resolved[name]) != minor_key(versions[name]):
            found.fail('SD-VERSIONS', '%s %s differs from the app lock\'s %s in minor or major'
                       % (name, resolved[name], versions[name]))
        else:
            found.notice('patch drift: %s docs lock %s, app lock %s' % (name, resolved[name], versions[name]))


def _check_run_window(review, today, window, found):
    """The review date is not after the run date and, with `window`, within WINDOW_DAYS before it."""
    run_day = parse_day(today)
    day = parse_day(review)
    if run_day is None:
        found.fail('SD-COOLDOWN', 'the run date is not a YYYY-MM-DD day')
    elif day > run_day:
        found.fail('SD-COOLDOWN', 'review date %s is after the run date %s' % (review, today))
    elif window and (run_day - day).days > WINDOW_DAYS:
        found.fail('SD-COOLDOWN', 'review date %s is not within %d days before the run date %s'
                   % (review, WINDOW_DAYS, today))


def _check_cooldown(lock, today, window, found):
    """The cooldown: one rule, the docs lock's own review date and before."""
    review = lock['review_date']
    before = parse_time(lock['before'])
    if lock['before'] != before_for(review):
        found.fail('SD-COOLDOWN', 'before %s is not 00:00Z of the review date minus 7 days (%s)'
                   % (lock['before'], before_for(review)))
    if today is not None:
        _check_run_window(review, today, window, found)
    pnpm_time = parse_time(lock['pnpm']['registry_time'])
    if before is not None and pnpm_time > before:
        found.fail('SD-COOLDOWN', 'pnpm %s was published %s, after before %s'
                   % (lock['pnpm']['version'], lock['pnpm']['registry_time'], lock['before']))
    for key in SOURCE_KEYS:
        when = parse_time(lock['sources'][key]['registry_time'])
        if before is not None and when > before:
            found.fail('SD-COOLDOWN', 'sources.%s registry time %s is after before %s'
                       % (key, lock['sources'][key]['registry_time'], lock['before']))
    _check_dev_cooldown(lock, before, review, found)


def _check_dev_cooldown(lock, before, review, found):
    """The svelte.dev commit and the newest package of its lock against the cut-off."""
    dev = lock['svelte_dev']
    dev_date = parse_time(dev['date'])
    exempt = gate.cooldown_exception_applies(SVELTE_DEV, dev['commit'], 'sync-docs', review)
    if before is not None and dev_date > before and not exempt:
        found.fail('SD-COOLDOWN', 'the svelte.dev commit %s (%s) is inside the cooldown and is not the named exception '
                                  'in gate.py' % (dev['commit'][:12], dev['date']))
    reg = lock['registry_time_check']
    newest = parse_time(reg['newest_time'])
    if before is not None and newest > before:
        found.fail('SD-COOLDOWN', 'a package of svelte.dev\'s lock (%s, %s) is after before'
                   % (ascii(reg['newest']), reg['newest_time']))
    if newest > dev_date:
        found.fail('SD-COOLDOWN', 'a package of svelte.dev\'s lock (%s) was published after the svelte.dev commit date'
                   % ascii(reg['newest']))


def _check_recorded_facts(lock, found):
    """The recorded GitHub facts (the live ones are checked at refresh and by the second party), the OSV result and the port check."""
    dev = lock['svelte_dev']
    if dev['committer'] != GITHUB_COMMITTER or dev['verified'] is not True or dev['reason'] != 'valid':
        found.fail('SD-GITHUB', 'the svelte.dev commit must be committed by GitHub with a verified signature')
    if dev['compare_status'] not in COMPARE_OK or dev['behind_by'] != 0:
        found.fail('SD-GITHUB', 'the svelte.dev commit must be identical to main or an ancestor of it (behind_by 0)')
    if lock['osv']['mal'] != 'none':
        found.fail('SD-GITHUB', 'the OSV MAL- result is not none')
    port = lock['port_check']
    if not port['live_checked']:
        found.notice('the port check against the live endpoints was not run at refresh time')
    elif port['live_equal'] is not True:
        found.notice('the stdlib generator did not equal the live endpoints at refresh time (port check)')


def versions_from_app_lock(data):
    try:
        obj = strict_load(data, 32 * 1024 * 1024, APP_LOCK_REL)
    except DocsError as exc:
        return {}, str(exc)
    packages = obj.get('packages') if isinstance(obj, dict) else None
    if not isinstance(packages, dict):
        return {}, 'the app lock has no packages object'
    out = {}
    for name in ('svelte', KIT_PACKAGE, MCP_PACKAGE):
        item = packages.get('node_modules/' + name)
        version = item.get('version') if isinstance(item, dict) else None
        if not isinstance(version, str) or not SEMVER_EXACT.match(version):
            return {}, 'the app lock does not resolve %s to an exact version' % name
        out[name] = version
    return out, None


# --------------------------------------------------------------------------------------------------------
# Network: one small client (https only, no environment proxies, no credentials, no redirects, generic User-Agent)
# --------------------------------------------------------------------------------------------------------

ALLOWED_HOSTS = ('api.github.com', 'registry.npmjs.org', 'api.osv.dev', SVELTE_DEV_NAME)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Net:
    """The only code here that touches the network. Tests replace `fetch`. A request carries the generic
    User-Agent and, deliberately, no Authorization header and no cookie; a redirect is an answer, never followed."""

    def __init__(self, timeout=60):
        self.timeout = timeout
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def fetch(self, url, *, method='GET', body=None, headers=None, limit=RESPONSE_LIMIT):
        """Returns (status, bytes). Raises CannotCheck when the server cannot be reached."""
        from tools.dashboard import box
        box.refuse_when_stopped()
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != 'https' or parts.hostname not in ALLOWED_HOSTS or parts.username or parts.port:
            raise CannotCheck('refusing a request to ' + clean(url))
        head = {'User-Agent': USER_AGENT, 'Accept': 'application/json'}
        head.update(headers or {})
        req = urllib.request.Request(url, data=body, method=method, headers=head)
        last = None
        for attempt in range(2):
            try:
                with self.opener.open(req, timeout=self.timeout) as resp:
                    return resp.status, self._read(resp, limit)
            except urllib.error.HTTPError as exc:
                try:
                    if exc.code < 500:
                        return exc.code, self._read(exc, limit)
                    last = exc
                finally:
                    exc.close()
            except OSError as exc:                  # URLError and TimeoutError are OSErrors
                last = exc
            time.sleep(1.0 + attempt)
        raise CannotCheck('request failed: %s: %s' % (clean(url), clean(last)))

    @staticmethod
    def _read(resp, limit):
        data = resp.read(limit + 1)
        if len(data) > limit:
            raise CannotCheck('response is larger than %d bytes' % limit)
        return data


def fetch_json(net, url, *, method='GET', payload=None, allow_404=False):
    body = None
    headers = {}
    if payload is not None:
        body = json.dumps(payload, separators=(',', ':')).encode('utf-8')
        headers['Content-Type'] = 'application/json'
    status, data = net.fetch(url, method=method, body=body, headers=headers)
    if status == 404 and allow_404:
        return None
    if status != 200:
        raise CannotCheck('%s answered %d' % (clean(url), status))
    try:
        return strict_load(data, RESPONSE_LIMIT, url)
    except DocsError as exc:
        raise CannotCheck(str(exc))


def github_get(net, path):
    """GET https://api.github.com<path>; 404 is a refusal (the tag or commit does not exist), anything else odd cannot
    be checked."""
    status, data = net.fetch(GITHUB_API + path)
    if status == 404:
        raise DocsError('GitHub has no %s' % clean(path))
    if status != 200:
        raise CannotCheck('GitHub answered %d for %s' % (status, clean(path)))
    try:
        obj = strict_load(data, RESPONSE_LIMIT, path)
    except DocsError as exc:
        raise CannotCheck(str(exc))
    if not isinstance(obj, dict):
        raise CannotCheck('GitHub answered a non-object for ' + clean(path))
    return obj


# --------------------------------------------------------------------------------------------------------
# Step 0: bind the docs sources to upstream (tag -> commit, svelte.dev commit -> main, signature, ancestry)
# --------------------------------------------------------------------------------------------------------

def derive_sources(resolved):
    """{key: (repo, tag)} from the resolved versions: svelte@<v>, @sveltejs/kit@<v>, sv@<v>, @sveltejs/mcp@<v>. These
    come from the app lock and the generator pin, never from the docs lock."""
    out = {}
    for key, repo, npm_name, _topic in SOURCES:
        version = resolved.get(npm_name)
        if not isinstance(version, str) or not SEMVER_EXACT.match(version):
            raise DocsError('no exact resolved version for %s' % npm_name)
        out[key] = (repo, expected_tag(key, version))
    return out


def resolve_tag(net, repo, tag):
    """GET /repos/<o>/<r>/git/ref/tags/<tag>, dereferencing annotated tags. Returns the canonical subset: the type and
    SHA of the object the ref names, and the commit at the end of the chain."""
    path = '/repos/%s/git/ref/tags/%s' % (repo, urllib.parse.quote(tag, safe='/@'))
    ref = github_get(net, path)
    if ref.get('ref') != 'refs/tags/' + tag:
        raise DocsError('GitHub answered another ref for %s: %s' % (clean(tag), clean(ref.get('ref'))))
    obj = ref.get('object')
    if not isinstance(obj, dict) or obj.get('type') not in ('tag', 'commit') or not HEX40.match(str(obj.get('sha'))):
        raise DocsError('the ref of %s does not name a tag or commit object' % clean(tag))
    first_type, first_sha = obj['type'], obj['sha']
    kind, sha = first_type, first_sha
    for _ in range(5):
        if kind == 'commit':
            return {'commit': sha, 'ref_object_sha': first_sha, 'ref_object_type': first_type, 'tag': tag}
        inner = github_get(net, '/repos/%s/git/tags/%s' % (repo, sha))
        target = inner.get('object')
        if inner.get('sha') != sha or not isinstance(target, dict) \
                or target.get('type') not in ('tag', 'commit') or not HEX40.match(str(target.get('sha'))):
            raise DocsError('the tag object %s of %s cannot be dereferenced' % (sha[:12], clean(tag)))
        kind, sha = target['type'], target['sha']
    raise DocsError('the tag %s is nested too deeply' % clean(tag))


def resolve_svelte_dev(net, commit):
    """The tool commit: committed by GitHub with a verified signature, and an ancestor of main (compare/<sha>...main is
    `identical` or `ahead` with behind_by == 0). Returns the canonical subset. A commit built on top of main (the fork
    case) reports `behind` and is refused; so is `diverged`."""
    if not HEX40.match(str(commit)):
        raise DocsError('the svelte.dev commit is not 40 hex digits')
    info = github_get(net, '/repos/%s/commits/%s' % (SVELTE_DEV, commit))
    inner = info.get('commit')
    committer = inner.get('committer') if isinstance(inner, dict) else None
    verification = inner.get('verification') if isinstance(inner, dict) else None
    if info.get('sha') != commit or not isinstance(committer, dict) or not isinstance(verification, dict):
        raise DocsError('GitHub answered another commit or an unreadable one for %s' % commit[:12])
    if committer.get('name') != GITHUB_COMMITTER or committer.get('email') != 'noreply@github.com':
        raise DocsError('the svelte.dev commit %s is not committed by GitHub' % commit[:12])
    if verification.get('verified') is not True or verification.get('reason') != 'valid':
        raise DocsError('the svelte.dev commit %s has no verified GitHub signature' % commit[:12])
    if parse_time(committer.get('date')) is None:
        raise DocsError('the svelte.dev commit %s has no usable committer date' % commit[:12])
    cmp = github_get(net, '/repos/%s/compare/%s...main' % (SVELTE_DEV, commit))
    status, ahead, behind = cmp.get('status'), cmp.get('ahead_by'), cmp.get('behind_by')
    if status not in COMPARE_OK or not _is_int(ahead) or behind != 0 or not _is_int(behind):
        raise DocsError('the svelte.dev commit %s is not an ancestor of main (compare status %s, behind_by %s)'
                        % (commit[:12], clean(status), clean(behind)))
    if status == 'identical' and ahead != 0:
        raise DocsError('the compare answer for %s is inconsistent' % commit[:12])
    return {'ahead_by': ahead, 'behind_by': behind, 'commit': commit, 'committer_email': committer['email'],
            'committer_name': committer['name'], 'compare_status': status, 'date': committer['date'],
            'reason': verification['reason'], 'verified': True}


def resolution_subset(record):
    """The canonical subset that is hashed. Of the compare answer only the derived ancestry verdict (`identical` or
    `ahead`, and behind_by 0) and behind_by are hashed: the commit count ahead and the identical-or-ahead word move
    when svelte.dev's main moves, and an honest second run must not fail because of that. The raw status and the
    count stay in `record` (the lock keeps the status as a note)."""
    dev = record['svelte_dev']
    return {'schema': 2, 'sources': record['sources'],
            'svelte_dev': {'ancestor': dev['compare_status'] in COMPARE_OK and dev['behind_by'] == 0,
                           'behind_by': dev['behind_by'], 'commit': dev['commit'],
                           'committer_email': dev['committer_email'], 'committer_name': dev['committer_name'],
                           'date': dev['date'], 'reason': dev['reason'], 'verified': dev['verified']}}


def source_resolution(net, resolved, svelte_dev_commit):
    """Resolve all five sources. Returns (record, sha256 of the canonical bytes of its hashed subset)."""
    sources = {}
    for key, (repo, tag) in derive_sources(resolved).items():
        sources[key] = resolve_tag(net, repo, tag)
    record = {'schema': 1, 'sources': sources, 'svelte_dev': resolve_svelte_dev(net, svelte_dev_commit)}
    return record, sha256_hex(canonical_bytes(resolution_subset(record)))


# --------------------------------------------------------------------------------------------------------
# Registry time and OSV: the cooldown reaches the packages by a check, not an inference
# --------------------------------------------------------------------------------------------------------

def registry_url(name):
    return '%s/%s' % (REGISTRY, urllib.parse.quote(name, safe='@'))


def registry_times(net, name, versions):
    """{version: time string} for `name` from its full packument (the abbreviated one has no `time`)."""
    obj = fetch_json(net, registry_url(name))
    times = obj.get('time') if isinstance(obj, dict) else None
    if not isinstance(times, dict):
        raise DocsError('the registry packument of %s has no time map' % clean(name))
    out = {}
    for version in versions:
        when = times.get(version)
        if parse_time(when) is None:
            raise DocsError('the registry has no publish time for %s@%s' % (clean(name), clean(version)))
        out[version] = when
    return out


def source_registry_times(net, resolved):
    """The registry `time` of each tag source's version (the date the cooldown rule uses, not the tag's)."""
    out = {}
    for key, _repo, npm_name, _topic in SOURCES:
        out[key] = registry_times(net, npm_name, [resolved[npm_name]])[resolved[npm_name]]
    return out


def parse_pnpm_lock_packages(data):
    """name@version pairs of the `packages:` section of a pnpm lockfile (v9 layout: two-space keys). Anything that is
    not a plain registry name@exact-version (a git, tarball or link spec) is refused."""
    text = decode_utf8(data, PNPM_LOCK_FILE)
    out = []
    inside = False
    for line in text.split('\n'):
        if line.startswith('packages:'):
            inside = True
            continue
        if inside and line and not line.startswith(' '):
            break
        if not inside:
            continue
        if not line.strip() or line.lstrip().startswith('#') or line.startswith('    '):
            continue                                  # blank, comment, or inside an entry (four spaces or more)
        out.append(_pnpm_lock_entry(line))
    if not out:
        raise DocsError('the pnpm lock has no packages section')
    return sorted(set(out))


def _pnpm_lock_entry(line):
    """(name, version) of one two-space key line of the packages section; anything else is refused."""
    m = re.match(r"^ {2}('?)([^\s'][^']*?)\1:\s*$", line)
    if not m:
        # a flow-style entry or any other shape: pnpm would install it and this reader would not see it
        raise DocsError('unreadable line in the packages section of the pnpm lock: ' + clean(line[:80]))
    key = m.group(2)
    at = key.rfind('@')
    if at <= 0:
        raise DocsError('unreadable pnpm lock key: ' + clean(key))
    name, version = key[:at], key[at + 1:]
    if not re.fullmatch(r'(@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*', name) or not SEMVER_EXACT.match(version):
        raise DocsError('the pnpm lock holds an exotic entry: ' + clean(key))
    return name, version


def registry_time_check(net, pairs, before, dev_date):
    """Every name@version of svelte.dev's lock was published at or before `before` and at or before the svelte.dev
    commit date. Returns the lock record {count, newest, newest_time, sha256}. Any later one stops the refresh."""
    by_name = collections.OrderedDict()
    for name, version in pairs:
        by_name.setdefault(name, []).append(version)
    stamps = []
    for name, versions in by_name.items():
        times = registry_times(net, name, versions)
        for version in versions:
            when = parse_time(times[version])
            label = NAME_AT_VERSION % (name, version)
            if when > before:
                raise DocsError('%s was published %s, after the cooldown instant' % (clean(label), times[version]))
            if when > dev_date:
                raise DocsError('%s was published %s, after the svelte.dev commit date' % (clean(label), times[version]))
            stamps.append((label, times[version], when))
    stamps.sort(key=lambda s: s[0])
    newest = max(stamps, key=lambda s: (s[2], s[0]))
    digest = sha256_hex(canonical_bytes({'entries': [[s[0], s[1]] for s in stamps], 'schema': 1}))
    return {'count': len(stamps), 'newest': newest[0], 'newest_time': newest[1], 'sha256': digest}


def _osv_page(result, mal):
    """One OSV answer for one package. Adds the MAL- ids to `mal`; returns the next page token or None. Anything that
    is not the documented shape (null, a list, a vuln without a string id, a non-string token) cannot be checked."""
    if not isinstance(result, dict):
        raise CannotCheck('OSV answered a result that is not an object')
    vulns = result.get('vulns', [])
    if not isinstance(vulns, list):
        raise CannotCheck('OSV answered vulns that are not a list')
    for vuln in vulns:
        ident = vuln.get('id') if isinstance(vuln, dict) else None
        if not isinstance(ident, str) or not ident:
            raise CannotCheck('OSV answered a vulnerability without an id')
        if ident.startswith('MAL-'):
            mal.add(ident)
    token = result.get('next_page_token')
    if token is None:
        return None
    if not isinstance(token, str) or not token:
        raise CannotCheck('OSV answered a page token that is not a string')
    return token


def _osv_chunk(net, chunk, mal):
    """Query OSV for up to 500 name@version pairs and follow each package's result pages; the MAL- ids go to `mal`."""
    queries = [{'package': {'ecosystem': 'npm', 'name': n}, 'version': v} for n, v in chunk]
    reply = fetch_json(net, OSV_API + '/v1/querybatch', method='POST', payload={'queries': queries})
    results = reply.get('results') if isinstance(reply, dict) else None
    if not isinstance(results, list) or len(results) != len(chunk):
        raise CannotCheck('OSV answered a result list of the wrong length')
    for query, result in zip(queries, results):
        while True:
            token = _osv_page(result, mal)
            if token is None:
                break
            follow = dict(query)
            follow['page_token'] = token
            result = fetch_json(net, OSV_API + '/v1/query', method='POST', payload=follow)


def osv_check(net, pairs, pnpm_lock_bytes):
    """One-time OSV query of every name@version. Returns the lock record {mal, packages, pnpm_lock_sha256,
    result_sha256}; the hash covers the package list and the MAL- ids only, never advisory text."""
    mal = set()
    for start in range(0, len(pairs), 500):
        _osv_chunk(net, pairs[start:start + 500], mal)
    names = [NAME_AT_VERSION % p for p in pairs]
    digest = sha256_hex(canonical_bytes({'mal_ids': sorted(mal), 'packages': names, 'schema': 1}))
    return {'mal': 'HIT' if mal else 'none', 'packages': len(pairs), 'pnpm_lock_sha256': sha256_hex(pnpm_lock_bytes),
            'result_sha256': digest}, sorted(mal)


# --------------------------------------------------------------------------------------------------------
# Git on the host: objects only. Nothing of a fetched tree is checked out by git (no hook, filter, attribute, eol
# conversion or link); files are written from `ls-tree` and `cat-file` by this code.
# --------------------------------------------------------------------------------------------------------

MAX_TREE_ENTRIES = 200000
MAX_CHECKOUT_BYTES = 768 * 1024 * 1024
MAX_BLOB_READ = 256 * 1024 * 1024
FORBIDDEN_PNPM_FILES = ('.npmrc', '.pnpmfile.cjs', '.pnpmfile.mjs', '.pnpmfile.js', 'pnpmfile.cjs', 'pnpmfile.mjs',
                        'pnpmfile.js')
FORBIDDEN_WORKSPACE_KEYS = ('pnpmfile', 'configdependencies', 'hooks')


def git_invocation(repo, args, *, network=False, file_remote=False):
    """(argv, env) of one git call, built by box.py (the one shape its guard accepts: absolute git, scrubbed environment, no system or
    global configuration, no hooks, no pager, and the https-only protections for a fetch)."""
    from tools.dashboard import box
    argv, env = box.git_argv(repo, args, fetch=network, file_remote=file_remote)
    return argv, env


def git_run(repo, *args, timeout=900, network=False, file_remote=False):
    """Run git_invocation's command through box.py's executor and return its standard output. Inside box.owned_signals a signal goes on to git
    and to what git started: a fetch that hangs must not hold up the end of the command."""
    from tools.dashboard import box
    argv, env = git_invocation(repo, args, network=network, file_remote=file_remote)
    try:
        proc = box.run_program(argv, env=env, stdin=box.DEVNULL, stdout=box.PIPE, stderr=box.PIPE, timeout=timeout, start_new_session=True)
    except (OSError, box.SubprocessError, box.BoxError) as exc:
        raise CannotCheck('git could not run: %s' % exc)
    if proc.returncode != 0:
        raise CannotCheck('git %s failed (%d): %s' % (args[0], proc.returncode, proc.stderr.decode('utf-8', 'replace')[:200]))
    return proc.stdout


def remote_url(repo, remote_base=None):
    """https://github.com/<owner>/<repo>.git, or `<remote_base>/<owner>/<repo>.git` (tests use a file:// base)."""
    return '%s/%s.git' % ((remote_base or 'https://github.com').rstrip('/'), repo)


def fetch_commit(bare, repo, commit, remote_base=None):
    """Fetch one commit by SHA, depth 1, into a bare object store and require FETCH_HEAD == the SHA."""
    if not HEX40.match(commit):
        raise DocsError('not a commit SHA: ' + clean(commit))
    os.makedirs(str(bare), mode=0o700)
    git_run(bare, 'init', '--quiet', '--bare')
    git_run(bare, 'fetch', '--quiet', '--depth=1', '--no-tags', '--no-recurse-submodules', remote_url(repo, remote_base),
            commit, network=True, file_remote=bool(remote_base and remote_base.startswith('file://')))
    head = git_run(bare, 'rev-parse', '--verify', 'FETCH_HEAD^{commit}').decode().strip()
    if head != commit:
        raise DocsError('%s: FETCH_HEAD is %s, the lock says %s' % (repo, head, commit))
    kind = git_run(bare, 'cat-file', '-t', commit).decode().strip()
    if kind != 'commit':
        raise DocsError('%s: %s is a %s, not a commit' % (repo, commit, kind))


def list_tree(bare, commit):
    """[(mode, oid, path)] of the whole commit tree (`ls-tree -r -z`), bounded."""
    raw = git_run(bare, 'ls-tree', '-r', '-z', '--full-tree', commit + '^{tree}')
    if raw and not raw.endswith(b'\0'):
        raise CannotCheck('truncated tree listing')
    out = []
    for record in raw.split(b'\0')[:-1]:
        try:
            meta, path = record.split(b'\t', 1)
            mode, kind, oid = meta.decode().split()
        except ValueError:
            raise CannotCheck('malformed tree record')
        if kind not in ('blob', 'commit') or not HEX40.match(oid):
            raise CannotCheck('unexpected tree entry')
        try:
            text = path.decode('utf-8')
        except UnicodeDecodeError:
            raise DocsError('a path in the tree is not valid UTF-8')
        out.append((mode, oid, text))
        if len(out) > MAX_TREE_ENTRIES:
            raise DocsError('the tree has more than %d entries' % MAX_TREE_ENTRIES)
    return out


class BlobReader:
    """`git cat-file --batch` on a bare store: one blob per call, bounded."""

    def __init__(self, bare):
        from tools.dashboard import box
        argv, env = box.git_argv(bare, ('cat-file', '--batch'))
        try:
            self.proc = box.start(argv, env=env, stdin=box.PIPE, stdout=box.PIPE, stderr=box.DEVNULL)
        except (OSError, box.BoxError) as exc:
            raise CannotCheck('git could not run: %s' % exc)

    def read(self, oid, limit=MAX_BLOB_READ):
        try:
            self.proc.stdin.write((oid + '\n').encode())
            self.proc.stdin.flush()
            header = self.proc.stdout.readline().split()
            if len(header) != 3 or header[0].decode() != oid or header[1] != b'blob':
                raise CannotCheck('object %s is missing or not a blob' % oid)
            size = int(header[2])
            if size > limit:
                raise DocsError('blob %s is larger than %d bytes' % (oid, limit))
            data = self.proc.stdout.read(size)
            self.proc.stdout.read(1)
        except (OSError, ValueError) as exc:
            raise CannotCheck('cat-file failed: %s' % exc)
        if len(data) != size:
            raise CannotCheck('short blob read')
        return data

    def close(self):
        with contextlib.suppress(OSError):
            self.proc.stdin.close()
        with contextlib.suppress(OSError, _subprocess_error()):
            self.proc.wait(timeout=10)
        with contextlib.suppress(OSError):
            self.proc.stdout.close()


@contextlib.contextmanager
def blob_reader(bare):
    reader = BlobReader(bare)
    try:
        yield reader
    finally:
        reader.close()


def pristine_files(bare, commit, subpath, suffix='.md', entries=None):
    """The files under `subpath/` of a commit, read from git objects into memory (the pristine copy: nothing is written
    outside this process, so no box can edit it). Returns {path relative to subpath: bytes} for `suffix` files. A link
    (mode 120000) or a gitlink anywhere under the path is refused, never materialised."""
    prefix = subpath.rstrip('/') + '/'
    out = {}
    total = 0
    entries = entries if entries is not None else list_tree(bare, commit)
    with blob_reader(bare) as reader:
        for mode, oid, path in entries:
            if not path.startswith(prefix):
                continue
            rel = _pristine_relpath(mode, path, prefix, subpath)
            if suffix and not rel.endswith(suffix):
                continue
            data = reader.read(oid, 4 * 1024 * 1024)
            total += len(data)
            if len(out) >= 5000 or total > 64 * 1024 * 1024:
                raise DocsError('too many or too large documents under ' + subpath)
            out[rel] = data
    return out


def _pristine_relpath(mode, path, prefix, subpath):
    """The path below `prefix` of one tree entry; a link, a submodule, an unexpected mode or an unsafe path is refused."""
    if mode in ('120000', '160000'):
        raise DocsError('a link or submodule under %s is refused: %s' % (subpath, ascii(path)))
    if mode not in ('100644', '100755'):
        raise DocsError('unexpected mode %s under %s' % (mode, subpath))
    rel = path[len(prefix):]
    if not safe_relpath(rel):
        raise DocsError('unsafe path under %s: %s' % (subpath, ascii(path)))
    return rel


def refuse_svelte_dev_tree(bare, commit, pnpm_version, entries=None):
    """C.2 step 2: refuse a pinned svelte.dev commit that sets pnpmfile, configDependencies or hooks in
    pnpm-workspace.yaml (or in package.json's `pnpm` object), adds an .npmrc or a pnpmfile, or whose packageManager or
    devEngines.packageManager differs from the pnpm pin."""
    entries = entries if entries is not None else list_tree(bare, commit)
    by_path = {path: (mode, oid) for mode, oid, path in entries}
    for mode, oid, path in entries:
        if path.rsplit('/', 1)[-1] in FORBIDDEN_PNPM_FILES:
            raise DocsError('the svelte.dev commit holds %s (an .npmrc or pnpmfile is refused)' % ascii(path))
    with blob_reader(bare) as reader:
        workspace = by_path.get('pnpm-workspace.yaml')
        if workspace is not None:
            _refuse_workspace_keys(decode_utf8(reader.read(workspace[1], 1024 * 1024), 'pnpm-workspace.yaml'))
        package = by_path.get(PACKAGE_JSON)
        if package is None:
            raise DocsError('the svelte.dev commit has no root package.json')
        try:
            pkg = strict_load(reader.read(package[1], 1024 * 1024), 1024 * 1024, PACKAGE_JSON)
        except DocsError as exc:
            raise DocsError('svelte.dev ' + str(exc))
    _refuse_package_manager_drift(pkg, pnpm_version)


def _refuse_workspace_keys(text):
    """pnpm-workspace.yaml may not set pnpmfile, configDependencies or hooks."""
    for line in text.split('\n'):
        m = re.match(r'^\s*([A-Za-z0-9_.\-"\']+)\s*:', line)
        if m and not line.lstrip().startswith('#'):
            key = re.sub(r'[^a-z]', '', m.group(1).lower())
            if any(bad in key for bad in FORBIDDEN_WORKSPACE_KEYS):
                raise DocsError('pnpm-workspace.yaml sets %s' % clean(m.group(1)))


def _refuse_dev_engines_drift(dev, pnpm_version):
    """devEngines.packageManager (one object or a list of them) must be the pnpm pin."""
    pm = dev.get('packageManager') if isinstance(dev, dict) else None
    names = pm if isinstance(pm, list) else [pm]
    for item in names:
        if not isinstance(item, dict) or item.get('name') != 'pnpm' or item.get('version') != pnpm_version:
            raise DocsError('devEngines.packageManager differs from the pnpm pin')


def _refuse_package_manager_drift(pkg, pnpm_version):
    """The root package.json's packageManager and devEngines are the pnpm pin, and its `pnpm` object sets no hook."""
    want = 'pnpm@' + pnpm_version
    if not isinstance(pkg, dict):
        raise DocsError('package.json is not an object (the pin is %s)' % want)
    if pkg.get('packageManager') != want:
        raise DocsError('package.json packageManager is %s, the pin is %s' % (clean(pkg.get('packageManager')), want))
    dev = pkg.get('devEngines')
    if dev is not None:
        _refuse_dev_engines_drift(dev, pnpm_version)
    pn = pkg.get('pnpm')
    if isinstance(pn, dict):
        for key in pn:
            if any(bad in re.sub(r'[^a-z]', '', str(key).lower()) for bad in FORBIDDEN_WORKSPACE_KEYS):
                raise DocsError('package.json pnpm.%s is refused' % clean(key))


def materialize(bare, commit, dest, entries=None):
    """Write the tracked files of a commit under `dest` from git objects: regular files byte for byte, a link as a plain
    file holding its target text (never a link), a gitlink as nothing. Returns (files, links, gitlinks)."""
    entries = entries if entries is not None else list_tree(bare, commit)
    root = pathlib.Path(dest)
    root.mkdir(mode=0o755, parents=True, exist_ok=True)
    total = files = links = gitlinks = 0
    with blob_reader(bare) as reader:
        for mode, oid, path in entries:
            if not safe_relpath(path):
                raise DocsError('unsafe path in the tree: ' + ascii(path))
            if mode == '160000':
                gitlinks += 1
                continue
            if mode not in ('100644', '100755', '120000'):
                raise DocsError('unexpected mode %s for %s' % (mode, ascii(path)))
            data = reader.read(oid)
            total += len(data)
            if total > MAX_CHECKOUT_BYTES:
                raise DocsError('the checkout is larger than %d bytes' % MAX_CHECKOUT_BYTES)
            target = root / path
            target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0)
            fd = os.open(str(target), flags, 0o755 if mode == '100755' else 0o644)
            with os.fdopen(fd, 'wb') as fh:
                fh.write(data)
            files += 1
            links += mode == '120000'
    return files, links, gitlinks


def git_blob_hash_file(path):
    """The git blob SHA-1 of a regular file (O_NOFOLLOW), streamed."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0)
    fd = os.open(str(path), flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise DocsError('not a regular file: ' + ascii(str(path)))
        digest = hashlib.sha1(b'blob %d\0' % info.st_size)
        remaining = info.st_size
        while remaining:
            chunk = os.read(fd, min(1 << 20, remaining))
            if not chunk:
                raise DocsError('short read: ' + ascii(str(path)))
            digest.update(chunk)
            remaining -= len(chunk)
        return digest.hexdigest()
    finally:
        os.close(fd)


def verify_checkout(root, entries, exact):
    """C.2 step 5: every tracked blob of the commit tree equals the file on disk (blob SHA-1 from the git objects).
    exact: no other file may exist (the read-only doc checkouts). Returns problem strings."""
    problems = []
    want = {}
    for mode, oid, path in entries:
        if mode == '160000':
            continue
        want[path] = oid
        target = pathlib.Path(root) / path
        try:
            if git_blob_hash_file(target) != oid:
                problems.append('differs from its commit tree: ' + ascii(path))
        except (OSError, DocsError):
            problems.append('missing or not a regular file: ' + ascii(path))
        if len(problems) >= 20:
            problems.append('(more)')
            return problems
    if exact:
        _note_extra_files(root, want, problems)
    return problems


def _note_extra_files(root, want, problems):
    """Add a problem for each file under `root` that is not a tracked path of the commit (at most 20 problems in all)."""
    for dirpath, dirnames, filenames in os.walk(str(root), followlinks=False):
        for name in dirnames + filenames:
            full = os.path.join(dirpath, name)
            info = os.lstat(full)
            if stat.S_ISDIR(info.st_mode):
                continue
            rel = os.path.relpath(full, str(root)).replace(os.sep, '/')
            if rel not in want:
                problems.append('extra file not in the commit tree: ' + ascii(rel))
                if len(problems) >= 20:
                    return


# --------------------------------------------------------------------------------------------------------
# pnpm: the tarball is fetched on the host, its sha512 compared with the lock, and extracted without links
# --------------------------------------------------------------------------------------------------------

PNPM_MAX_FILES = 20000
PNPM_MAX_BYTES = 512 * 1024 * 1024


def pnpm_tarball_url(version):
    return '%s/pnpm/-/pnpm-%s.tgz' % (REGISTRY, version)


def fetch_pnpm(net, version, want_sha512, dest):
    """Download pnpm@version, require sha512 == the lock's, extract under `dest` (regular files only). Returns the path
    of its bin entry relative to the extracted package directory."""
    status, data = net.fetch(pnpm_tarball_url(version), headers={'Accept': 'application/octet-stream'})
    if status != 200:
        raise CannotCheck('the registry answered %d for the pnpm tarball' % status)
    got = hashlib.sha512(data).hexdigest()
    if got != want_sha512:
        raise DocsError('the pnpm tarball sha512 %s is not the lock\'s %s' % (got[:16], want_sha512[:16]))
    return extract_pnpm(data, version, dest)


PNPM_ENTRY_REL = 'bin/pnpm.mjs'     # box.PNPM_ENTRY is /opt/pnpm/ + this and nothing else


def extract_pnpm(data, version, dest):
    root = pathlib.Path(dest)
    root.mkdir(mode=0o755, parents=True)
    total = count = 0
    try:
        archive = tarfile.open(fileobj=io.BytesIO(data), mode='r:gz')
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise DocsError('the pnpm tarball is not readable: %s' % clean(exc))
    with archive:
        for member in archive:
            rel = _pnpm_member_path(member.name)
            if member.isdir():
                (root / rel).mkdir(mode=0o755, parents=True, exist_ok=True)
                continue
            if not member.isreg():
                raise DocsError('pnpm tarball member is not a regular file: ' + ascii(member.name))
            count += 1
            total += member.size
            if count > PNPM_MAX_FILES or total > PNPM_MAX_BYTES:
                raise DocsError('the pnpm tarball is too large')
            _write_pnpm_member(archive, member, root / rel)
    return _pnpm_entry_point(root, version)


def _pnpm_member_path(name):
    """The path of a tarball member below package/: it is inside package/ and has no absolute, `.` or `..` part."""
    if not name.startswith('package/') or not safe_relpath(name):
        raise DocsError('pnpm tarball member outside package/: ' + ascii(name))
    return name[len('package/'):]


def _write_pnpm_member(archive, member, target):
    """Write one regular member as a new file (O_EXCL, never through a link), executable only when the member is."""
    target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o755 if member.mode & 0o111 else 0o644)
    with os.fdopen(fd, 'wb') as out:
        shutil.copyfileobj(archive.extractfile(member), out)


def _pnpm_entry_point(root, version):
    """The bin.pnpm of the extracted package after checking that it is pnpm@version and the one entry point the box accepts."""
    manifest = strict_load(read_regular_file(root / PACKAGE_JSON, 1024 * 1024), 1024 * 1024, 'pnpm package.json')
    if not isinstance(manifest, dict) or manifest.get('name') != 'pnpm' or manifest.get('version') != version:
        raise DocsError('the pnpm tarball is not pnpm@' + version)
    bins = manifest.get('bin')
    if isinstance(bins, dict):
        entry = bins.get('pnpm')
    elif isinstance(bins, str):
        entry = bins
    else:
        entry = None
    if entry != PNPM_ENTRY_REL or not (root / entry).is_file():
        raise DocsError('the pnpm tarball\'s bin.pnpm is not %s (the only entry point the box accepts)' % PNPM_ENTRY_REL)
    return entry


# --------------------------------------------------------------------------------------------------------
# The boxes: argv builders (the one builder in box.py) and the runner
# --------------------------------------------------------------------------------------------------------

WORK_SVELTE_DEV = '/work/svelte.dev'
REPOS_DIR = WORK_SVELTE_DEV + '/apps/svelte.dev/repos'
OUT_DIR = WORK_SVELTE_DEV + '/apps/svelte.dev/content/docs'
SYNC_SCRIPT = WORK_SVELTE_DEV + '/apps/svelte.dev/scripts/sync-docs/index.ts'
NODE = '/opt/node/bin/node'
# downstream name of each doc repository under apps/svelte.dev/repos/
REPO_LINK = {'svelte': 'svelte', 'kit': 'kit', 'cli': 'cli', 'ai-tools': 'ai'}
STEP_OF = {'install': 'refresh-install', 'sync': 'refresh-sync'}
INSTALL_TIMEOUT = 1200
SYNC_TIMEOUT = 900


def install_command(pnpm_bin):
    """The only install form: frozen lockfile, no scripts, no pnpmfile, pnpm's version management off (`pmOnFail`
    ignore: the setting of the pnpm 11.5.3 bundle that replaces `manage-package-manager-versions`; a real-Podman probe
    shows pnpm 11.5.3 refuses to start without it when packageManager differs), the store inside the one writable
    checkout."""
    return (NODE, '/opt/pnpm/' + pnpm_bin, '--dir', WORK_SVELTE_DEV, 'install', '--frozen-lockfile', '--ignore-scripts',
            '--ignore-pnpmfile', '--pm-on-fail=ignore', '--store-dir=' + WORK_SVELTE_DEV + '/.pnpm-store')


def sync_command():
    """sync-docs with no -p: no clone, no network. The four doc checkouts are mounted under repos/."""
    return (NODE, SYNC_SCRIPT)


def install_mounts(scratch, node_root):
    from tools.dashboard import box
    s = pathlib.Path(scratch)
    return (box.Mount(str(node_root), '/opt/node', 'ro,z'),
            box.Mount(str(s / 'pnpm'), '/opt/pnpm', 'ro,Z'),
            box.Mount(str(s / 'src' / SVELTE_DEV_NAME), WORK_SVELTE_DEV, 'rw,Z'))


def sync_mounts(scratch, node_root):
    """Nothing else is mounted: the Node runtime, the four doc checkouts read-only, the svelte.dev checkout as an
    overlay (its writes die with the container) and one empty writable directory at content/docs, the only output."""
    from tools.dashboard import box
    s = pathlib.Path(scratch)
    mounts = [box.Mount(str(node_root), '/opt/node', 'ro,z'),
              box.Mount(str(s / 'src' / SVELTE_DEV_NAME), WORK_SVELTE_DEV, 'O')]
    for key, name in REPO_LINK.items():
        mounts.append(box.Mount(str(s / 'src' / key), REPOS_DIR + '/' + name, 'ro,Z'))
    mounts.append(box.Mount(str(s / 'out'), OUT_DIR, 'rw,Z'))
    return tuple(mounts)


def box_spec(kind, image_id, scratch, node_root, pnpm_bin=None, label='', name=''):
    """RunSpec of the install box (network on, the one box that reaches the registry) or the sync box (no network); the
    step (`refresh-install`, `refresh-sync`) lives in box.py's STEPS table with its mount slots and network mode."""
    from tools.dashboard import box
    if kind == 'install':
        return box.RunSpec(step=STEP_OF[kind], image=image_id, command=install_command(pnpm_bin),
                           mounts=install_mounts(scratch, node_root), label=label, name=name)
    if kind == 'sync':
        return box.RunSpec(step=STEP_OF[kind], image=image_id, command=sync_command(),
                           mounts=sync_mounts(scratch, node_root), label=label, name=name)
    raise DocsError('unknown box kind ' + clean(kind))


def box_argv(spec, node_root, persistent, session, repo_root=None, egress_security=None):
    """`podman run ...` words through box.build_run_args: the closed grammar of the step, every mount source checked."""
    from tools.dashboard import box
    return box.build_run_args(spec, repo_root=repo_root or REPO_ROOT, persistent=persistent, node_root=node_root,
                              session=session, egress_security=egress_security)


@contextlib.contextmanager
def box_refusals():
    """A refusal of box.py (a mount source, a step, a missing persistent directory) is a refusal of the refresh."""
    from tools.dashboard import box
    try:
        yield
    except box.BoxError as exc:
        raise DocsError('box.py: %s' % clean(exc))


class BoxRunner:
    """Runs the two refresh boxes through box.py (create, read back against the step, start, remove). One box.py
    Session covers the whole refresh: it carries the label and name of both boxes and owns the scratch root they mount
    from (`<persistent>/scratch/<session id>`), and `close_scratch` finishes it. Tests replace the runner."""

    def __init__(self, node_root, image_id, persistent=None):
        self.node_root = node_root
        self.image_id = image_id
        self.persistent = persistent
        self.session = None

    def persistent_dir(self):
        from tools.dashboard import box
        return pathlib.Path(self.persistent) if self.persistent else pathlib.Path(box.default_persistent())

    def open_scratch(self):
        from tools.dashboard import box
        base = self.persistent_dir()
        with box_refusals():
            box.reap(base)
            self.session = box.Session.start(base)
            return pathlib.Path(box.new_scratch(self.session))

    def close_scratch(self):
        session, self.session = self.session, None
        if session is not None and session.finish() is False:
            failure = sys.exception()                # the error the refresh is ending with, if any: it stays in the message
            raise DocsError('%sthe session container teardown was not confirmed' % ('%s; ' % clean(failure) if failure else ''))

    def run(self, kind, scratch, pnpm_bin=None):
        from tools.dashboard import box
        if self.session is None:
            raise DocsError('the box runner has no open session')
        with box_refusals():
            spec = box_spec(kind, self.image_id, scratch, self.node_root, pnpm_bin)
            status, out, err = box.run_box(spec, timeout=INSTALL_TIMEOUT if kind == 'install' else SYNC_TIMEOUT,
                                           session=self.session, persistent=self.persistent_dir(),
                                           node_root=self.node_root)
        if status != 0:
            tail = (out + b'\n' + err).decode('utf-8', 'replace')[-600:]
            raise DocsError('the %s box failed (%d): %s' % (kind, status, clean(tail)))
        return status


# --------------------------------------------------------------------------------------------------------
# Reading the sync output (hostile: written by a box) and the live check of the stdlib port
# --------------------------------------------------------------------------------------------------------

def read_output_tree(root, topics=ALL_TOPICS):
    """The `.md` files under <root>/<topic>/ as {`<topic>/<rel>`: bytes}. Every entry is read with lstat and
    O_NOFOLLOW: a link, device, FIFO or socket anywhere under the output refuses the refresh."""
    files = {}
    total = 0
    base = pathlib.Path(root)
    _refuse_special_top_entries(base)
    for topic in topics:
        top = base / topic
        if not top.exists():
            continue
        for child, path, name in _walk_output_files(top, topic):
            data = _read_output_page(child, path, name)
            if data is None:
                continue
            total += len(data)
            if len(files) >= 5000 or total > 64 * 1024 * 1024:
                raise DocsError('the sync output is too large')
            files[child] = data
    return files


def _refuse_special_top_entries(base):
    """Everything directly under the output root is a directory or a regular file."""
    for name in sorted(os.listdir(str(base))):
        info = os.lstat(str(base / name))
        if not stat.S_ISDIR(info.st_mode) and not stat.S_ISREG(info.st_mode):
            raise DocsError('the sync output holds a link or special file: ' + ascii(name))


def _walk_output_files(top, topic):
    """(child, path, name) of each regular file under `top`, `child` being its path below the output root; a link,
    device, FIFO or socket is refused."""
    stack = [(top, topic)]
    while stack:
        directory, rel = stack.pop()
        for name in sorted(os.listdir(str(directory))):
            path = directory / name
            info = os.lstat(str(path))
            child = rel + '/' + name
            if stat.S_ISDIR(info.st_mode):
                stack.append((path, child))
            elif stat.S_ISREG(info.st_mode):
                yield child, path, name
            else:
                raise DocsError('the sync output holds a link or special file: ' + ascii(child))


def _read_output_page(child, path, name):
    """The bytes of a `.md` file of the sync output that has no hidden path part; None for any other file."""
    if not safe_relpath(child):
        raise DocsError('unsafe name in the sync output: ' + ascii(child))
    if name.endswith('.md') and not any(p.startswith('.') for p in child.split('/')):
        return read_regular_file(path, 4 * 1024 * 1024)
    return None


def files_digest(files):
    """sha256 of {path: sha256(content)} in canonical form (the input and output hashes of the port check)."""
    return sha256_hex(canonical_bytes({'files': {p: sha256_hex(d) for p, d in sorted(files.items())}, 'schema': 1}))


def live_port_check(net, opt2_files):
    """The stdlib generator over svelte.dev's committed content/docs against the live endpoints: sections.json and
    every llms.txt, byte for byte (all four topics: the live site serves `ai` too). Returns the lock's port_check
    record. Recorded, not a CI test: the inputs are never committed."""
    sections, texts = render_docs(opt2_files, ALL_TOPICS)
    rendered = {SECTIONS_FILE: js_json(sections)}
    for slug, text in texts.items():
        rendered[PAGES_PREFIX + slug + '.txt'] = text.encode('utf-8')
    equal = True
    status, live = net.fetch(LIVE_DOCS + '/experimental/sections.json')
    if status != 200:
        raise CannotCheck('svelte.dev answered %d for sections.json' % status)
    if live.strip() != rendered[SECTIONS_FILE]:
        equal = False
    for slug in sorted(texts):
        status, live = net.fetch('https://svelte.dev/' + slug + '/llms.txt', headers={'Accept': 'text/plain'})
        if status != 200:
            raise CannotCheck('svelte.dev answered %d for %s' % (status, clean(slug)))
        if live != rendered[PAGES_PREFIX + slug + '.txt']:
            equal = False
    return {'inputs_sha256': files_digest(opt2_files), 'live_checked': True, 'live_equal': equal,
            'outputs_sha256': files_digest(rendered)}


def offline_port_check(opt2_files):
    sections, texts = render_docs(opt2_files, ALL_TOPICS)
    rendered = {SECTIONS_FILE: js_json(sections)}
    for slug, text in texts.items():
        rendered[PAGES_PREFIX + slug + '.txt'] = text.encode('utf-8')
    return {'inputs_sha256': files_digest(opt2_files), 'live_checked': False, 'live_equal': False,
            'outputs_sha256': files_digest(rendered)}


# --------------------------------------------------------------------------------------------------------
# The refresh (C.2): inputs, the pipeline, the outputs
# --------------------------------------------------------------------------------------------------------

INPUT_KEYS = ('review_date', 'svelte_dev_commit', 'commits', 'pnpm')
LICENSE_NAMES = ('LICENSE', 'LICENSE.md', 'LICENSE.txt')


def inputs_problems(inputs):
    problems = []
    if not isinstance(inputs, dict) or set(inputs) != set(INPUT_KEYS):
        return ['inputs must be an object with exactly the keys %s' % ', '.join(INPUT_KEYS)]
    if parse_day(inputs['review_date']) is None:
        problems.append('review_date must be a YYYY-MM-DD day')
    if not isinstance(inputs['svelte_dev_commit'], str) or not HEX40.match(inputs['svelte_dev_commit']):
        problems.append('svelte_dev_commit must be 40 hex digits')
    commits = inputs['commits']
    if not isinstance(commits, dict) or set(commits) != set(SOURCE_KEYS) \
            or not all(isinstance(v, str) and HEX40.match(v) for v in commits.values()):
        problems.append('commits must hold a 40-hex SHA for each of %s' % ', '.join(SOURCE_KEYS))
    pnpm = inputs['pnpm']
    if not isinstance(pnpm, dict) or set(pnpm) != {'version', 'tarball_sha512'} \
            or not isinstance(pnpm['version'], str) or not PNPM_VERSION_RE.match(pnpm['version']) \
            or not isinstance(pnpm['tarball_sha512'], str) or not HEX128.match(pnpm['tarball_sha512']):
        problems.append('pnpm must be {version: x.y.z, tarball_sha512: 128 hex digits}')
    return problems


def inputs_from_lock(lock):
    """The values a human (or the second party, from the PR head's lock) starts a refresh from."""
    problems = lock_problems(lock)
    if problems:
        raise DocsError('the lock is not usable as inputs: ' + '; '.join(problems[:3]))
    return {'commits': {key: lock['sources'][key]['commit'] for key in SOURCE_KEYS},
            'pnpm': {'tarball_sha512': lock['pnpm']['tarball_sha512'], 'version': lock['pnpm']['version']},
            'review_date': lock['review_date'],
            'svelte_dev_commit': lock['svelte_dev']['commit']}


def read_json_file(path, limit, what):
    return strict_load(read_regular_file(path, limit), limit, what)


def sv_version_from(sv_version, repo_root=REPO_ROOT):
    """The `sv` version: --sv-version, else the generator pin of this repository."""
    if sv_version:
        if not SEMVER_EXACT.match(sv_version):
            raise DocsError('--sv-version must be an exact version')
        return sv_version
    pin, why = generator_pin(None, repo_root)
    if pin is None:
        raise DocsError('no generator pin is readable (%s %s: %s); pass --sv-version' % (GENERATOR_REL, GENERATOR_SV_CONSTANT, why))
    return pin


def resolved_versions(app_lock_bytes, sv_version):
    versions, problem = versions_from_app_lock(app_lock_bytes)
    if problem:
        raise DocsError(problem)
    return {'svelte': versions['svelte'], KIT_PACKAGE: versions[KIT_PACKAGE], 'sv': sv_version,
            MCP_PACKAGE: versions[MCP_PACKAGE]}


def make_scratch(runner, scratch_root):
    """The scratch directory of one run. With the real runner it is the session's scratch root made by box.py
    (`<persistent>/scratch/<session id>`, the only place a refresh box may take a mount source from, removed with the
    session); a runner without one (the tests' fake) gets a private temporary directory below `scratch_root`."""
    if hasattr(runner, 'open_scratch'):
        return runner.open_scratch(), runner.close_scratch
    root = pathlib.Path(scratch_root)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = pathlib.Path(tempfile.mkdtemp(prefix='oc-dashboard-docs-', dir=str(root)))
    return path, lambda: shutil.rmtree(str(path), ignore_errors=True)


class Refresh:
    """Everything one refresh run produced, in memory."""

    def __init__(self):
        self.files = {}              # path under svelte-docs/ -> bytes (lock, manifest, sections, pages, LICENSES)
        self.report = b''
        self.lock = {}
        self.lock_bytes = b''
        self.reviewed = []
        self.review_date = ''
        self.run_date = ''
        self.mal = 'none'
        self.mal_ids = []
        self.notes = []


MIT_PARAGRAPHS = (
    'Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated '
    'documentation files (the "Software"), to deal in the Software without restriction, including without limitation '
    'the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and '
    'to permit persons to whom the Software is furnished to do so, subject to the following conditions:',
    'The above copyright notice and this permission notice shall be included in all copies or substantial portions of '
    'the Software.',
    'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO '
    'THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE '
    'AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, '
    'TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE '
    'SOFTWARE.',
)
# the only part of a notice that may vary: one to four copyright lines of this closed form (years, then a holder
# from a closed list); a holder not in the list is a reviewed edit of this pattern, never free text. The four holder
# forms the upstream repositories ship (seen 2026-11-30): `Svelte contributors` (plain text), `[these people](<link>)`
# (kit, cli) and `[Svelte Contributors](<link>)` (svelte, ai-tools), the link being the repository's own
# `https://github.com/sveltejs/<repository>/graphs/contributors`, the repository one of a closed set.
COPYRIGHT_LINE = re.compile(
    r'Copyright \(c\) [0-9]{4}(?:-[0-9]{4})? (?:Svelte [Cc]ontributors|\[(?:these people|Svelte Contributors)\]'
    r'\(https://github\.com/sveltejs/(?:svelte|kit|cli|ai-tools|mcp)/graphs/contributors\))\Z', re.ASCII)
MIT_MAX_COPYRIGHT_LINES = 4
MIT_PROBLEM_LINE_CHARS = 160          # how much of the offending line an error message quotes


def mit_notice_problem(data):
    """None when `data` is exactly an MIT notice, else one short reason that names the part that fails (the offending
    line is quoted ascii-escaped and cut, never raw: it is upstream text). Total: it never raises, whatever `data` is.

    Exact, not a keyword test: the file is LF text that is, in this order, an optional `MIT License` title, one to four
    copyright lines of the closed form COPYRIGHT_LINE, and the three paragraphs of the MIT text (MIT_PARAGRAPHS; only the
    line breaks inside a paragraph may differ), then one LF. Any other word, appended term or instruction fails, and
    so does `LIMITED`, `SUBMIT` or any other text that merely contains `MIT`."""
    if not isinstance(data, (bytes, bytearray)):
        return 'it is not a byte string'
    try:
        text = bytes(data).decode('utf-8')
    except UnicodeDecodeError:
        return 'it is not valid UTF-8'
    if not text.endswith('\n'):
        return 'it does not end with a line feed'
    paragraphs = text[:-1].split('\n\n')              # never empty
    if paragraphs[0] == 'MIT License':
        paragraphs = paragraphs[1:]
    # the copyright block and the three paragraphs; this is also the only guard in front of `paragraphs[0]`
    if len(paragraphs) != 1 + len(MIT_PARAGRAPHS):
        return 'it has %d paragraphs after the optional title, not the copyright lines and the %d paragraphs of the MIT text' % (
            len(paragraphs), len(MIT_PARAGRAPHS))
    holders = paragraphs[0].split('\n')
    if len(holders) > MIT_MAX_COPYRIGHT_LINES:
        return 'it has %d copyright lines, at most %d are allowed' % (len(holders), MIT_MAX_COPYRIGHT_LINES)
    for line in holders:
        if not COPYRIGHT_LINE.match(line):
            return "the line '%s' is not a copyright line of the closed form COPYRIGHT_LINE" % (
                gate.clean(line[:MIT_PROBLEM_LINE_CHARS]))
    for number, (got, want) in enumerate(zip(paragraphs[1:], MIT_PARAGRAPHS), 1):
        if ' '.join(re.split('[ \n]+', got)) != want:
            return "paragraph %d of the MIT text differs, it starts with the line '%s'" % (
                number, gate.clean(got.split('\n')[0][:MIT_PROBLEM_LINE_CHARS]))
    return None


def is_mit_notice(data):
    """What the refresh requires of an upstream LICENSE and the gate requires again of the committed copy (see
    `mit_notice_problem`). Total: False for anything that is not exactly an MIT notice, never an exception."""
    return mit_notice_problem(data) is None


def read_license(entries, reader, repo=None):
    """The root licence of one doc repository, normalised to LF and one final LF, when it is exactly the MIT notice.
    `repo` (e.g. `sveltejs/ai-tools`) leads the refusal: three of the four repositories name the file `LICENSE`."""
    where = '%s: ' % repo if repo else ''
    names = {path: oid for mode, oid, path in entries if path in LICENSE_NAMES and mode == '100644'}
    for name in LICENSE_NAMES:
        if name in names:
            data = reader.read(names[name], 64 * 1024).replace(b'\r\n', b'\n').rstrip(b'\n') + b'\n'
            decode_utf8(data, name)
            problem = mit_notice_problem(data)
            if problem is not None:
                raise DocsError('%sthe root %s is not an MIT notice: %s' % (where, name, problem))
            return data
    raise DocsError('%sno root LICENSE file' % where)


def run_refresh(inputs, app_lock_bytes, sv_version, *, net, runner, scratch_root, remote_base=None,
                live_check=True, keep_scratch=False, node_version=None, log=None, window=True):
    """C.2 steps 0 to 5. Returns a Refresh; raises DocsError (a rule failed) or CannotCheck (could not check).

    The run date is this process's own UTC clock (`utc_today()`), never an argument: a review date after it is refused
    always, and with `window` (the author's refresh) one more than WINDOW_DAYS before it is refused too. The second
    party's run passes window=False (it may run a few days later) and still refuses a future review date."""
    log = log or (lambda text: None)
    problems = inputs_problems(inputs)
    if problems:
        raise DocsError('; '.join(problems))
    resolved = resolved_versions(app_lock_bytes, sv_version)
    review = inputs['review_date']
    before_text = before_for(review)
    before = parse_time(before_text)
    clock = utc_today()
    _check_run_date(review, clock, window)

    # step 0: source binding (network, GitHub API without authentication)
    log('step 0: binding the sources to upstream')
    bound = _bind_sources(inputs, resolved, net, (before, before_text), review)

    result = Refresh()
    result.review_date, result.run_date = review, clock
    from tools.dashboard import box
    with box.owned_signals():                    # a signal ends the run here, so its caller writes nothing
        scratch, remove = make_scratch(runner, scratch_root)
        try:
            _pipeline(result, inputs, resolved, bound, (before, before_text), scratch, (net, runner),
                      (remote_base, live_check, node_version), log)
        finally:
            if keep_scratch:
                result.notes.append('scratch kept at ' + str(scratch))
            else:
                remove()
    return result


def _check_run_date(review, clock, window):
    """The review date is not after this run's UTC date and, with `window`, within WINDOW_DAYS before it."""
    run_day, day = parse_day(clock), parse_day(review)
    if run_day is None:
        raise DocsError('the system clock gave no usable date')
    if day > run_day:
        raise DocsError('review_date %s is after the UTC date of this run, %s' % (review, clock))
    if window and (run_day - day).days > WINDOW_DAYS:
        raise DocsError('review_date %s is not within %d days before %s' % (review, WINDOW_DAYS, clock))


def _bind_sources(inputs, resolved, net, cut, review):
    """Step 0: the tags resolve to the commits of the inputs, and every source (pnpm too) is at or before the cooldown instant.
    Returns (record, api_hash, times, pnpm_time, dev)."""
    before, before_text = cut
    record, api_hash = source_resolution(net, resolved, inputs['svelte_dev_commit'])
    for key in SOURCE_KEYS:
        if record['sources'][key]['commit'] != inputs['commits'][key]:
            raise DocsError('%s: tag %s resolves to %s, the inputs say %s' % (
                key, record['sources'][key]['tag'], record['sources'][key]['commit'], inputs['commits'][key]))
    dev = record['svelte_dev']
    times = source_registry_times(net, resolved)
    # the one cooldown rule: every source date (the registry time of the version) at or before `before`
    for key in SOURCE_KEYS:
        if parse_time(times[key]) > before:
            raise DocsError('%s: registry time %s is after the cooldown instant %s' % (key, times[key], before_text))
    dev_date = parse_time(dev['date'])
    exempt = gate.cooldown_exception_applies(SVELTE_DEV, dev['commit'], 'sync-docs', review)
    if dev_date > before and not exempt:
        raise DocsError('the svelte.dev commit %s (%s) is inside the cooldown and is not the named exception'
                        % (dev['commit'][:12], dev['date']))
    # pnpm runs the install: its own publish time is under the same rule
    pnpm_time = registry_times(net, 'pnpm', [inputs['pnpm']['version']])[inputs['pnpm']['version']]
    if parse_time(pnpm_time) > before:
        raise DocsError('pnpm %s was published %s, after the cooldown instant %s'
                        % (inputs['pnpm']['version'], pnpm_time, before_text))
    return record, api_hash, times, pnpm_time, dev


def _fetch_sources(inputs, scratch, net, remote_base, log):
    """Step 1 (host, network): the five commits by SHA, objects only; pnpm by tarball hash. Returns (sha_of, bare, trees, pnpm_bin)."""
    sha_of = dict(inputs['commits'])
    sha_of[SVELTE_DEV_NAME] = inputs['svelte_dev_commit']
    repo_of = {key: SOURCE_REPO[key] for key in SOURCE_KEYS}
    repo_of[SVELTE_DEV_NAME] = SVELTE_DEV
    bare = {key: scratch / 'objects' / (key + '.git') for key in sha_of}
    log('step 1: fetching five commits by SHA')
    (scratch / 'objects').mkdir(mode=0o700)
    from tools.dashboard import box
    for key in sha_of:
        box.refuse_when_stopped()
        fetch_commit(bare[key], repo_of[key], sha_of[key], remote_base)
    trees = {key: list_tree(bare[key], sha_of[key]) for key in sha_of}
    pnpm_bin = fetch_pnpm(net, inputs['pnpm']['version'], inputs['pnpm']['tarball_sha512'], scratch / 'pnpm')
    return sha_of, bare, trees, pnpm_bin


def _read_pristine(bare, sha_of, trees):
    """The pristine copies, from git objects, in memory (nothing a box can edit): (raw tag markdown, licence notices, svelte.dev's own rendering)."""
    raw = {}
    licenses = {}
    for key in SOURCE_KEYS:
        topic = SOURCE_TOPIC[key]
        for rel, data in pristine_files(bare[key], sha_of[key], DOCS_SUBDIR, entries=trees[key]).items():
            raw[topic + '/' + rel] = data
        with blob_reader(bare[key]) as reader:
            licenses[LICENSE_PATTERN % key] = read_license(trees[key], reader, SOURCE_REPO[key])
    opt2 = pristine_files(bare[SVELTE_DEV_NAME], sha_of[SVELTE_DEV_NAME], SVELTE_DEV_DOCS, entries=trees[SVELTE_DEV_NAME])
    return raw, licenses, opt2


def _check_pnpm_lock(result, bound, cut, net, source, log):
    """Steps 2 and 3 before any package runs, from git objects: the refusal checks on the svelte.dev commit, then registry time and
    OSV over the pnpm lock's package set. Returns (registry check record, OSV record)."""
    dev = bound[4]
    bare, sha_of, trees, pnpm_version = source
    log('step 2: refusal checks')
    refuse_svelte_dev_tree(bare[SVELTE_DEV_NAME], sha_of[SVELTE_DEV_NAME], pnpm_version, trees[SVELTE_DEV_NAME])
    log('step 3: registry time and OSV for the pnpm lock')
    with blob_reader(bare[SVELTE_DEV_NAME]) as reader:
        oids = {path: oid for mode, oid, path in trees[SVELTE_DEV_NAME]}
        if PNPM_LOCK_FILE not in oids:
            raise DocsError('the svelte.dev commit has no pnpm-lock.yaml')
        pnpm_lock = reader.read(oids[PNPM_LOCK_FILE], 16 * 1024 * 1024)
    pairs = parse_pnpm_lock_packages(pnpm_lock)
    reg = registry_time_check(net, pairs, cut[0], parse_time(dev['date']))
    osv, mal_ids = osv_check(net, pairs, pnpm_lock)
    result.mal, result.mal_ids = osv['mal'], mal_ids
    if mal_ids:
        raise DocsError('OSV reports a MAL- advisory for the pnpm lock (%d); stopping' % len(mal_ids))
    return reg, osv


def _materialise_checkouts(result, scratch, source, log):
    """The checkouts, written from objects; the box mount points are made empty."""
    bare, sha_of, trees = source
    log('materialising the checkouts')
    (scratch / 'src').mkdir(mode=0o755)
    links = gitlinks = 0
    for key in sha_of:
        _, n_links, n_gitlinks = materialize(bare[key], sha_of[key], scratch / 'src' / key, trees[key])
        links += n_links
        gitlinks += n_gitlinks
    if links or gitlinks:
        result.notes.append('%d link entries written as plain files, %d submodule entries skipped' % (links, gitlinks))
    # sync-docs finds its inputs under repos/<name>/; the doc checkouts are mounted there, so the mount points exist
    for name in REPO_LINK.values():
        (scratch / 'src' / SVELTE_DEV_NAME / 'apps' / SVELTE_DEV_NAME / 'repos' / name).mkdir(parents=True, exist_ok=True)
    (scratch / 'src' / SVELTE_DEV_NAME / 'apps' / SVELTE_DEV_NAME / 'content' / 'docs').mkdir(parents=True, exist_ok=True)
    (scratch / 'out').mkdir(mode=0o755)


def _verify_checkouts(scratch, sha_of, trees):
    """Step 5 (host, no network): the tracked blobs of all five checkouts against their commit trees."""
    for key in sha_of:
        bad = verify_checkout(scratch / 'src' / key, trees[key], exact=(key != SVELTE_DEV_NAME))
        if bad:
            raise DocsError('%s: the checkout differs from its commit tree after the boxes: %s' % (key, '; '.join(bad[:5])))


def _pipeline(result, inputs, resolved, bound, cut, scratch, tools, options, log):
    """C.2 steps 1 to 5 after step 0. `bound` is (record, api_hash, times, pnpm_time, dev), `cut` is (before, before_text),
    `tools` is (net, runner), `options` is (remote_base, live_check, node_version)."""
    net, runner = tools
    remote_base, live_check, node_version = options
    sha_of, bare, trees, pnpm_bin = _fetch_sources(inputs, scratch, net, remote_base, log)
    raw, licenses, opt2 = _read_pristine(bare, sha_of, trees)
    reg, osv = _check_pnpm_lock(result, bound, cut, net, (bare, sha_of, trees, inputs['pnpm']['version']), log)
    _materialise_checkouts(result, scratch, (bare, sha_of, trees), log)

    # step 3 (box, network on): the only install form
    log('step 3: pnpm install in a box with the network')
    runner.run('install', scratch, pnpm_bin)
    # step 4 (box, no network): sync-docs, the four doc checkouts read-only, one empty output directory
    log('step 4: sync-docs in a box without the network')
    runner.run('sync', scratch, pnpm_bin)

    # step 5: re-verify, then render
    log('step 5: re-verifying tracked blobs')
    _verify_checkouts(scratch, sha_of, trees)
    one, classes = _render_snapshot(read_output_tree(scratch / 'out'), opt2, raw)
    manifest = build_manifest(one, classes)
    license_hashes = {key: sha256_hex(licenses[LICENSE_PATTERN % key]) for key in SOURCE_KEYS}
    report = build_report(one, classes, license_hashes)
    port = live_port_check(net, opt2) if live_check else offline_port_check(opt2)

    record, api_hash, times, pnpm_time, dev = bound
    lock = {
        'schema': 1, 'review_date': inputs['review_date'], 'before': cut[1],
        'refresh_node': node_version or _node_version(),
        'resolved': resolved,
        'sources': {key: {'repo': SOURCE_REPO[key], 'tag': record['sources'][key]['tag'],
                          'commit': record['sources'][key]['commit'], 'registry_time': times[key]}
                    for key in SOURCE_KEYS},
        'svelte_dev': {'repo': SVELTE_DEV, 'commit': dev['commit'], 'date': dev['date'],
                       'committer': dev['committer_name'], 'verified': dev['verified'], 'reason': dev['reason'],
                       'compare_status': dev['compare_status'], 'behind_by': dev['behind_by']},
        'pnpm': dict(inputs['pnpm'], registry_time=pnpm_time), 'osv': osv, 'registry_time_check': reg,
        'port_check': port, 'licenses': license_hashes,
        'source_resolution_sha256': api_hash, 'manifest_sha256': sha256_hex(manifest),
        'report_sha256': sha256_hex(report),
    }
    result.lock = lock
    result.lock_bytes = pretty_bytes(lock)
    result.report = report
    result.files = dict(one)
    result.files.update(licenses)
    result.files[MANIFEST_FILE] = manifest
    result.files[LOCK_FILE] = result.lock_bytes
    result.reviewed = sorted(p for p, c in classes.items() if c == 'reviewed')


def _render_snapshot(option1_files, opt2, raw):
    """The three renderings (the box output, svelte.dev's own, the raw tag markdown) and the class of each file of the first."""
    sections1, texts1 = render_docs(option1_files, ALL_TOPICS)
    sections2, texts2 = render_docs(opt2, ALL_TOPICS)
    sectionsr, textsr = render_docs(raw, ALL_TOPICS, include_from=raw)
    one = render_files(sections1, texts1)
    two = render_files(sections2, texts2)
    rw = render_files(sectionsr, textsr)
    classes = classify(one, two, rw)
    if not any(p != SECTIONS_FILE for p in one):
        raise DocsError('the rendering holds no pages')
    return one, classes


def _node_version():
    from tools.dashboard import toolchain
    return toolchain.NODE_VERSION


def self_check(result, app_lock_bytes, today=None, window=True):
    """The offline judgment on the refresh's own output, exactly what CI will run (today: this process's UTC date).
    `window` is the author's refresh (the review date must be within WINDOW_DAYS of today); the relock-check from an
    existing lock passes False, as run_refresh does, and still refuses a review date after today. Returns failure messages."""
    tree = gate.MemTree({DOCS_REL + '/' + path: data for path, data in result.files.items()})
    return _gate_check(None, tree, today or utc_today(), window, None, app_lock_bytes)


def write_output(out_dir, result):
    """out_dir/svelte-docs/... and out_dir/refresh-report.json; the directory must be absent or empty. Written with
    O_EXCL, never through a link."""
    out = pathlib.Path(out_dir)
    if out.exists():
        if out.is_symlink() or not out.is_dir() or any(out.iterdir()):
            raise DocsError('the output directory must be absent or empty')
    out.mkdir(mode=0o755, parents=True, exist_ok=True)
    targets = {'svelte-docs/' + path: data for path, data in result.files.items()}
    targets['refresh-report.json'] = result.report
    for rel, data in sorted(targets.items()):
        path = out / rel
        path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, 'wb') as fh:
            fh.write(data)


# --------------------------------------------------------------------------------------------------------
# The second party: the canonical verdict, the re-derivation, and the operator's compare
# --------------------------------------------------------------------------------------------------------

VERDICT_KEYS = ('head_sha', 'lock_sha256', 'mal', 'manifest_sha256', 'report_sha256', 'schema',
                'source_resolution_sha256')
VERDICT_LIMIT = 4096


def verdict_bytes(head_sha, lock_sha256, manifest_sha256, report_sha256, source_resolution_sha256, mal):
    """The one canonical form of the verdict file: sorted keys, no spaces, one LF. Its sha256 is what the second
    session prints as its last line and the operator copies into `compare --verdict-sha256`."""
    return canonical_bytes({'head_sha': head_sha, 'lock_sha256': lock_sha256, 'mal': mal,
                            'manifest_sha256': manifest_sha256, 'report_sha256': report_sha256, 'schema': 1,
                            'source_resolution_sha256': source_resolution_sha256})


def parse_verdict(data):
    """Strict reading of a verdict. Returns (dict, problems); the bytes must be exactly the canonical form."""
    try:
        obj = strict_load(data, VERDICT_LIMIT, 'verdict')
    except DocsError as exc:
        return None, [str(exc)]
    problems = []
    if not isinstance(obj, dict) or set(obj) != set(VERDICT_KEYS):
        return None, ['the verdict must hold exactly the keys ' + ', '.join(VERDICT_KEYS)]
    if type(obj['schema']) is not int or obj['schema'] != 1:
        problems.append('schema must be the integer 1')
    if not isinstance(obj['head_sha'], str) or not HEX40.match(obj['head_sha']):
        problems.append('head_sha must be 40 hex digits')
    for key in ('lock_sha256', 'manifest_sha256', 'report_sha256', 'source_resolution_sha256'):
        if not isinstance(obj[key], str) or not HEX64.match(obj[key]):
            problems.append('%s must be 64 hex digits' % key)
    if obj['mal'] not in ('none', 'HIT'):
        problems.append('mal must be none or HIT')
    if not problems and canonical_bytes(obj) != data:
        problems.append('the verdict is not in the canonical form')
    return obj, problems


def head_values(repo, head):
    """What the PR head commits, read from its git objects (never from text the author wrote). Returns (values, head)."""
    if not isinstance(head, str) or not HEX40.match(head):
        raise DocsError('--head must be a full 40-hex commit SHA')
    git = gate.Git(repo)
    resolved = git.run('rev-parse', '--verify', '--quiet', '--end-of-options', head + '^{commit}').stdout.decode().strip()
    if not HEX40.match(resolved):
        raise CannotCheck('the head does not name a commit')
    if resolved != head:
        raise DocsError('--head %s is not a commit: it peels to %s (a tag object or another name is not a head)'
                        % (head, resolved))
    tree = gate.GitTree(repo, resolved)
    try:
        lock_entry = tree.get(DOCS_REL + '/' + LOCK_FILE)
        manifest_entry = tree.get(DOCS_REL + '/' + MANIFEST_FILE)
        if lock_entry is None or manifest_entry is None:
            raise DocsError('the head has no %s/%s or manifest.json' % (DOCS_REL, LOCK_FILE))
        lock_bytes = tree.read(lock_entry, MAX_LOCK_BYTES)
        manifest_bytes = tree.read(manifest_entry, MAX_MANIFEST_BYTES)
        notices = {}
        for key, name in zip(SOURCE_KEYS, LICENSE_FILES):         # the licence files as the head commits them (None: absent)
            entry = tree.get(DOCS_REL + '/' + name)
            try:
                notices[key] = tree.read(entry, MAX_PAGE_BYTES) if entry is not None and entry.mode == '100644' else None
            except gate.CannotCheck:
                notices[key] = None
    finally:
        tree.close()
    lock = strict_load(lock_bytes, MAX_LOCK_BYTES, LOCK_FILE)
    problems = lock_problems(lock)
    if problems:
        raise DocsError('the head lock is malformed: ' + '; '.join(problems[:3]))
    return {'head_sha': resolved, 'lock_sha256': sha256_hex(lock_bytes), 'mal': lock['osv']['mal'],
            'manifest_blob_sha256': sha256_hex(manifest_bytes), 'manifest_sha256': lock['manifest_sha256'],
            'report_sha256': lock['report_sha256'], 'licenses': dict(lock['licenses']),
            'manifest_bytes': manifest_bytes, 'notices': notices,
            'source_resolution_sha256': lock['source_resolution_sha256']}, resolved


def licence_reasons(values):
    """Why the head's licence files and report hash are not what the second party's report covers (empty: they are).
    The report hash must be the one the head's own manifest entries and the licence files' real hashes imply, so an
    author who edits a licence file (or a manifest entry) cannot keep the honest report hash the second party
    reproduces; and every licence file must be the MIT notice, not merely hash to what the lock says."""
    reasons = []
    actual = {}
    for key, name in zip(SOURCE_KEYS, LICENSE_FILES):
        data = values['notices'].get(key)
        if data is None:
            reasons.append('the head has no regular file ' + name)
            continue
        actual[key] = sha256_hex(data)
        if actual[key] != values['licenses'][key]:
            reasons.append('%s is not the notice the lock records (sha256 differs)' % name)
        problem = mit_notice_problem(data)
        if problem is not None:
            reasons.append('%s is not the MIT notice: %s' % (name, problem))
    if len(actual) == len(SOURCE_KEYS):
        try:
            derived = derived_report_sha256(values['manifest_bytes'], actual)
        except DocsError as exc:
            reasons.append('manifest.json at the head: ' + clean(exc))
        else:
            if derived != values['report_sha256']:
                reasons.append('report_sha256 at the head is not the hash of the report that manifest.json and the licence '
                               'files imply (%s)' % derived)
    return reasons


def _read_verdict(verdict_path, verdict_sha256, lines, reasons):
    """The parsed verdict file, or None; the file's hash against the operator's goes to `lines` and `reasons`."""
    try:
        data = read_regular_file(verdict_path, VERDICT_LIMIT)
    except DocsError as exc:
        reasons.append('verdict file: ' + clean(exc))
        return None
    actual = sha256_hex(data)
    lines.append('verdict file sha256 %s' % actual)
    lines.append('operator\'s hash      %s' % clean(verdict_sha256))
    if verdict_sha256 != actual:
        reasons.append('the verdict file\'s sha256 differs from the hash copied from the second session')
    verdict, problems = parse_verdict(data)
    reasons.extend('verdict: ' + p for p in problems)
    return verdict


def _compare_verdict(verdict, values, lines, reasons):
    """The verdict's values against the ones the head commits."""
    # the verdict file was written by another session: whatever it holds is data, printed ascii-escaped, never raw
    lines.append('verdict head SHA    %s' % clean(verdict['head_sha']))
    lines.append('verdict lock sha256 %s' % clean(verdict['lock_sha256']))
    if verdict['head_sha'] != values['head_sha']:
        reasons.append('the verdict was made for another head')
    if verdict['lock_sha256'] != values['lock_sha256']:
        reasons.append('the verdict was made for another lock')
    for key in ('manifest_sha256', 'report_sha256', 'source_resolution_sha256'):
        lines.append('%-20s head %s  verdict %s' % (key, values[key], clean(verdict[key])))
        if verdict[key] != values[key]:
            reasons.append('%s differs' % key)
    lines.append('%-20s head %s  verdict %s' % ('mal', values['mal'], clean(verdict['mal'])))
    if verdict['mal'] != 'none' or values['mal'] != 'none':
        reasons.append('mal=HIT')


def compare(repo, head, verdict_path, verdict_sha256):
    """The operator's merge command. Returns (equal, lines). `equal` is True only when the verdict file hashes to the
    value the operator copied from the second session's screen, is canonical, names this head and this lock, and every
    value equals the one the head commits; and the OSV result is none."""
    lines = []
    reasons = []
    try:
        values, _ = head_values(repo, head)
    except (DocsError, CannotCheck, gate.CannotCheck) as exc:
        return False, ['head: ' + clean(exc), EQUAL_NO]
    lines.append('head (git objects)  %s' % values['head_sha'])
    lines.append('head lock sha256    %s' % values['lock_sha256'])
    if not isinstance(verdict_sha256, str) or not HEX64.match(verdict_sha256):
        reasons.append('--verdict-sha256 is missing or is not 64 hex digits (copy it from the second session\'s screen)')
    verdict = _read_verdict(verdict_path, verdict_sha256, lines, reasons)
    if verdict is not None:
        _compare_verdict(verdict, values, lines, reasons)
    if values['manifest_blob_sha256'] != values['manifest_sha256']:
        reasons.append('sha256(manifest.json) at the head is not the lock\'s manifest_sha256')
    reasons.extend(licence_reasons(values))
    for reason in reasons:
        lines.append('reason: ' + clean(reason))
    equal = not reasons
    lines.append('equal=' + ('yes' if equal else 'NO'))
    return equal, lines


def rederive(repo, head, verdict_out, *, net, runner, scratch_root, sv_version, remote_base=None,
             live_check=True, keep_scratch=False, node_version=None, log=None):
    """The second party's run, from main's svelte_docs.py: starts from the PR head's lock and app lock (git objects),
    derives the tags itself, fetches by SHA into its own scratch with its own pnpm store, and writes the verdict file
    of what it computed. Returns (verdict bytes, Refresh)."""
    values, resolved = head_values(repo, head)
    tree = gate.GitTree(repo, resolved)
    try:
        lock_bytes = tree.read(tree.get(DOCS_REL + '/' + LOCK_FILE), MAX_LOCK_BYTES)
        app_entry = tree.get(APP_LOCK_REL)
        if app_entry is None:
            raise DocsError('the head has no app lock')
        app_lock = tree.read(app_entry, 32 * 1024 * 1024)
    finally:
        tree.close()
    inputs = inputs_from_lock(strict_load(lock_bytes, MAX_LOCK_BYTES, LOCK_FILE))
    result = run_refresh(inputs, app_lock, sv_version, net=net, runner=runner, scratch_root=scratch_root,
                         remote_base=remote_base, live_check=live_check, keep_scratch=keep_scratch,
                         node_version=node_version, log=log, window=False)
    data = verdict_bytes(resolved, values['lock_sha256'], sha256_hex(result.files[MANIFEST_FILE]),
                         sha256_hex(result.report), result.lock['source_resolution_sha256'], result.mal)
    path = pathlib.Path(verdict_out)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as fh:
        fh.write(data)
    return data, result


# --------------------------------------------------------------------------------------------------------
# check, resolve, and the command line
# --------------------------------------------------------------------------------------------------------

def tree_from_directory(directory):
    """A svelte-docs directory (lstat walk, no link followed) as a MemTree rooted at apps/dashboard/svelte-docs/."""
    files = {}
    base = pathlib.Path(directory)
    stack = [(base, '')]
    while stack:
        current, rel = stack.pop()
        for name in sorted(os.listdir(str(current))):
            path = current / name
            info = os.lstat(str(path))
            child = rel + name
            if stat.S_ISDIR(info.st_mode):
                stack.append((path, child + '/'))
            elif stat.S_ISREG(info.st_mode):
                if len(files) > MAX_FILES + 50:
                    raise DocsError('too many files in ' + ascii(str(directory)))
                files[DOCS_REL + '/' + child] = read_regular_file(path, MAX_PAGE_BYTES + 1)
            else:
                files[DOCS_REL + '/' + child] = ('120000', b'link')
    return gate.MemTree(files)


def print_lines(lines, out=None):
    out = out or sys.stdout
    for line in lines:
        out.write(line + '\n')
    out.flush()


def make_runner():
    """The runner of the real refresh boxes over the verified Node runtime, userspace image and confined egress relay."""
    from tools.dashboard import box
    with box_refusals():
        toolchain = box.import_lane('toolchain')
        try:
            base = pathlib.Path(os.path.realpath(str(toolchain.persistent_dir())))
            node_root = pathlib.Path(os.path.realpath(str(toolchain.node_dir())))
        except toolchain.CheckError as exc:
            raise DocsError('toolchain: %s' % clean(exc))
        box.refuse_in_sandbox(base, node_root)
        image_id = box.verified_image('userspace')
        return BoxRunner(node_root, image_id, persistent=base)


def default_scratch_root():
    """Only used with a runner that has no persistent directory (tests); the real runner uses box.new_scratch."""
    return os.path.join(gate.account_home(), '.cache', 'oc-dashboard-docs')


def refuse_in_sandbox(*paths):
    try:
        gate.refuse_under_sandbox([str(p) for p in paths if p is not None])
    except gate.CannotCheck as exc:
        raise DocsError(str(exc))


def utc_today():
    return datetime.datetime.now(datetime.timezone.utc).date().isoformat()


class _ParserExit(Exception):
    """argparse wanted to end the program (a usage error, `--help`): `status` is the exit status it asked for."""

    def __init__(self, status):
        super().__init__(status)
        self.status = status


class _Parser(argparse.ArgumentParser):
    """argparse with its exit turned into an exception of its own, so that main() converts the status without catching SystemExit
    (the messages are written exactly as argparse writes them; sub-parsers are of this class too)."""

    def exit(self, status=0, message=None):
        if message:
            self._print_message(message, sys.stderr)
        raise _ParserExit(status)


def build_parser():
    p = _Parser(prog='svelte_docs.py', description=__doc__.split('\n')[0])
    sub = p.add_subparsers(dest='command')

    r = sub.add_parser('resolve', help='step 0 only: derive the tags, resolve them, print an inputs file')
    r.add_argument('--app-lock', required=True)
    r.add_argument('--sv-version')
    r.add_argument('--svelte-dev-commit', required=True)
    r.add_argument('--pnpm-version', required=True)
    r.add_argument('--review-date')

    f = sub.add_parser('refresh', help='C.2: the boxed refresh (operator machine)')
    f.add_argument('--lock')
    f.add_argument('--inputs')
    f.add_argument('--app-lock', required=True)
    f.add_argument('--out', required=True)
    f.add_argument('--sv-version')
    f.add_argument('--scratch', help=argparse.SUPPRESS)
    f.add_argument('--keep-scratch', action='store_true')
    f.add_argument('--no-live-check', action='store_true')
    f.add_argument('--require-identical', action='store_true')
    f.add_argument('--remote-base', help=argparse.SUPPRESS)

    d = sub.add_parser('rederive', help='the second party\'s run: writes the verdict file')
    d.add_argument('--repo', required=True)
    d.add_argument('--head', required=True)
    d.add_argument('--verdict-out', required=True)
    d.add_argument('--sv-version')
    d.add_argument('--scratch', help=argparse.SUPPRESS)
    d.add_argument('--keep-scratch', action='store_true')
    d.add_argument('--no-live-check', action='store_true')
    d.add_argument('--remote-base', help=argparse.SUPPRESS)

    c = sub.add_parser('check', help='the offline judgment of gate.py svelte-docs; or print a refresh report')
    c.add_argument('--repo')
    c.add_argument('--rev')
    c.add_argument('--dir')
    c.add_argument('--app-lock')
    c.add_argument('--today', help='tests only: the system clock is used by default')
    c.add_argument('--base-rev')
    c.add_argument('--no-window', action='store_true')
    c.add_argument('--refresh-report')
    c.add_argument('--lock')

    k = sub.add_parser('compare', help='the operator\'s merge command for a snapshot PR')
    k.add_argument('--repo', required=True)
    k.add_argument('--head', required=True)
    k.add_argument('--verdict', required=True)
    k.add_argument('--verdict-sha256')
    return p


def cmd_resolve(args):
    app = read_regular_file(args.app_lock, 32 * 1024 * 1024)
    resolved = resolved_versions(app, sv_version_from(args.sv_version))
    net = Net()
    record, api_hash = source_resolution(net, resolved, args.svelte_dev_commit)
    if not PNPM_VERSION_RE.match(args.pnpm_version):
        raise DocsError('--pnpm-version must be x.y.z')
    packument = fetch_json(net, registry_url('pnpm'))
    dist = packument.get('versions', {}).get(args.pnpm_version, {}).get('dist', {}) if isinstance(packument, dict) else {}
    integrity = dist.get('integrity', '') if isinstance(dist, dict) else ''
    if not (isinstance(integrity, str) and integrity.startswith('sha512-')):
        raise DocsError('the registry has no sha512 integrity for pnpm@' + args.pnpm_version)
    sha512 = base64.b64decode(integrity[len('sha512-'):]).hex()
    inputs = {'commits': {key: record['sources'][key]['commit'] for key in SOURCE_KEYS},
              'pnpm': {'tarball_sha512': sha512, 'version': args.pnpm_version},
              'review_date': args.review_date or utc_today(), 'svelte_dev_commit': args.svelte_dev_commit}
    sys.stdout.write(pretty_bytes(inputs).decode())
    sys.stderr.write('source_resolution_sha256=%s\n' % api_hash)
    return 0


def cmd_refresh(args):
    if bool(args.lock) == bool(args.inputs):
        raise DocsError('give exactly one of --lock and --inputs')
    scratch_root = args.scratch or default_scratch_root()
    refuse_in_sandbox(REPO_ROOT, __file__, os.getcwd(), scratch_root, args.out)
    if args.require_identical and not args.lock:
        raise DocsError('--require-identical is the relock-check of an existing lock: it needs --lock')
    if args.lock:
        lock_bytes_in = read_regular_file(args.lock, MAX_LOCK_BYTES)
        inputs = inputs_from_lock(strict_load(lock_bytes_in, MAX_LOCK_BYTES, 'the lock'))
    else:
        lock_bytes_in = None
        inputs = read_json_file(args.inputs, MAX_LOCK_BYTES, 'the inputs')
    app_lock = read_regular_file(args.app_lock, 32 * 1024 * 1024)
    # Only the relock-check (`--lock ... --require-identical`: rerun and require a byte-identical lock, which may be days
    # after the review date) has no window. Every other refresh writes what CI will judge with the 3-day window, so a
    # stale one fails here, before the boxes run, never after them with output that CI refuses.
    window = not args.require_identical
    result = run_refresh(inputs, app_lock, sv_version_from(args.sv_version), net=Net(), runner=make_runner(),
                         scratch_root=scratch_root, remote_base=args.remote_base, window=window,
                         live_check=not args.no_live_check, keep_scratch=args.keep_scratch, log=lambda t: print(t, flush=True))
    problems = self_check(result, app_lock, window=window)
    if problems:
        raise DocsError('the output does not pass the offline check: ' + '; '.join(problems[:5]))
    if args.require_identical and lock_bytes_in is not None and lock_bytes_in != result.lock_bytes:
        raise DocsError('relock-check: the refreshed lock differs from the input lock')
    write_output(args.out, result)
    for note in result.notes:
        print(NOTICE_PREFIX + clean(note))
    print('manifest_sha256=' + result.lock['manifest_sha256'])
    print('report_sha256=' + result.lock['report_sha256'])
    print('source_resolution_sha256=' + result.lock['source_resolution_sha256'])
    print('files=%d reviewed=%d' % (len(result.files), len(result.reviewed)))
    print(summary_block(result.reviewed))
    return 0


def cmd_rederive(args):
    scratch_root = args.scratch or default_scratch_root()
    refuse_in_sandbox(REPO_ROOT, __file__, os.getcwd(), scratch_root, args.repo, args.verdict_out)
    if not HEX40.match(args.head):
        raise DocsError('--head must be a 40-hex commit SHA')
    data, result = rederive(args.repo, args.head, args.verdict_out, net=Net(), runner=make_runner(),
                            scratch_root=scratch_root, sv_version=sv_version_from(args.sv_version),
                            remote_base=args.remote_base, live_check=not args.no_live_check,
                            keep_scratch=args.keep_scratch, log=lambda t: print(t, flush=True))
    for note in result.notes:
        print(NOTICE_PREFIX + clean(note))
    print('review_date=%s run_date=%s' % (result.review_date, result.run_date))
    parsed, _ = parse_verdict(data)
    for key in sorted(parsed):
        print('%s=%s' % (key, parsed[key]))
    print('verdict_sha256=' + sha256_hex(data), flush=True)      # the last line: the operator copies this hash
    return 0


def _check_refresh_report(args):
    """`check --refresh-report`: the report is canonical, matches the lock's hash when a lock is given, and lists its reviewed pages."""
    data = read_regular_file(args.refresh_report, MAX_MANIFEST_BYTES)
    report = strict_load(data, MAX_MANIFEST_BYTES, 'the report')
    if not isinstance(report, dict) or not isinstance(report.get('files'), list) or canonical_bytes(report) != data:
        raise DocsError('the report is not in the canonical form')
    if args.lock:
        lock = strict_load(read_regular_file(args.lock, MAX_LOCK_BYTES), MAX_LOCK_BYTES, 'the lock')
        if not isinstance(lock, dict) or lock.get('report_sha256') != sha256_hex(data):
            raise DocsError('the report\'s sha256 is not the lock\'s report_sha256')
    paths = sorted(e['path'] for e in report['files'] if isinstance(e, dict) and e.get('class') == 'reviewed')
    print(summary_block(paths))
    return 0


def cmd_check(args):
    if args.refresh_report:
        return _check_refresh_report(args)
    if bool(args.dir) == bool(args.repo):
        raise DocsError('give --repo (with --rev) or --dir')
    today = None if args.no_window else (args.today or utc_today())
    notices = []
    reviewed = []
    if args.dir:
        if not args.app_lock:
            raise DocsError('--dir needs --app-lock')
        tree = tree_from_directory(args.dir)
        failures = gate_check(None, tree=tree, today=today, notices=notices, reviewed=reviewed,
                              app_lock=read_regular_file(args.app_lock, 32 * 1024 * 1024))
    else:
        refuse_in_sandbox(args.repo)
        failures = gate_check(args.repo, rev=args.rev, today=today, base_rev=args.base_rev, notices=notices,
                              reviewed=reviewed)
    for line in failures:
        print('FAIL SD-GATE-CHECK %s: %s' % (ascii(DOCS_REL), line))
    for line in notices:
        print(NOTICE_PREFIX + line)
    if reviewed:
        print(summary_block(reviewed))
    return 1 if failures else 0


def cmd_compare(args):
    refuse_in_sandbox(args.repo)
    equal, lines = compare(args.repo, args.head, args.verdict, args.verdict_sha256)
    print_lines(lines)
    return 0 if equal else 1


def _say_stopped(text):
    """The last line after a signal. When the terminal is gone the streams are closed: Python's own flush at the exit would change the status."""
    for stream, line in ((sys.stdout, ''), (sys.stderr, text)):
        try:
            stream.write(line)
            stream.flush()
        except OSError:
            with contextlib.suppress(OSError):
                stream.close()


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    from tools.dashboard import box
    try:
        args = parser.parse_args(argv)
    except _ParserExit as exc:
        return 2 if exc.status else 0
    handlers ={'resolve': cmd_resolve, 'refresh': cmd_refresh, 'rederive': cmd_rederive, 'check': cmd_check,
                'compare': cmd_compare}
    if args.command not in handlers:
        parser.print_usage(sys.stderr)
        return 2
    try:
        path_names = ('app_lock', 'lock', 'inputs', 'out', 'scratch', 'repo', 'verdict_out', 'dir', 'refresh_report', 'verdict')
        values = vars(args)
        refuse_in_sandbox(REPO_ROOT, __file__, os.getcwd(), *(values.get(name) for name in path_names))
        return handlers[args.command](args)
    except box.Stopped as exc:
        _say_stopped('svelte_docs.py: %s\n' % clean(exc))
        return exc.status
    except DocsError as exc:
        print('svelte_docs.py: refused: %s' % clean(exc), file=sys.stderr)
        if args.command == 'compare':
            print(EQUAL_NO)
        return 1
    except (CannotCheck, gate.CannotCheck, OSError) as exc:
        print('svelte_docs.py: could not check: %s' % clean(exc), file=sys.stderr)
        if args.command == 'compare':
            print(EQUAL_NO)
        return 2


def _subprocess_error():
    from tools.dashboard import box
    return box.SubprocessError


if __name__ == '__main__':
    sys.exit(main())
