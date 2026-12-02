#!/usr/bin/python3 -I -B
"""Pre-install lock reviewer for the dashboard application (Gate 1 r11, step 3 and Appendix A).

Run as `/usr/bin/python3 -I -B tools/dashboard/lock_review.py {--offline | --online | --r-check} ...`.
Exit 0 pass, 1 BLOCK (rule IDs printed), 2 could not check (a service is unreachable, an input is
unreadable, the registry key list changed). Standard library only; nothing is imported from tools/ci.

Rule classes (Appendix A):
  S  structure of the lock, the stamp and the policy; offline; whole lock; every pull request; no
     exception can clear one. They compare dates (exception expiry, the stamp window) with the `--today`
     argument; this module never asks the system for the time.
  L  registry and OSV data; judged only with --online (a pull request that changes package.json or the
     lock) and then on the delta against the base lock only; an expiring policy exception can clear only
     the age, licence and deprecated-direct rules, each bound to its fixed reason.
  R  the resolution check: the lock re-resolved by the pinned npm is byte-identical and `npm ls --all
     --package-lock-only` exits 0. npm runs in a box elsewhere; --r-check compares what it produced.
  INFORM  findings that are not blocks; written by --inform-out to a file outside the repository.

`--ci` prints generic rule IDs and fixed text only (never a registry-supplied string, never an advisory
class); `--explain` and `--full` are local only and refuse when GITHUB_ACTIONS is set.
"""

import argparse
import base64
import concurrent.futures
import datetime
import hashlib
import json
import math
import os
import pathlib
import posixpath
import pwd
import re
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.append(str(REPO_ROOT))

SCRIPT = pathlib.Path(__file__).resolve()

# ---------------------------------------------------------------------------------------
# Constants (never read from a data file: a data PR cannot widen them)
# ---------------------------------------------------------------------------------------

REGISTRY = 'https://registry.npmjs.org'
OSV = 'https://api.osv.dev'
USER_AGENT = 'dashboard-lock-review/1'
ALLOWED_HOSTS = ('registry.npmjs.org', 'api.osv.dev')
KEYS_URL = REGISTRY + '/-/npm/v1/keys'

PACKAGE_NAME = 'package.json'
LOCK_NAME = 'package-lock.json'
POLICY_NAME = 'review-policy.json'
STAMP_NAME = 'package-lock.review.json'
NAME_AT_VERSION = '%s@%s'
REGISTRY_DETAIL = 'registry %s'

MIN_AGE_DAYS = 7
WINDOW_DAYS = 3          # a T pull request: today - 3 d <= stamp.review_date <= today
EXPIRY_DAYS = 30         # an exception expires at most this long after the pull request date
LOCK_LIMIT = 32 * 1024 * 1024
SMALL_LIMIT = 1024 * 1024
PACKUMENT_LIMIT = 64 * 1024 * 1024
OSV_LIMIT = 16 * 1024 * 1024
OSV_BATCH = 500
HTTP_TIMEOUT = 30
FETCH_WORKERS = 8

# The only exceptions that exist: rule -> its fixed reason word. Anything else is rejected.
# The blanket licence allowlist is code, not data: a pull request cannot widen it, not even a policy-only one. A licence outside it is
# accepted only by an exception record for one exact name@version with an expiry (rule `licence`, reason `licence-reviewed`).
LICENCES = ('0BSD', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'BlueOak-1.0.0', 'CC-BY-4.0', 'CC0-1.0', 'ISC', 'MIT', 'MPL-2.0', 'Python-2.0')
EXCEPTION_REASONS = {'age': 'fix-forward', 'licence': 'licence-reviewed', 'deprecated-direct': 'deprecation-accepted'}
EXCEPTION_RULE_IDS = {'age': 'L-AGE', 'licence': 'L-LICENCE', 'deprecated-direct': 'L-DEPRECATED'}

NAME_RE = re.compile(r'(?:@[A-Za-z0-9][A-Za-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*')
VERSION_RE = re.compile(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'
                        r'(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?')
DATE_RE = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}')
BEFORE_RE = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T00:00:00Z')
STAMP_TIME_RE = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z')
REG_TIME_RE = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z')
HEX64_RE = re.compile(r'[0-9a-f]{64}')
INTEGRITY_RE = re.compile(r'sha512-[A-Za-z0-9+/]{86}==')
SPDX_ID_RE = re.compile(r'[A-Za-z0-9.+-]+')
KEYID_RE = re.compile(r'SHA256:[A-Za-z0-9+/]{43}')
NAME_GLOB_CHARS = set('*?[]{}!^~<>=|, ')

LOCK_TOP_KEYS = ('name', 'version', 'lockfileVersion', 'requires', 'packages')
COUNT_KEYS = ('packages', 'dev', 'optional', 'peer', 'dev_optional', 'has_install_script')
STAMP_KEYS = ('schema', 'lock_sha256', 'before', 'review_date', 'min_age_days', 'npm', 'node', 'reviewer_sha256',
              'policy_sha256', 'counts', 'exceptions', 'exclude_values', 'acknowledged_names', 'inform_sha256',
              'inform_counts', 'osv_queried')
INFORM_COUNT_KEYS = ('new_names', 'changed_entries', 'other')
POLICY_KEYS = ('schema', 'licences', 'registry_keys', 'exceptions')
REGISTRY_KEY_FIELDS = ('keyid', 'keytype', 'scheme', 'key', 'expires')
RECORD_KEYS = ('name', 'version', 'rule', 'reason', 'expiry')


# ---------------------------------------------------------------------------------------
# Rules, findings, report
# ---------------------------------------------------------------------------------------

RULES = {}


def rule(rule_id, text):
    """Register a rule ID with its fixed text (the only text `--ci` prints). A meta-test requires a negative test for each."""
    if rule_id in RULES:
        raise ValueError('duplicate rule id ' + rule_id)
    RULES[rule_id] = text
    return rule_id


S_LOCK_PARSE = rule('S-LOCK-PARSE', 'the lock is not strict JSON (UTF-8, no duplicate keys) or not an object')
S_LOCK_VERSION = rule('S-LOCK-VERSION', 'lockfileVersion is not 3')
S_LOCK_SHAPE = rule('S-LOCK-SHAPE', 'the lock has a top-level key other than name, version, lockfileVersion, requires and packages (a dependencies section included), or no packages object with a root entry')
S_LOCK_KEY = rule('S-LOCK-KEY', 'a package key is not "" or node_modules/<valid-name> (nested paths allowed)')
S_LOCK_CASE = rule('S-LOCK-CASE', 'two package keys differ only in case')
S_ENTRY_VERSION = rule('S-ENTRY-VERSION', 'an entry has no exact x.y.z[-pre] version')
S_ENTRY_KIND = rule('S-ENTRY-KIND', 'a link, alias, inBundle, bundled, git, file or URL entry')
S_ENTRY_RESOLVED = rule('S-ENTRY-RESOLVED', 'resolved is not exactly https://registry.npmjs.org/<name>/-/<base>-<version>.tgz')
S_ENTRY_INTEGRITY = rule('S-ENTRY-INTEGRITY', 'integrity is missing or not exactly one sha512')
S_STAMP_MISSING = rule('S-STAMP-MISSING', 'a lock without a stamp, or a stamp without a lock')
S_STAMP_FORMAT = rule('S-STAMP-FORMAT', 'the stamp is not well-formed (closed key set, types, dates, hashes)')
S_STAMP_LOCK = rule('S-STAMP-LOCK', 'the sha256 of the lock differs from the stamp')
S_STAMP_BEFORE = rule('S-STAMP-BEFORE', 'before is not exactly 00:00Z of the review date minus 7 days (or differs from --before)')
S_STAMP_COUNTS = rule('S-STAMP-COUNTS', 'the stamp counts differ from the lock')
S_STAMP_WINDOW = rule('S-STAMP-WINDOW', 'on a pull request that changes the lock, package.json or the stamp, the review date is not within 3 days before today')
S_STAMP_EXC = rule('S-STAMP-EXC', 'a stamp exception differs from the policy record, is absent from the policy while still in force, or had expired when it was used')
S_STAMP_EXCLUDE = rule('S-STAMP-EXCLUDE', 'an exclude value is not the exact name of an age exception recorded in the stamp')
S_STAMP_NAMES = rule('S-STAMP-NAMES', 'a new package name is not acknowledged in the stamp, or an acknowledged name is not in the lock')
S_POLICY_FORMAT = rule('S-POLICY-FORMAT', 'the policy is not well-formed (closed key set, licence list)')
S_POLICY_KEYS = rule('S-POLICY-KEYS', 'a registry key is malformed, its keyid is not the fingerprint of its key material, or the list is empty')
S_POLICY_EXC = rule('S-POLICY-EXC', 'an exception record is malformed, for a rule that cannot be excepted, paired with the wrong reason, a range or glob, or a duplicate')
L_STAMP_UNUSED = rule('L-STAMP-UNUSED', 'the stamp records an exception this review did not use')
S_POLICY_BASE = rule('S-POLICY-BASE', 'the base policy is not well-formed, so the head policy cannot be judged against it')
S_POLICY_WIDEN = rule('S-POLICY-WIDEN', 'the head policy adds a licence to the blanket allowlist (any pull request), or adds registry keys or exceptions beyond the base policy in a pull request that also changes the lock, stamp or package.json')
S_STAMP_ONLY = rule('S-STAMP-ONLY', 'a stamp-only change may refresh dates and hashes but not add exceptions, exclude values or acknowledged names to the base stamp')
S_POLICY_EXPIRY = rule('S-POLICY-EXPIRY', 'an exception expires more than 30 days after the pull request date')
R_RESOLVE = rule('R-RESOLVE', 'the lock re-resolved from itself is not byte-identical')
R_LS = rule('R-LS', 'npm ls --all --package-lock-only exits non-zero')
L_REGISTRY = rule('L-REGISTRY', 'the package or version is not in the registry')
L_INTEGRITY = rule('L-INTEGRITY', 'integrity differs from the registry')
L_RESOLVED = rule('L-RESOLVED', 'resolved differs from the registry tarball URL')
L_BUNDLE = rule('L-BUNDLE', 'the manifest declares bundleDependencies')
L_SIGNATURE = rule('L-SIGNATURE', 'a registry signature is missing, from an unknown or expired key, or does not verify')
L_SCRIPTS = rule('L-SCRIPTS', 'hasInstallScript differs from the registry manifest')
L_ALLOWSCRIPTS = rule('L-ALLOWSCRIPTS', 'a package with an install script is not recorded false in allowScripts')
L_PLATFORM = rule('L-PLATFORM', 'os, cpu, libc, bin, engines, license, optionalDependencies or deprecated differs from the registry')
L_AGE = rule('L-AGE', 'published after the stamp before date')
L_PRERELEASE = rule('L-PRERELEASE', 'a prerelease version (only an age exception for this exact version clears it)')
L_TIME = rule('L-TIME', 'the registry has no usable publish time for the version')
L_ADVISORY = rule('L-ADVISORY', 'advisory rule')
L_PROVENANCE = rule('L-PROVENANCE', 'provenance was present on the previous reviewed version and is not on this one')
L_PUBLISHER = rule('L-PUBLISHER', 'the publisher changed on a native package without provenance')
L_LICENCE = rule('L-LICENCE', 'the licence is not on the allowlist')
L_DEPRECATED = rule('L-DEPRECATED', 'a deprecated direct dependency')
L_EXC_UNRECORDED = rule('L-EXC-UNRECORDED', 'an exception used by this lock is not recorded in the stamp')
L_INPUT = rule('L-INPUT', 'package.json is required to judge install scripts and direct dependencies')


class Finding:
    __slots__ = ('rule', 'key', 'subject', 'detail')

    def __init__(self, rule_id, key='', subject='', detail=''):
        self.rule = rule_id
        self.key = key
        self.subject = subject
        self.detail = detail


def clean(text, limit=160):
    text = ascii(str(text))[1:-1]
    return text if len(text) <= limit else text[:limit] + '...'


class Report:
    def __init__(self):
        self.findings = []
        self.notices = []
        self.unchecked = []

    def fail(self, rule_id, key='', subject='', detail=''):
        if rule_id not in RULES:
            raise ValueError('unregistered rule id ' + rule_id)
        self.findings.append(Finding(rule_id, key, subject, detail))

    def notice(self, text):
        self.notices.append(str(text))

    def cannot(self, text):
        self.unchecked.append(str(text))

    def ids(self):
        return sorted({f.rule for f in self.findings})

    def exit_code(self):
        if self.findings:
            return 1
        if self.unchecked:
            return 2
        return 0

    @staticmethod
    def _location(f, ci, base_nvs):
        """(where, extra) of one finding's line."""
        if f.rule.startswith(('L-', 'R-')):
            if ci and f.subject and f.subject in base_nvs:
                return '-', ' (run --explain locally)'
            if f.subject:
                return clean(f.subject), ''
            return clean(f.key) or '-', ''
        return clean(f.key or f.subject) or '-', ''

    def lines(self, ci=True, explain=False, base_nvs=frozenset()):
        out = []
        for f in self.findings:
            where, extra = self._location(f, ci, base_nvs)
            line ='FAIL %s %s: %s%s' % (f.rule, where, RULES[f.rule], extra)
            if explain and f.detail:
                line += ' [' + clean(f.detail, 400) + ']'
            out.append(line)
        for text in self.notices:
            out.append('NOTICE ' + clean(text, 300))
        for text in self.unchecked:
            out.append('CANNOT-CHECK ' + clean(text, 300))
        return out


class CannotCheck(Exception):
    """An input or a service could not be read: exit 2, never skip and pass."""


class Unreachable(CannotCheck):
    """The registry or OSV could not be reached or answered something that is not what the API returns."""


# ---------------------------------------------------------------------------------------
# Small parsers
# ---------------------------------------------------------------------------------------

def strict_json(data, limit):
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

    try:
        return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)
    except RecursionError:
        raise ValueError('nesting too deep')


def parse_date(text):
    if not isinstance(text, str) or not DATE_RE.fullmatch(text):
        raise ValueError('not YYYY-MM-DD')
    return datetime.date.fromisoformat(text)


def before_for(review_date):
    """00:00Z of the review date minus 7 days, in the exact form the stamp carries."""
    d = parse_date(review_date) - datetime.timedelta(days=MIN_AGE_DAYS)
    return d.isoformat() + 'T00:00:00Z'


def parse_registry_time(text):
    if not isinstance(text, str) or not REG_TIME_RE.fullmatch(text):
        return None
    try:
        return datetime.datetime.fromisoformat(text[:-1] + '+00:00')
    except ValueError:
        return None


def parse_before(text):
    return datetime.datetime.fromisoformat(text[:-1] + '+00:00')


def semver_key(version):
    m = VERSION_RE.fullmatch(version or '')
    if not m:
        return None
    core = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    pre = m.group(4)
    if pre is None:
        return core, (1,)
    ids = []
    for part in pre[1:].split('.'):
        ids.append((0, int(part), '') if part.isdigit() else (1, 0, part))
    return core, (0, tuple(ids))


def valid_name(name):
    return isinstance(name, str) and len(name) <= 214 and bool(NAME_RE.fullmatch(name)) \
        and name not in ('node_modules', 'favicon.ico')


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def package_names(key):
    """The package names along a lock key (outermost first), or None when the key is not node_modules/<valid-name>(/node_modules/...)."""
    parts = key.split('/')
    i = 0
    names = []
    while i < len(parts):
        if parts[i] != 'node_modules' or i + 1 >= len(parts):
            return None
        i += 1
        if parts[i].startswith('@'):
            if i + 1 >= len(parts):
                return None
            name = parts[i] + '/' + parts[i + 1]
            i += 2
        else:
            name = parts[i]
            i += 1
        if not valid_name(name):
            return None
        names.append(name)
    return names or None


def canonical_resolved(name, version):
    return '%s/%s/-/%s-%s.tgz' % (REGISTRY, name, name.split('/')[-1], version)


# ---------------------------------------------------------------------------------------
# ECDSA P-256 verification (registry signatures). Verification only: public inputs, no secrets.
# ---------------------------------------------------------------------------------------

P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
P256_G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
          0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
SPKI_P256_PREFIX = bytes.fromhex('3059301306072a8648ce3d020106082a8648ce3d030107034200')


def _on_curve(pt):
    x, y = pt
    return (y * y - (x * x * x - 3 * x + P256_B)) % P256_P == 0


def _ec_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    (x1, y1), (x2, y2) = a, b
    if x1 == x2:
        if (y1 + y2) % P256_P == 0:
            return None
        lam = (3 * x1 * x1 - 3) * pow(2 * y1, -1, P256_P) % P256_P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P256_P) % P256_P
    x3 = (lam * lam - x1 - x2) % P256_P
    return x3, (lam * (x1 - x3) - y1) % P256_P


def _ec_mul(k, pt):
    result = None
    addend = pt
    while k:
        if k & 1:
            result = _ec_add(result, addend)
        addend = _ec_add(addend, addend)
        k >>= 1
    return result


def spki_point(der):
    """The (x, y) of a P-256 SubjectPublicKeyInfo, or None when it is anything else."""
    if len(der) != len(SPKI_P256_PREFIX) + 65 or not der.startswith(SPKI_P256_PREFIX) or der[len(SPKI_P256_PREFIX)] != 4:
        return None
    raw = der[len(SPKI_P256_PREFIX) + 1:]
    pt = (int.from_bytes(raw[:32], 'big'), int.from_bytes(raw[32:], 'big'))
    if pt[0] >= P256_P or pt[1] >= P256_P or not _on_curve(pt):
        return None
    return pt


def ssh_fingerprint(der):
    """The registry's keyid: SHA256: plus unpadded base64 of the SHA-256 of the OpenSSH wire form of the key."""
    raw = der[len(SPKI_P256_PREFIX):]

    def field(b):
        return len(b).to_bytes(4, 'big') + b

    blob = field(b'ecdsa-sha2-nistp256') + field(b'nistp256') + field(raw)
    return 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')


def _der_int(data, i):
    if i + 2 > len(data) or data[i] != 2:
        return None
    n = data[i + 1]
    if n == 0 or n >= 0x80 or i + 2 + n > len(data):
        return None
    body = data[i + 2:i + 2 + n]
    if body[0] & 0x80 or (len(body) > 1 and body[0] == 0 and not body[1] & 0x80):
        return None
    return int.from_bytes(body, 'big'), i + 2 + n


def parse_der_signature(sig):
    if len(sig) < 8 or sig[0] != 0x30 or sig[1] >= 0x80 or sig[1] != len(sig) - 2:
        return None
    first = _der_int(sig, 2)
    if first is None:
        return None
    second = _der_int(sig, first[1])
    if second is None or second[1] != len(sig):
        return None
    return first[0], second[0]


def ecdsa_verify(point, message, sig_der):
    """True when sig_der (ASN.1 DER, r and s) is a valid ECDSA P-256 / SHA-256 signature of message under point."""
    rs = parse_der_signature(sig_der)
    if rs is None or point is None:
        return False
    r, s = rs
    if not (1 <= r < P256_N and 1 <= s < P256_N):
        return False
    z = int.from_bytes(hashlib.sha256(message).digest(), 'big')
    w = pow(s, -1, P256_N)
    pt = _ec_add(_ec_mul(z * w % P256_N, P256_G), _ec_mul(r * w % P256_N, point))
    return pt is not None and pt[0] % P256_N == r


# ---------------------------------------------------------------------------------------
# CVSS v3 base score (OSV severity vectors)
# ---------------------------------------------------------------------------------------

def _roundup(x):
    n = round(x * 100000)
    return n / 100000.0 if n % 10000 == 0 else (math.floor(n / 10000) + 1) / 10.0


def cvss3_score(vector):
    """Base score of a CVSS:3.x vector, or None when it cannot be read."""
    if not isinstance(vector, str):
        return None
    parts = vector.split('/')
    if not parts or parts[0] not in ('CVSS:3.0', 'CVSS:3.1'):
        return None
    m = {}
    for p in parts[1:]:
        k, _, v = p.partition(':')
        if not k or not v or k in m:
            return None
        m[k] = v
    try:
        scope_changed = {'U': False, 'C': True}[m['S']]
        av = {'N': 0.85, 'A': 0.62, 'L': 0.55, 'P': 0.2}[m['AV']]
        ac = {'L': 0.77, 'H': 0.44}[m['AC']]
        pr = {'N': 0.85, 'L': 0.68 if scope_changed else 0.62, 'H': 0.5 if scope_changed else 0.27}[m['PR']]
        ui = {'N': 0.85, 'R': 0.62}[m['UI']]
        c, i, a = ({'H': 0.56, 'L': 0.22, 'N': 0.0}[m[k]] for k in ('C', 'I', 'A'))
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
    expl = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    return _roundup(min(1.08 * (impact + expl), 10)) if scope_changed else _roundup(min(impact + expl, 10))


def _names_malware(doc):
    """True when the advisory's id or one of its aliases is a malware id (MAL-)."""
    ids = [doc.get('id')] + [a for a in (doc.get('aliases') or []) if isinstance(a, str)]
    return any(isinstance(i, str) and i.startswith('MAL-') for i in ids)


def _database_severity(sev):
    """'block' or 'inform' for the severity word of database_specific; None when it is not a word that decides."""
    if not isinstance(sev, str):
        return None
    sev = sev.upper()
    if sev in ('HIGH', 'CRITICAL'):
        return 'block'
    if sev in ('LOW', 'MODERATE', 'MEDIUM'):
        return 'inform'
    return None


def _best_cvss(items):
    """The highest CVSS 3 base score among the severity items that can be read, or None."""
    best = None
    for item in items or []:
        if isinstance(item, dict):
            score = cvss3_score(item.get('score'))
            if score is not None:
                best = score if best is None else max(best, score)
    return best


def classify_vuln(doc):
    """'block' (L-ADVISORY), 'inform' (moderate or low) or 'ignore' (withdrawn)."""
    if not isinstance(doc, dict):
        return 'block'
    if doc.get('withdrawn'):
        return 'ignore'
    if _names_malware(doc):
        return 'block'
    db = doc.get('database_specific')
    db = db if isinstance(db, dict) else {}
    cwes = db.get('cwe_ids')
    if isinstance(cwes, list) and 'CWE-506' in cwes:
        return 'block'
    verdict = _database_severity(db.get('severity'))
    if verdict is not None:
        return verdict
    best = _best_cvss(doc.get('severity'))
    if best is not None:
        return 'block' if best >= 7.0 else 'inform'
    return 'block'     # an advisory whose severity cannot be read is not waved through


# ---------------------------------------------------------------------------------------
# Network (the only code that opens a socket; --offline never constructs it)
# ---------------------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HttpNetwork:
    """Registry and OSV over https. No environment proxies, no credentials, no redirects, fixed hosts, size caps."""

    def __init__(self):
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)

    def _request(self, url, body=None, limit=None):
        limit = SMALL_LIMIT if limit is None else limit
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != 'https' or parts.hostname not in ALLOWED_HOSTS or parts.username or parts.port:
            raise Unreachable('refused url')
        headers = {'User-Agent': USER_AGENT, 'Accept': 'application/json'}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers['Content-Type'] = 'application/json'
        req = urllib.request.Request(url, data=data, headers=headers)
        try:
            with self.opener.open(req, timeout=HTTP_TIMEOUT) as resp:
                raw = resp.read(limit + 1)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise Unreachable('http status %d' % exc.code)
        except (OSError, ValueError) as exc:               # URLError is an OSError
            raise Unreachable('request failed: %s' % type(exc).__name__)
        if len(raw) > limit:
            raise Unreachable('response too large')
        try:
            return strict_json(raw, limit)
        except ValueError:                  # UnicodeDecodeError is a ValueError
            raise Unreachable('response is not JSON')

    def packument(self, name):
        return self._request('%s/%s' % (REGISTRY, urllib.parse.quote(name, safe='@')), limit=PACKUMENT_LIMIT)

    def keys(self):
        return self._request(KEYS_URL)

    def osv_batch(self, queries):
        return self._request(OSV + '/v1/querybatch', {'queries': queries}, limit=OSV_LIMIT)

    def osv_vuln(self, vuln_id):
        return self._request('%s/v1/vulns/%s' % (OSV, urllib.parse.quote(vuln_id, safe='')))


# ---------------------------------------------------------------------------------------
# Lock analysis (S rules on the whole lock)
# ---------------------------------------------------------------------------------------

class LockInfo:
    def __init__(self):
        self.obj = None
        self.entries = {}       # key -> (name, version, entry dict) for the entries that passed shape checks
        self.names = set()
        self.nvs = set()        # name@version strings
        self.ok = False


def analyse_lock(data, rep):
    """Parse the lock and judge the structural rules over the whole lock. Findings go to rep."""
    info = LockInfo()
    try:
        obj = strict_json(data, LOCK_LIMIT)
    except ValueError as exc:                   # UnicodeDecodeError is a ValueError
        rep.fail(S_LOCK_PARSE, LOCK_NAME, detail=str(exc)[:100])
        return info
    if not isinstance(obj, dict):
        rep.fail(S_LOCK_PARSE, LOCK_NAME)
        return info
    info.obj = obj
    if type(obj.get('lockfileVersion')) is not int or obj['lockfileVersion'] != 3:
        rep.fail(S_LOCK_VERSION, 'lockfileVersion')
    extra = sorted(k for k in obj if k not in LOCK_TOP_KEYS)
    for k in extra:
        rep.fail(S_LOCK_SHAPE, k)
    pkgs = obj.get('packages')
    if not isinstance(pkgs, dict) or not isinstance(pkgs.get(''), dict):
        rep.fail(S_LOCK_SHAPE, 'packages')
        return info
    _report_case_collisions(rep, pkgs)
    for key, entry in pkgs.items():
        if key == '':
            continue
        judged = _judge_lock_entry(rep, key, entry)
        if judged is None:
            continue
        name, version = judged
        info.entries[key] = (name, version, entry)
        info.names.add(name)
        info.nvs.add(NAME_AT_VERSION % (name, version))
    info.ok = True
    return info


def _report_case_collisions(rep, pkgs):
    """S-LOCK-CASE for each key that differs from an earlier key only in its case."""
    seen_lower = {}
    for key in pkgs:
        low = key.lower()
        if low in seen_lower and seen_lower[low] != key:
            rep.fail(S_LOCK_CASE, key, detail='collides with ' + seen_lower[low])
        seen_lower.setdefault(low, key)


def _entry_is_special(entry, name):
    """True for a link, a bundled entry, or an entry whose `name` is not the one its path gives."""
    return bool(entry.get('link') or entry.get('inBundle') or entry.get('bundled')
                or 'bundleDependencies' in entry or 'bundledDependencies' in entry
                or ('name' in entry and entry['name'] != name))


def _judge_lock_entry(rep, key, entry):
    """Judge the shape of one lock entry (findings go to rep): (name, version) when it passed every rule, None otherwise."""
    names = package_names(key) if isinstance(key, str) else None
    if names is None:
        rep.fail(S_LOCK_KEY, key)
        return None
    if not isinstance(entry, dict):
        rep.fail(S_ENTRY_KIND, key, detail='not an object')
        return None
    name = names[-1]
    version = entry.get('version')
    bad = False
    version_ok = isinstance(version, str) and bool(VERSION_RE.fullmatch(version))
    if not version_ok:
        rep.fail(S_ENTRY_VERSION, key)
        bad = True
    if _entry_is_special(entry, name):
        rep.fail(S_ENTRY_KIND, key)
        bad = True
    if version_ok and entry.get('resolved') != canonical_resolved(name, version):
        rep.fail(S_ENTRY_RESOLVED, key)
        bad = True
    integ = entry.get('integrity')
    if not isinstance(integ, str) or not INTEGRITY_RE.fullmatch(integ):
        rep.fail(S_ENTRY_INTEGRITY, key)
        bad = True
    if 'hasInstallScript' in entry and not isinstance(entry['hasInstallScript'], bool):
        rep.fail(S_ENTRY_KIND, key, detail='hasInstallScript is not a boolean')
        bad = True
    return None if bad else (name, version)


def lock_counts(info):
    pkgs = info.obj['packages']
    counts = dict.fromkeys(COUNT_KEYS, 0)
    for key, entry in pkgs.items():
        if key == '' or not isinstance(entry, dict):
            continue
        counts['packages'] += 1
        counts['dev'] += entry.get('dev') is True
        counts['optional'] += entry.get('optional') is True
        counts['peer'] += entry.get('peer') is True
        counts['dev_optional'] += entry.get('devOptional') is True
        counts['has_install_script'] += entry.get('hasInstallScript') is True
    return counts


def delta_keys(info, base):
    """Keys of the entries that are new or whose object differs from the base lock at the same path (all of them without a base)."""
    if base is None or not base.ok:
        return set(info.entries)
    base_pkgs = base.obj['packages']
    return {k for k, (_, _, entry) in info.entries.items() if k not in base_pkgs or base_pkgs[k] != entry}


def entry_context(key, name, version, direct, allow):
    """Everything besides the lock entry that can change a live verdict about it: whether the package is a direct dependency and its
    allowScripts value (by name and by name@version). The exception records of the stamp are not part of it: a record is judged by
    carried_keys, never by re-judging the entry (a record cannot decide whether its own package is judged)."""
    return (key == 'node_modules/' + name and name in direct,
            json.dumps(allow.get(name, '<absent>'), sort_keys=True),
            json.dumps(allow.get(NAME_AT_VERSION % (name, version), '<absent>'), sort_keys=True))


def context_delta(info, base, head_inputs, base_inputs):
    """Keys of unchanged lock entries whose judgment inputs changed in this pull request. Each inputs value is (direct, allow,
    before) or None for a part that was not given (nothing is guessed about it). A smaller `before` re-judges the whole lock."""
    if base is None or not base.ok:
        return set()
    out = set()
    h_direct, h_allow, h_before = head_inputs
    b_direct, b_allow, b_before = base_inputs
    if h_before is not None and b_before is not None and h_before < b_before:
        return set(info.entries)
    base_pkgs = base.obj['packages']
    for k, (name, version, entry) in info.entries.items():
        if base_pkgs.get(k) != entry:
            continue
        head_ctx = entry_context(k, name, version, h_direct, h_allow)
        base_ctx = entry_context(k, name, version, b_direct if b_direct is not None else h_direct,
                                 b_allow if b_allow is not None else h_allow)
        if head_ctx != base_ctx:
            out.add(k)
    return out


def carried_keys(candidates, base_records, info, delta):
    """The keys of the stamp records that are CARRIED: the base stamp already held a record with the same (name, version, rule), the
    package is still in the lock, and no lock entry of that name@version is in the delta. A carried record is not judged again (an
    entry unchanged since base is not re-judged live, r11 A.3), so it is neither used nor unused. A record for a package this pull
    request changed, a record the base stamp did not hold and a record of a package no longer in the lock are never carried.
    `candidates` and `base_records` are lists of stamp exception records (base_records None or empty: nothing carries)."""
    if not base_records:
        return set()
    base_keys = {record_key(r) for r in base_records}
    present = {(name, version) for (name, version, _) in info.entries.values()}
    changed = {(name, version) for k, (name, version, _) in info.entries.items() if k in delta}
    return {record_key(r) for r in candidates
            if record_key(r) in base_keys and (r['name'], r['version']) in present and (r['name'], r['version']) not in changed}


def unused_records(records, used, base_records, info, delta):
    """The stamp records that were neither USED by this review (`used`: record keys that cleared a package of `delta`) nor CARRIED
    (carried_keys): what CI's online run refuses as L-STAMP-UNUSED. The one predicate of CI and of the writer's self-check."""
    carried = carried_keys(records, base_records, info, delta)
    return [r for r in records if record_key(r) not in used and record_key(r) not in carried]


# ---------------------------------------------------------------------------------------
# Policy and stamp (S rules)
# ---------------------------------------------------------------------------------------

def exact_name(name):
    return valid_name(name) and not (set(name) & NAME_GLOB_CHARS)


def record_problem(rec):
    """Why an exception record is not acceptable, or None. Shape only; dates are judged by the caller."""
    if not isinstance(rec, dict):
        return 'record is not an object'
    rule_name = rec.get('rule')
    if not isinstance(rule_name, str):
        return 'rule is not a string'
    allowed = set(RECORD_KEYS) | ({'message_sha256'} if rule_name == 'deprecated-direct' else set())
    if set(rec) != allowed:
        return 'record keys are not exactly %s' % ', '.join(sorted(allowed))
    if rule_name not in EXCEPTION_REASONS:
        return 'rule %s cannot be excepted' % ascii(rule_name)
    if rec['reason'] != EXCEPTION_REASONS[rule_name]:
        return 'reason is not %s for rule %s' % (EXCEPTION_REASONS[rule_name], rule_name)
    if not isinstance(rec['name'], str) or not exact_name(rec['name']):
        return 'name is not one exact package name'
    if not isinstance(rec['version'], str) or not VERSION_RE.fullmatch(rec['version']):
        return 'version is not one exact x.y.z[-pre]'
    try:
        parse_date(rec['expiry'])
    except ValueError:
        return 'expiry is not YYYY-MM-DD'
    if rule_name == 'deprecated-direct':
        if not isinstance(rec['message_sha256'], str) or not HEX64_RE.fullmatch(rec['message_sha256']):
            return 'message_sha256 is not a sha256 of the accepted message'
    return None


def record_key(rec):
    return (rec['name'], rec['version'], rec['rule'])


class Policy:
    def __init__(self):
        self.ok = False
        self.licences = []
        self.raw_licences = None    # whatever the file lists, also when it is not the fixed list (the widening judge reads it)
        self.keys = {}          # keyid -> {'point', 'expires', 'raw'}
        self.records = {}       # (name, version, rule) -> record
        self.obj = None


def load_policy(data, today, rep):
    pol = Policy()
    start = len(rep.findings)
    try:
        obj = strict_json(data, SMALL_LIMIT)
    except ValueError as exc:                   # UnicodeDecodeError is a ValueError
        rep.fail(S_POLICY_FORMAT, POLICY_NAME, detail=str(exc)[:100])
        return pol
    if not isinstance(obj, dict) or set(obj) != set(POLICY_KEYS) or obj.get('schema') != 1 \
            or isinstance(obj.get('schema'), bool):
        rep.fail(S_POLICY_FORMAT, POLICY_NAME, detail='keys or schema')
        return pol
    pol.obj = obj
    lic = obj['licences']
    pol.raw_licences = [x for x in lic if isinstance(x, str)] if isinstance(lic, list) else []
    if lic != list(LICENCES):
        rep.fail(S_POLICY_FORMAT, 'licences', detail='the licence allowlist is the fixed list of lock_review.py; a licence outside it needs a licence exception record')
    else:
        pol.licences = list(lic)
    _load_policy_keys(obj['registry_keys'], rep, pol)
    _load_policy_records(obj['exceptions'], today, rep, pol)
    pol.ok = len(rep.findings) == start
    return pol


def _load_policy_keys(keys, rep, pol):
    """The registry keys of the policy into pol.keys; a malformed or repeated key is a finding."""
    if not isinstance(keys, list) or not keys:
        rep.fail(S_POLICY_KEYS, 'registry_keys', detail='empty or not a list')
        keys = []
    for k in keys:
        problem = registry_key_problem(k)
        if problem:
            rep.fail(S_POLICY_KEYS, 'registry_keys', detail=problem)
            continue
        if k['keyid'] in pol.keys:
            rep.fail(S_POLICY_KEYS, 'registry_keys', detail='duplicate keyid')
            continue
        der = base64.b64decode(k['key'])
        pol.keys[k['keyid']] = {'point': spki_point(der), 'expires': k['expires'], 'raw': k}


def _load_policy_records(recs, today, rep, pol):
    """The exception records of the policy into pol.records; a malformed, repeated or too long-lived record is a finding."""
    if not isinstance(recs, list):
        rep.fail(S_POLICY_EXC, 'exceptions', detail='not a list')
        recs = []
    cap = today + datetime.timedelta(days=EXPIRY_DAYS) if today is not None else None
    for rec in recs:
        problem = record_problem(rec)
        if problem:
            rep.fail(S_POLICY_EXC, 'exceptions', detail=problem)
            continue
        key = record_key(rec)
        if key in pol.records:
            rep.fail(S_POLICY_EXC, 'exceptions', detail='duplicate record for %s@%s rule %s' % key)
            continue
        pol.records[key] = rec
        if cap is not None and parse_date(rec['expiry']) > cap:
            rep.fail(S_POLICY_EXPIRY, 'exceptions', detail='%s@%s expires %s' % (rec['name'], rec['version'], rec['expiry']))


def registry_key_problem(k):
    if not isinstance(k, dict) or set(k) != set(REGISTRY_KEY_FIELDS):
        return 'key fields are not exactly %s' % ', '.join(REGISTRY_KEY_FIELDS)
    if k['keytype'] != 'ecdsa-sha2-nistp256' or k['scheme'] != 'ecdsa-sha2-nistp256':
        return 'only ecdsa-sha2-nistp256 keys are accepted'
    if not isinstance(k['key'], str) or not isinstance(k['keyid'], str) or not KEYID_RE.fullmatch(k['keyid']):
        return 'keyid or key is not a string of the expected form'
    try:
        der = base64.b64decode(k['key'], validate=True)
    except ValueError:                          # binascii.Error is a ValueError
        return 'key is not base64'
    if spki_point(der) is None:
        return 'key is not a P-256 SubjectPublicKeyInfo on the curve'
    if ssh_fingerprint(der) != k['keyid']:
        return 'keyid is not the fingerprint of the key material'
    exp = k['expires']
    if exp is not None and (not isinstance(exp, str) or not REG_TIME_RE.fullmatch(exp)):
        return 'expires is not null or an ISO time'
    return None


def policy_widening(head, base):
    """[(kind, message)] for what head's policy adds to base's: licences, registry keys (new or changed), exception records (new or changed)."""
    out = []
    extra = sorted(set(head.raw_licences or []) - set(base.licences))
    if extra:
        out.append(('licence', 'licences added: ' + ', '.join(extra[:5])))
    for keyid, k in sorted(head.keys.items()):
        if base.keys.get(keyid, {}).get('raw') != k['raw']:
            out.append(('key', 'registry key %s is new or differs from the base policy' % keyid))
    for key, record in sorted(head.records.items()):
        if base.records.get(key) != record:
            out.append(('exception', 'exception %s@%s (%s) is new or differs from the base policy' % key))
    return out


class Stamp:
    def __init__(self):
        self.ok = False
        self.obj = None
        self.review_date = None
        self.records = {}


def load_stamp(data, rep):
    st = Stamp()
    try:
        obj = strict_json(data, SMALL_LIMIT)
    except ValueError as exc:                   # UnicodeDecodeError is a ValueError
        rep.fail(S_STAMP_FORMAT, STAMP_NAME, detail=str(exc)[:100])
        return st
    problem = stamp_shape_problem(obj)
    if problem:
        rep.fail(S_STAMP_FORMAT, STAMP_NAME, detail=problem)
        return st
    st.obj = obj
    st.review_date = parse_date(obj['review_date'])
    for rec in obj['exceptions']:
        st.records[record_key(rec)] = rec
    st.ok = True
    return st


def _is_int(x):
    return isinstance(x, int) and not isinstance(x, bool) and x >= 0


def stamp_shape_problem(obj):
    if not isinstance(obj, dict) or set(obj) != set(STAMP_KEYS):
        return 'keys are not exactly the stamp keys'
    return (_stamp_number_problem(obj) or _stamp_text_problem(obj) or _stamp_count_problem(obj)
            or _stamp_list_problem(obj))


def _unmatched_text(value, pattern):
    """True when `value` is not a string that matches `pattern` completely."""
    return not isinstance(value, str) or not pattern.fullmatch(value)


def _stamp_number_problem(obj):
    """The first problem of the stamp's schema, min_age_days and sha256 fields, or None."""
    if obj['schema'] != 1 or isinstance(obj['schema'], bool):
        return 'schema'
    if obj['min_age_days'] != MIN_AGE_DAYS or isinstance(obj['min_age_days'], bool):
        return 'min_age_days is not %d' % MIN_AGE_DAYS
    for k in ('lock_sha256', 'reviewer_sha256', 'policy_sha256', 'inform_sha256'):
        if _unmatched_text(obj[k], HEX64_RE):
            return k + ' is not a sha256'
    return None


def _stamp_text_problem(obj):
    """The first problem of the stamp's date, cut-off, version and time fields, or None."""
    try:
        parse_date(obj['review_date'])
    except ValueError:
        return 'review_date'
    if _unmatched_text(obj['before'], BEFORE_RE):
        return 'before'
    for k in ('npm', 'node'):
        if _unmatched_text(obj[k], VERSION_RE):
            return k + ' version'
    if _unmatched_text(obj['osv_queried'], STAMP_TIME_RE):
        return 'osv_queried'
    return None


def _count_table_problem(table, keys):
    """True when `table` is not a dict of exactly `keys` with integer values."""
    return not isinstance(table, dict) or set(table) != set(keys) or not all(_is_int(v) for v in table.values())


def _stamp_count_problem(obj):
    """The first problem of the stamp's two count tables, or None."""
    if _count_table_problem(obj['counts'], COUNT_KEYS):
        return 'counts'
    if _count_table_problem(obj['inform_counts'], INFORM_COUNT_KEYS):
        return 'inform_counts'
    return None


def _stamp_list_problem(obj):
    """The first problem of the stamp's exception records and sorted name lists, or None."""
    if not isinstance(obj['exceptions'], list):
        return 'exceptions'
    seen = set()
    for rec in obj['exceptions']:
        p = record_problem(rec)
        if p:
            return 'exception record: ' + p
        if record_key(rec) in seen:
            return 'duplicate exception record'
        seen.add(record_key(rec))
    for k in ('exclude_values', 'acknowledged_names'):
        v = obj[k]
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v) or v != sorted(set(v)):
            return k + ' is not a sorted list of unique strings'
    return None


def is_stamp_only(inputs, stamp_bytes):
    """A stamp-only pull request: the lock equals base's, a base stamp is named and the stamp differs from it (whatever package.json does).
    `inputs` is (lock equals base's, base stamp named, base stamp bytes). One predicate for CI (judge_all) and the writer (write_stamp)."""
    lock_same, base_named, base_bytes = inputs
    return bool(base_named and lock_same and stamp_bytes != base_bytes)


def lock_delta(info, base_info, direct, allow, head_before, base_inputs):
    """Keys the live rules judge in a pull request: the entries that are new or differ from base's, and the unchanged ones whose
    judgment inputs (direct, allowScripts, the cut-off) changed. `head_before` is the datetime of the stamp's `before` (the one in the
    stamp CI reads, the one the writer would write); `base_inputs` is state['base_inputs']. The one delta of the online run (without
    --full) and of the stamp-only rule below."""
    base_direct, base_allow, _records, base_before = base_context_inputs({'base_inputs': base_inputs})
    return delta_keys(info, base_info) | context_delta(info, base_info, (direct, allow, head_before), (base_direct, base_allow, base_before))


def rejudged_nvs(info, base_info, pkg_bytes, base_inputs, head_before):
    """The (name, version) pairs an ONLINE run of this pull request re-judges without --full, computed offline from the two locks, the
    two package.json files and the two `before` values. Only a T_dep pull request has an online run (gate.py plan: package.json or the
    lock changed, as bytes), and a stamp-only one has the lock unchanged: so nothing is re-judged, and an addition cannot be proved used,
    unless head's package.json differs from base's. A smaller `before` alone (a pure stamp refresh dated before base's) re-judges
    nothing: no online call runs for it. Nothing is guessed either: a base package.json that was not given, an unreadable lock or
    package.json re-judges nothing here (the online run refuses it on its own, L-INPUT)."""
    if info is None or not info.ok or base_info is None or not base_info.ok or pkg_bytes is None:
        return set()
    base_given, base_pkg_bytes = base_inputs[0], base_inputs[1]
    if not base_given or pkg_bytes == base_pkg_bytes:
        return set()
    try:
        pkg = strict_json(pkg_bytes, SMALL_LIMIT)
    except ValueError:                          # UnicodeDecodeError is a ValueError
        return set()
    if not isinstance(pkg, dict):
        return set()
    direct, allow = package_json_info(pkg)
    keys = lock_delta(info, base_info, direct, allow, parse_before(head_before), base_inputs)
    return {(info.entries[k][0], info.entries[k][1]) for k in keys}


def _judge_added_exceptions(stamp, base, rejudged, exc_policy, rep):
    """S-STAMP-ONLY for each exception record the stamp adds to the base stamp's that is not allowed; the names of the age records
    that were added and allowed."""
    key = STAMP_NAME
    held = {record_key(r): r for r in base['exceptions']}
    added_age = set()
    for r in stamp.obj['exceptions']:
        if held.get(record_key(r)) == r:
            continue
        label = '%s@%s %s' % record_key(r)
        if (r['name'], r['version']) not in rejudged:
            rep.fail(S_STAMP_ONLY, key, detail='exceptions adds %s for a package this pull request does not re-judge' % label)
            continue
        pol = exc_policy.records.get(record_key(r)) if exc_policy is not None and exc_policy.ok else None
        if pol != r:
            rep.fail(S_STAMP_ONLY, key, detail='exceptions adds %s, which is not a record of the base policy' % label)
        elif r['rule'] == 'age':
            added_age.add(r['name'])
    return added_age


def judge_stamp_only(stamp, base_stamp_bytes, rep, rejudged=frozenset(), exc_policy=None):
    """A stamp change with the lock unchanged: what later runs carry forward (the exceptions, the --min-release-age-exclude values, the
    acknowledged names) may be refreshed or narrowed but not ADDED to. Dropping is fine (a lapsed record, the writer's empty list of
    acknowledged names: the lock did not change, so no name is new). An exception record may be added only for a package this pull
    request re-judges (`rejudged`, rejudged_nvs: a package.json change that alters a judgment input, or a stamp `before` earlier than
    base's) and only when it equals a record of the base policy (`exc_policy`; S-STAMP-EXC refuses an expired one); the online L-STAMP-UNUSED rule then decides
    whether the review used it. An added exclude value must be the name of an added age record. The writer and CI both call this."""
    key = STAMP_NAME
    if base_stamp_bytes is None:
        base = {'exceptions': [], 'exclude_values': [], 'acknowledged_names': stamp.obj['acknowledged_names']}
    else:
        parsed = load_stamp(base_stamp_bytes, Report())
        if not parsed.ok:
            rep.fail(S_STAMP_ONLY, key, detail='the base stamp is not well-formed')
            return
        base = parsed.obj
    added_age = _judge_added_exceptions(stamp, base, rejudged, exc_policy, rep)
    if set(stamp.obj['exclude_values']) - set(base['exclude_values']) - added_age:
        rep.fail(S_STAMP_ONLY, key, detail='exclude_values adds a name that is not an added age record')
    if set(stamp.obj['acknowledged_names']) - set(base['acknowledged_names']):
        rep.fail(S_STAMP_ONLY, key, detail='acknowledged_names adds a name')


def judge_stamp(stamp, lock_bytes, info, policy, base_info, today, is_t, before_arg, rep):
    """S rules over the stamp, against the lock, head's policy and the base lock."""
    obj = stamp.obj
    key = STAMP_NAME
    if sha256_hex(lock_bytes) != obj['lock_sha256']:
        rep.fail(S_STAMP_LOCK, key)
    expected_before = before_for(obj['review_date'])
    if obj['before'] != expected_before or (before_arg is not None and before_arg != obj['before']):
        rep.fail(S_STAMP_BEFORE, key, detail='expected ' + expected_before)
    if not info.ok:
        rep.fail(S_STAMP_COUNTS, key, detail='the lock could not be read, so its counts and names cannot be checked')
    elif obj['counts'] != lock_counts(info):
        rep.fail(S_STAMP_COUNTS, key)
    if is_t and not (today - datetime.timedelta(days=WINDOW_DAYS) <= stamp.review_date <= today):
        rep.fail(S_STAMP_WINDOW, key, detail='review date %s, today %s' % (obj['review_date'], today.isoformat()))
    _judge_stamp_exceptions(stamp, policy, today, is_t, rep)
    age_names = {rec['name'] for rec in obj['exceptions'] if rec['rule'] == 'age'}
    for name in obj['exclude_values']:
        if not exact_name(name) or name not in age_names:
            rep.fail(S_STAMP_EXCLUDE, key, detail='exclude value ' + ascii(name))
    if info.ok:
        _judge_stamp_names(obj, info, base_info, rep)
    return rep


def _judge_stamp_exceptions(stamp, policy, today, is_t, rep):
    """Each exception record of the stamp: equal to the head policy's record, or absent from it with the stamp's copy expired."""
    key = STAMP_NAME
    for rec in stamp.obj['exceptions']:
        k = record_key(rec)
        expiry = parse_date(rec['expiry'])
        label = '%s@%s %s' % k
        if is_t and expiry < today:
            rep.fail(S_STAMP_EXC, key, detail=label + ' expired before today and clears nothing')
            continue
        if not is_t and expiry < stamp.review_date:
            rep.fail(S_STAMP_EXC, key, detail=label + ' had expired before the review date')
            continue
        if not policy.ok:
            continue
        pol = policy.records.get(k)
        if pol is not None:
            if pol != rec:
                rep.fail(S_STAMP_EXC, key, detail=label + ' differs from the policy record')
        elif expiry >= today:
            rep.fail(S_STAMP_EXC, key, detail=label + ' is absent from the policy while still in force')


def _judge_stamp_names(obj, info, base_info, rep):
    """The acknowledged names of the stamp: every new package name, and nothing that is not in the lock."""
    key = STAMP_NAME
    base_names = base_info.names if base_info is not None and base_info.ok else set()
    new_names = info.names - base_names
    acknowledged = set(obj['acknowledged_names'])
    if not new_names <= acknowledged or not acknowledged <= info.names:
        rep.fail(S_STAMP_NAMES, key)
    if obj['inform_counts']['new_names'] != len(acknowledged):
        rep.fail(S_STAMP_NAMES, key, detail='inform_counts.new_names is not the number of acknowledged names')


# ---------------------------------------------------------------------------------------
# L rules: one entry against the registry manifest
# ---------------------------------------------------------------------------------------

def norm_list(v):
    if v is None:
        return None
    if isinstance(v, str):
        v = [v]
    if isinstance(v, list) and all(isinstance(x, str) for x in v):
        return sorted(v) if v else None
    return ('invalid', repr(v)[:50])


def norm_bin_path(path):
    """npm writes bin paths joined to a root: `./bin/x` and `bin//x` are `bin/x` in the lock, `../x` is `x`."""
    if not isinstance(path, str):
        return path
    return posixpath.normpath(posixpath.join('/', path.replace('\\', '/')))[1:]


def norm_bin(v, name):
    if v is None or v == '' or v == {}:
        return None
    if isinstance(v, str):
        v = {name.split('/')[-1]: v}
    if isinstance(v, dict):
        return {k: norm_bin_path(p) for k, p in v.items()}
    return ('invalid', repr(v)[:50])


def norm_dict(v):
    if v is None or v == {} or v == []:
        return None
    return v


def norm_license(v):
    if isinstance(v, str):
        return v or None
    if isinstance(v, dict) and isinstance(v.get('type'), str):
        return v['type']
    if isinstance(v, list):
        items = [norm_license(x) for x in v]
        if items and all(items):
            return items[0] if len(items) == 1 else '(' + ' OR '.join(items) + ')'
    return None


def registry_license(vdoc):
    lic = norm_license(vdoc.get('license'))
    if lic is None and 'licenses' in vdoc:
        lic = norm_license(vdoc.get('licenses'))
    return lic


def spdx_allowed(expr, allowed):
    """SPDX expression of identifiers joined by OR and AND (AND binds tighter), with parentheses. WITH, + and anything else: no."""
    if not isinstance(expr, str):
        return False
    parser = _SpdxParser(re.findall(r'\(|\)|[^\s()]+', expr), allowed)
    try:
        value = parser.parse_or()
    except ValueError:
        return False
    return value if parser.pos == len(parser.tokens) else False


class _SpdxParser:
    """Recursive descent over the tokens of an SPDX expression (OR, AND, parentheses, identifiers); ValueError for anything else."""

    def __init__(self, tokens, allowed):
        self.tokens = tokens
        self.allowed = allowed
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def parse_or(self):
        value = self.parse_and()
        while self.peek() == 'OR':
            self.pos += 1
            rhs = self.parse_and()
            value = value or rhs
        return value

    def parse_and(self):
        value = self.parse_atom()
        while self.peek() == 'AND':
            self.pos += 1
            rhs = self.parse_atom()
            value = value and rhs
        return value

    def parse_atom(self):
        tok = self.peek()
        if tok is None:
            raise ValueError('end')
        self.pos += 1
        if tok == '(':
            value = self.parse_or()
            if self.peek() != ')':
                raise ValueError('paren')
            self.pos += 1
            return value
        if tok in (')', 'OR', 'AND', 'WITH') or not SPDX_ID_RE.fullmatch(tok):
            raise ValueError('token')
        return tok in self.allowed


def has_install_script(vdoc):
    scripts = vdoc.get('scripts')
    if isinstance(scripts, dict) and any(k in scripts for k in ('preinstall', 'install', 'postinstall')):
        return True
    return bool(vdoc.get('hasInstallScript')) or bool(vdoc.get('gypfile'))


def has_provenance(vdoc):
    att = (vdoc.get('dist') or {}).get('attestations')
    return isinstance(att, dict) and bool(att.get('provenance'))


def package_json_info(obj):
    """(direct dependency names, allowScripts mapping) from a parsed package.json."""
    direct = set()
    for field in ('dependencies', 'devDependencies', 'optionalDependencies'):
        v = obj.get(field)
        if isinstance(v, dict):
            direct.update(v)
    allow = obj.get('allowScripts')
    return direct, allow if isinstance(allow, dict) else {}


class LiveContext:
    def __init__(self, policy, exc_policy, stamp, before, today, direct, allow_scripts, base_info, net, head_policy=None):
        self.policy = policy
        self.exc_policy = exc_policy
        self.head_policy = head_policy      # head's policy: what it removed no longer applies in its own pull request
        self.accepted_keyids = set(policy.keys) if head_policy is None or not head_policy.ok else set(policy.keys) & set(head_policy.keys)
        self.stamp = stamp
        self.before = before
        self.today = today
        self.direct = direct
        self.allow_scripts = allow_scripts
        self.base_info = base_info
        self.net = net
        self.used = {}          # record key -> record, the exceptions that cleared something
        self.used_at = {}       # record key -> set of lock entry keys the record cleared (the writer restricts "used" to the delta CI judges)
        self.carried = {}       # record key -> record, base-stamp exceptions carried over unchanged (only set when a stamp is written)
        self.lapsed = []        # record keys the base stamp held, whose package is unchanged and that are no longer in force: dropped by the writer
        self.inform = []        # (kind, subject, detail)
        self.packs = {}
        self.advisories = {}    # (name, version) -> 'block' | 'inform'


def exception_for(ctx, name, version, rule_name):
    key = (name, version, rule_name)
    rec = ctx.exc_policy.records.get(key) if ctx.exc_policy is not None else None
    if rec is None or parse_date(rec['expiry']) < ctx.today:
        return None
    if ctx.head_policy is not None and ctx.head_policy.ok and ctx.head_policy.records.get(key) != rec:
        return None         # head removed or changed the record: it does not clear anything in this pull request
    return rec


def excuse(ctx, rep, rule_id, rule_name, key, name, version, detail):
    """Report a finding of an excusable rule unless an in-force base-policy record clears it (and the stamp records the use)."""
    rec = exception_for(ctx, name, version, rule_name)
    subject = NAME_AT_VERSION % (name, version)
    if rec is None:
        rep.fail(rule_id, key, subject, detail)
        return
    if ctx.stamp is not None and ctx.stamp.records.get(record_key(rec)) != rec:     # no stamp yet: the one being written records it
        rep.fail(L_EXC_UNRECORDED, key, subject, '%s record not in the stamp' % rule_name)
        return
    ctx.used[record_key(rec)] = rec
    ctx.used_at.setdefault(record_key(rec), set()).add(key)


def judge_entry(ctx, rep, key, name, version, entry):
    subject = NAME_AT_VERSION % (name, version)
    pack = ctx.packs.get(name)
    vdoc = pack.get('versions', {}).get(version) if isinstance(pack, dict) and isinstance(pack.get('versions'), dict) else None
    if not isinstance(vdoc, dict):
        rep.fail(L_REGISTRY, key, subject)
        return
    dist = vdoc.get('dist') if isinstance(vdoc.get('dist'), dict) else {}
    integrity = entry.get('integrity')
    if dist.get('integrity') != integrity:
        rep.fail(L_INTEGRITY, key, subject, REGISTRY_DETAIL % ascii(dist.get('integrity')))
    if dist.get('tarball') != entry.get('resolved'):
        rep.fail(L_RESOLVED, key, subject, REGISTRY_DETAIL % ascii(dist.get('tarball')))
    bundled = vdoc.get('bundleDependencies', vdoc.get('bundledDependencies'))
    if bundled:
        rep.fail(L_BUNDLE, key, subject)
    judge_signatures(ctx, rep, key, name, version, dist, integrity, subject, pack)
    registry_scripts = has_install_script(vdoc)
    if registry_scripts != (entry.get('hasInstallScript') is True):
        rep.fail(L_SCRIPTS, key, subject, REGISTRY_DETAIL % registry_scripts)
    if registry_scripts or entry.get('hasInstallScript') is True:
        allowed = ctx.allow_scripts.get(name, ctx.allow_scripts.get(subject, None))
        if allowed is not False:
            rep.fail(L_ALLOWSCRIPTS, key, subject)
    compare_platform(rep, key, name, subject, entry, vdoc)
    judge_age(ctx, rep, key, name, version, subject, pack)
    judge_licence(ctx, rep, key, name, version, vdoc)
    judge_deprecation(ctx, rep, key, name, version, subject, vdoc)
    judge_provenance(ctx, rep, key, name, version, subject, pack, vdoc, entry)
    if entry.get('optional') is True and (entry.get('os') or entry.get('cpu') or entry.get('libc')):
        ctx.inform.append(('platform-limited-optional', subject, 'os=%s cpu=%s' % (entry.get('os'), entry.get('cpu'))))


def judge_signatures(ctx, rep, key, name, version, dist, integrity, subject, pack):
    sigs = dist.get('signatures')
    if not isinstance(sigs, list) or not sigs:
        rep.fail(L_SIGNATURE, key, subject, 'no signatures')
        return
    published = parse_registry_time((pack.get('time') or {}).get(version)) if isinstance(pack.get('time'), dict) else None
    message = ('%s@%s:%s' % (name, version, integrity)).encode()
    for item in sigs:
        problem = _signature_problem(ctx, item, published, message)
        if problem is not None:
            rep.fail(L_SIGNATURE, key, subject, problem)


def _signature_problem(ctx, item, published, message):
    """Why one signature entry of the registry document is not a good one (unknown key, expired key, bad signature), or None."""
    keyid = item.get('keyid') if isinstance(item, dict) else None
    known = ctx.policy.keys.get(keyid) if keyid in ctx.accepted_keyids else None
    if known is None:
        return 'unknown keyid %s' % ascii(keyid)
    exp = parse_registry_time(known['expires']) if known['expires'] else None
    if exp is not None and (published is None or published > exp):
        return 'key %s expired before publication' % keyid
    try:
        raw = base64.b64decode(item.get('sig'), validate=True)
    except (ValueError, TypeError):             # binascii.Error is a ValueError
        raw = b''
    if not ecdsa_verify(known['point'], message, raw):
        return 'signature by %s does not verify' % keyid
    return None


def compare_platform(rep, key, name, subject, entry, vdoc):
    diffs = []
    for field in ('os', 'cpu', 'libc'):
        if norm_list(entry.get(field)) != norm_list(vdoc.get(field)):
            diffs.append(field)
    if norm_bin(entry.get('bin'), name) != norm_bin(vdoc.get('bin'), name):
        diffs.append('bin')
    if norm_dict(entry.get('engines')) != norm_dict(vdoc.get('engines')):
        diffs.append('engines')
    if norm_license(entry.get('license')) != registry_license(vdoc):
        diffs.append('license')
    if norm_dict(entry.get('optionalDependencies')) != norm_dict(vdoc.get('optionalDependencies')):
        diffs.append('optionalDependencies')
    dep_lock, dep_reg = entry.get('deprecated'), vdoc.get('deprecated')
    if (dep_lock or None) != (dep_reg or None):
        diffs.append('deprecated')
    if diffs:
        rep.fail(L_PLATFORM, key, subject, 'differs: ' + ', '.join(diffs))


def judge_age(ctx, rep, key, name, version, subject, pack):
    times = pack.get('time') if isinstance(pack.get('time'), dict) else {}
    published = parse_registry_time(times.get(version))
    if published is None:
        rep.fail(L_TIME, key, subject)
    elif published > ctx.before:
        excuse(ctx, rep, L_AGE, 'age', key, name, version, 'published %s, before %s' % (times.get(version), ctx.before.isoformat()))
    if '-' in version:
        excuse(ctx, rep, L_PRERELEASE, 'age', key, name, version, 'prerelease')


def judge_licence(ctx, rep, key, name, version, vdoc):
    lic = registry_license(vdoc)
    if not spdx_allowed(lic, set(LICENCES)):
        excuse(ctx, rep, L_LICENCE, 'licence', key, name, version, 'licence %s' % ascii(lic))


def judge_deprecation(ctx, rep, key, name, version, subject, vdoc):
    message = vdoc.get('deprecated')
    if not message:
        return
    direct = key == 'node_modules/' + name and name in ctx.direct
    if not direct:
        ctx.inform.append(('deprecated-transitive', subject, str(message)))
        return
    digest = sha256_hex(str(message).encode('utf-8'))
    rec = exception_for(ctx, name, version, 'deprecated-direct')
    if rec is not None and rec.get('message_sha256') == digest:
        excuse(ctx, rep, L_DEPRECATED, 'deprecated-direct', key, name, version, 'deprecated')
    else:
        rep.fail(L_DEPRECATED, key, subject, 'deprecated: %s' % ascii(message))


def judge_provenance(ctx, rep, key, name, version, subject, pack, vdoc, entry):
    versions = pack.get('versions') or {}
    prior = _prior_version(ctx.base_info, name, version, versions)
    now = has_provenance(vdoc)
    if prior is not None:
        _judge_against_prior(ctx, rep, key, subject, (prior, versions[prior]), vdoc, entry, now)
    if not now:
        ctx.inform.append(('no-provenance', subject, ''))


def _prior_version(base_info, name, version, versions):
    """The highest other version of `name` that the base lock held and the registry still lists, or None."""
    if base_info is None or not base_info.ok:
        return None
    older = [v for (n, v, _) in base_info.entries.values() if n == name and v != version and v in versions]
    older = [v for v in older if semver_key(v) is not None]
    return max(older, key=semver_key) if older else None


def _judge_against_prior(ctx, rep, key, subject, prior, vdoc, entry, now):
    """L-PROVENANCE and L-PUBLISHER of a version against the prior one (`prior` is (version, its registry document))."""
    prior_version, before_doc = prior
    if has_provenance(before_doc) and not now:
        rep.fail(L_PROVENANCE, key, subject, 'previous %s had provenance' % prior_version)
    old_user = (before_doc.get('_npmUser') or {}).get('name')
    new_user = (vdoc.get('_npmUser') or {}).get('name')
    if old_user != new_user:
        ctx.inform.append(('publisher-change', subject, '%s -> %s' % (old_user, new_user)))
        native = entry.get('hasInstallScript') is True or bool(entry.get('os') or entry.get('cpu') or entry.get('libc'))
        if native and not now:
            rep.fail(L_PUBLISHER, key, subject, '%s -> %s' % (old_user, new_user))


# ---------------------------------------------------------------------------------------
# Live phase
# ---------------------------------------------------------------------------------------

def _str_list(v):
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def vdoc_shape_problem(vdoc):
    """Why a registry version document is not the shape the rules read, or None. A reply that is not this shape is exit 2."""
    if not isinstance(vdoc, dict):
        return 'a version document is not an object'
    dist = vdoc.get('dist')
    if not isinstance(dist, dict):
        return 'dist is not an object'
    problem = _dist_shape_problem(dist)
    if problem is not None:
        return problem
    for field, ok in VDOC_FIELD_CHECKS:
        if field in vdoc and not ok(vdoc[field]):
            return '%s has an unexpected type' % field
    return None


def _dist_shape_problem(dist):
    """Why the `dist` object of a registry version document is not the shape the rules read, or None."""
    for field in ('integrity', 'tarball'):
        if field in dist and not isinstance(dist[field], str):
            return 'dist.%s is not a string' % field
    sigs = dist.get('signatures')
    if sigs is not None and not (isinstance(sigs, list) and all(isinstance(x, dict) and isinstance(x.get('keyid'), str)
                                                                and isinstance(x.get('sig'), str) for x in sigs)):
        return 'dist.signatures is not a list of {keyid, sig} strings'
    if 'attestations' in dist and not isinstance(dist['attestations'], dict):
        return 'dist.attestations is not an object'
    return None


VDOC_FIELD_CHECKS = (('scripts', lambda v: isinstance(v, dict)), ('hasInstallScript', lambda v: isinstance(v, bool)),
                     ('gypfile', lambda v: isinstance(v, bool)), ('deprecated', lambda v: isinstance(v, (str, bool))),
                     ('license', lambda v: isinstance(v, (str, dict, list))), ('licenses', lambda v: isinstance(v, list)),
                     ('os', lambda v: isinstance(v, str) or _str_list(v)), ('cpu', lambda v: isinstance(v, str) or _str_list(v)),
                     ('libc', lambda v: isinstance(v, str) or _str_list(v)),
                     ('bin', lambda v: isinstance(v, str) or (isinstance(v, dict) and all(isinstance(x, str) for x in v.values()))),
                     ('engines', lambda v: isinstance(v, (dict, list))), ('optionalDependencies', lambda v: isinstance(v, dict)),
                     ('_npmUser', lambda v: isinstance(v, dict)), ('bundleDependencies', lambda v: isinstance(v, (bool, list))),
                     ('bundledDependencies', lambda v: isinstance(v, (bool, list))))


def check_packument(name, doc, versions):
    """A packument must be an object with `versions` and `time` objects, and the versions this review reads must be well-formed."""
    if not isinstance(doc, dict) or not isinstance(doc.get('versions'), dict) or not isinstance(doc.get('time'), dict) \
            or not all(isinstance(v, str) for v in doc['time'].values()):
        raise Unreachable('the registry document of %s is not the expected shape' % ascii(name))
    for version in versions:
        vdoc = doc['versions'].get(version)
        if vdoc is None:
            continue                    # a version the registry does not have is the finding L-REGISTRY
        problem = vdoc_shape_problem(vdoc)
        if problem:
            raise Unreachable('%s@%s: %s' % (ascii(name), ascii(version), problem))


def check_vuln(doc):
    """An OSV vulnerability record the classifier reads must have the documented types."""
    ok = isinstance(doc, dict) and isinstance(doc.get('id'), str)
    if ok:
        db = doc.get('database_specific')
        ok = (doc.get('aliases') is None or _str_list(doc['aliases'])) \
            and (db is None or (isinstance(db, dict) and (db.get('severity') is None or isinstance(db['severity'], str))
                                and (db.get('cwe_ids') is None or _str_list(db['cwe_ids'])))) \
            and (doc.get('severity') is None or (isinstance(doc['severity'], list) and all(
                isinstance(x, dict) and isinstance(x.get('score'), str) for x in doc['severity']))) \
            and (doc.get('withdrawn') is None or isinstance(doc['withdrawn'], str))
    if not ok:
        raise Unreachable('an OSV record is not the expected shape')


def keys_match(policy, live):
    if not isinstance(live, dict) or not isinstance(live.get('keys'), list):
        return False
    live_keys = {}
    for k in live['keys']:
        if not isinstance(k, dict) or not isinstance(k.get('keyid'), str):
            return False
        live_keys[k['keyid']] = k
    committed = {keyid: v['raw'] for keyid, v in policy.keys.items()}
    if set(live_keys) != set(committed):
        return False
    return all(all(live_keys[i].get(f) == committed[i][f] for f in REGISTRY_KEY_FIELDS) for i in committed)


def prefetch(net, names):
    out = {}
    if not names:
        return out
    with concurrent.futures.ThreadPoolExecutor(max_workers=FETCH_WORKERS) as pool:
        futures = {n: pool.submit(net.packument, n) for n in names}
        for n, fut in futures.items():
            out[n] = fut.result()
    return out


def osv_lookup(net, pairs):
    """{(name, version): [vuln id, ...]} through querybatch with pagination."""
    found = {p: [] for p in pairs}
    ordered = sorted(pairs)
    for start in range(0, len(ordered), OSV_BATCH):
        chunk = ordered[start:start + OSV_BATCH]
        queries = [{'package': {'name': n, 'ecosystem': 'npm'}, 'version': v} for n, v in chunk]
        reply = net.osv_batch(queries)
        results = reply.get('results') if isinstance(reply, dict) else None
        if not isinstance(results, list) or len(results) != len(chunk):
            raise Unreachable('OSV batch reply has the wrong shape')
        for pair, query, res in zip(chunk, queries, results):
            found[pair].extend(_osv_pair_ids(net, query, res))
    return found


def _osv_result(res):
    """(vuln ids, next page token or None) of one OSV result; Unreachable for a shape the rules do not read."""
    if not isinstance(res, dict):
        raise Unreachable('OSV result has the wrong shape')
    vulns = res.get('vulns')
    if vulns is not None and not (isinstance(vulns, list) and all(isinstance(v, dict) and isinstance(v.get('id'), str)
                                                                  for v in vulns)):
        raise Unreachable('OSV vulns is not a list of records with a string id')
    ids = [v['id'] for v in vulns or []]
    token = res.get('next_page_token')
    if token is not None and not (isinstance(token, str) and token):
        raise Unreachable('OSV next_page_token is not a non-empty string')
    return ids, token


def _osv_next_page(net, query, token):
    """The result of the next page of one query."""
    nxt = net.osv_batch([dict(query, page_token=token)])
    results = nxt.get('results') if isinstance(nxt, dict) else None
    if not isinstance(results, list) or len(results) != 1:
        raise Unreachable('OSV page reply has the wrong shape')
    return results[0]


def _osv_pair_ids(net, query, res):
    """Every vuln id of one query: the ids of its first result and of the pages that follow (at most 50)."""
    found = []
    pages = 0
    while True:
        ids, token = _osv_result(res)
        found.extend(ids)
        if token is None:
            return found
        pages += 1
        if pages > 50:
            raise Unreachable('OSV pagination did not end')
        res = _osv_next_page(net, query, token)


def judge_advisories(ctx, rep, entries):
    pairs = sorted({(name, version) for (_, name, version, _) in entries})
    ids = osv_lookup(ctx.net, pairs)
    verdict = {}
    for vid in sorted({i for v in ids.values() for i in v}):
        if vid.startswith('MAL-'):
            verdict[vid] = 'block'      # decided by the id; the detail record is not needed
            continue
        doc = ctx.net.osv_vuln(vid)
        if doc is None:
            raise Unreachable('OSV has no record for a listed id')
        check_vuln(doc)
        verdict[vid] = classify_vuln(doc)
    for key, name, version, _ in entries:
        subject = NAME_AT_VERSION % (name, version)
        kinds = [verdict[i] for i in ids[(name, version)]]
        if 'block' in kinds:
            rep.fail(L_ADVISORY, key, subject, 'ids ' + ', '.join(sorted(ids[(name, version)])))
        elif 'inform' in kinds:
            ctx.inform.append(('advisory-moderate-low', subject, ', '.join(sorted(ids[(name, version)]))))


def run_live(ctx, rep, entries):
    """entries: [(key, name, version, entry)]. Raises Unreachable."""
    live = ctx.net.keys()
    if not keys_match(ctx.policy, live):
        raise CannotCheck('STOP: the registry key list differs from the committed key material; a person compares it with ' + KEYS_URL)
    ctx.packs = prefetch(ctx.net, sorted({n for (_, n, _, _) in entries}))
    wanted = {}
    for _, n, v, _ in entries:
        wanted.setdefault(n, set()).add(v)
        if ctx.base_info is not None and ctx.base_info.ok:
            wanted[n].update(bv for (bn, bv, _) in ctx.base_info.entries.values() if bn == n)
    for n in sorted(ctx.packs):
        if ctx.packs[n] is not None:
            check_packument(n, ctx.packs[n], sorted(wanted[n]))
    for key, name, version, entry in sorted(entries):
        if ctx.packs.get(name) is None:
            rep.fail(L_REGISTRY, key, NAME_AT_VERSION % (name, version))
            continue
        judge_entry(ctx, rep, key, name, version, entry)
    judge_advisories(ctx, rep, [e for e in sorted(entries) if ctx.packs.get(e[1]) is not None])


# ---------------------------------------------------------------------------------------
# INFORM output (private; the repository keeps a hash and three counts)
# ---------------------------------------------------------------------------------------

def inform_rows(ctx, info, base_info, delta):
    rows = []
    base_names = base_info.names if base_info is not None and base_info.ok else set()
    base_pkgs = base_info.obj['packages'] if base_info is not None and base_info.ok else {}
    for name in sorted(info.names - base_names):
        rows.append(('new-name', name, ''))
    for key in sorted(delta):
        if key in base_pkgs:
            name, version, _ = info.entries[key]
            rows.append(('changed-entry', NAME_AT_VERSION % (name, version), key))
    rows.extend((k, s, d) for (k, s, d) in ctx.inform)
    return sorted(rows)


def render_inform(rows):
    lines = ['# Lock review INFORM table (private; never commit)', '', '| kind | subject | detail |', '|---|---|---|']
    for kind, subject, detail in rows:
        cells = [ascii(str(c))[1:-1].replace('|', '\\|') for c in (kind, subject, detail)]
        lines.append('| ' + ' | '.join(cells) + ' |')
    return '\n'.join(lines) + '\n'


def inform_counts(rows):
    return {'new_names': sum(1 for r in rows if r[0] == 'new-name'),
            'changed_entries': sum(1 for r in rows if r[0] == 'changed-entry'),
            'other': sum(1 for r in rows if r[0] not in ('new-name', 'changed-entry'))}


def account_home():
    return pwd.getpwuid(os.getuid()).pw_dir


def under(path, root):
    path = os.path.realpath(path)
    root = os.path.realpath(root)
    return path == root or path.startswith(root.rstrip('/') + '/')


def sandbox_roots():
    roots = {os.path.join(account_home(), 'opencode-sandbox')}
    if os.environ.get('HOME'):
        roots.add(os.path.join(os.environ['HOME'], 'opencode-sandbox'))
    return sorted(roots)


def refuse_under_sandbox(paths):
    for p in paths:
        if any(under(p, r) for r in sandbox_roots()):
            raise CannotCheck('refused: a path resolves under the sandbox directory')


def inside_repository(path):
    """True when path (not yet existing is fine) is under this script's repository or under any directory that holds a .git entry."""
    real = os.path.realpath(path)
    if under(real, str(REPO_ROOT)):
        return True
    d = os.path.dirname(real)
    while True:
        if os.path.lexists(os.path.join(d, '.git')):
            return True
        parent = os.path.dirname(d)
        if parent == d:
            return False
        d = parent


def write_new_file(path, data, mode):
    """Create a file that must not exist, never through a link."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path, flags, mode)
    try:
        with os.fdopen(fd, 'wb') as fh:
            fh.write(data)
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise


def read_input(path, limit, what):
    """None for the word none; otherwise the bytes of a regular file read without following a final link."""
    if path == 'none':
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError as exc:
        raise CannotCheck('cannot read %s: %s' % (what, exc.strerror))
    with os.fdopen(fd, 'rb') as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            raise CannotCheck('%s is not a regular file of at most %d bytes' % (what, limit))
        return fh.read(limit + 1)


# ---------------------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------------------

def build_parser():
    p = argparse.ArgumentParser(prog='lock_review.py', add_help=True, allow_abbrev=False)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--offline', action='store_true', help='S rules only; opens no socket')
    mode.add_argument('--online', action='store_true', help='S rules, L rules on the delta, registry and OSV lookups')
    mode.add_argument('--r-check', action='store_true', help='compare a re-resolved lock and the npm ls status (R rules)')
    p.add_argument('--ci', action='store_true', help='generic rule IDs and fixed text only')
    p.add_argument('--explain', action='store_true', help='print detail (local only)')
    p.add_argument('--full', action='store_true', help='L rules on the whole lock (local only; implies --online)')
    p.add_argument('--lock', default='none')
    p.add_argument('--base-lock', default=None, help='the base lock, or the word none when base has none; omitted: no base')
    p.add_argument('--stamp', default='none')
    p.add_argument('--base-stamp', default=None, help='the base stamp, or the word none; omitted: not used')
    p.add_argument('--policy')
    p.add_argument('--base-policy', default=None, help='the policy that grants L-rule exceptions (default: --policy)')
    p.add_argument('--package-json', default='none')
    p.add_argument('--base-package-json', default=None)
    p.add_argument('--before', default=None)
    p.add_argument('--today', default=None)
    p.add_argument('--t-pr', action='store_true', help='the pull request changes package.json, the lock or the stamp')
    p.add_argument('--inform-out', default=None)
    p.add_argument('--write-stamp', default=None)
    p.add_argument('--now', default=None, help='YYYY-MM-DDTHH:MM:SSZ for the stamp OSV time (write-stamp only)')
    p.add_argument('--npm-version', default=None)
    p.add_argument('--node-version', default=None)
    p.add_argument('--reresolved', default=None)
    p.add_argument('--ls-status', type=int, default=None)
    return p


def usage_error(message):
    sys.stderr.write('lock_review.py: %s\n' % message)
    return 2


def load_optional_lock(path, rep_for_base):
    data = read_input(path, LOCK_LIMIT, 'lock')
    if data is None:
        return None, None
    info = analyse_lock(data, rep_for_base)
    return data, info


def main(argv=None, net=None, stdout=None):
    out = stdout if stdout is not None else sys.stdout
    args = build_parser().parse_args(argv)
    problem = _mode_usage_problem(args, bool(os.environ.get('GITHUB_ACTIONS')))
    if problem is not None:
        return usage_error(problem)
    try:
        refuse_under_sandbox([str(SCRIPT), os.getcwd()] + [p for p in (args.lock, args.policy, args.stamp, args.package_json,
                              args.base_lock, args.reresolved) if p and p != 'none'])
        today = parse_date(args.today) if args.today is not None else None
    except CannotCheck as exc:
        return usage_error(str(exc))
    except ValueError:
        return usage_error('--today must be YYYY-MM-DD')
    if args.r_check:
        return run_r_check(args, out)
    problem = _review_usage_problem(args, today)
    if problem is not None:
        return usage_error(problem)
    return review(args, today, Report(), out, net)


def _mode_usage_problem(args, in_ci_env):
    """The usage error of the mode flags, or None. `--full` implies `--online`."""
    if not (args.offline or args.online or args.r_check or args.full):
        return 'one of --offline, --online or --r-check is required'
    if args.full:
        args.online = True
    if args.explain and args.ci:
        return '--explain and --ci are exclusive'
    if (args.explain or args.full or args.write_stamp or args.inform_out) and in_ci_env:
        return '--explain, --full, --write-stamp and --inform-out are local only (GITHUB_ACTIONS is set)'
    return None


def _stamp_arguments_incomplete(args):
    """True when --write-stamp lacks its --now (on --today), --npm-version or --node-version."""
    return bool(not args.now or not STAMP_TIME_RE.fullmatch(args.now) or not args.now.startswith(args.today)
                or not args.npm_version or not args.node_version)


def _review_usage_problem(args, today):
    """The usage error of the arguments of a review (not an R check), or None."""
    if today is None:
        return '--today is required (the date is an argument; this tool never asks the system for it)'
    if args.policy is None:
        return '--policy is required'
    if args.before is not None and not BEFORE_RE.fullmatch(args.before):
        return '--before must be YYYY-MM-DDT00:00:00Z'
    if (args.inform_out or args.write_stamp) and not args.online:
        return '--inform-out and --write-stamp need --online'
    if args.inform_out and inside_repository(args.inform_out):
        return '--inform-out refuses a path under a repository'
    if args.write_stamp and _stamp_arguments_incomplete(args):
        return '--write-stamp needs --now (on --today), --npm-version and --node-version'
    return None


def run_r_check(args, out):
    if args.lock == 'none' or args.reresolved is None or args.ls_status is None:
        return usage_error('--r-check needs --lock, --reresolved and --ls-status')
    rep = Report()
    try:
        lock = read_input(args.lock, LOCK_LIMIT, 'lock')
        again = read_input(args.reresolved, LOCK_LIMIT, 're-resolved lock')
    except CannotCheck as exc:
        rep.cannot(str(exc))
        for line in rep.lines():
            out.write(line + '\n')
        return 2
    if again != lock:
        rep.fail(R_RESOLVE, LOCK_NAME)
    if args.ls_status != 0:
        rep.fail(R_LS, LOCK_NAME)
    for line in rep.lines(ci=args.ci, explain=args.explain):
        out.write(line + '\n')
    return rep.exit_code()


def review(args, today, rep, out, net):
    state = {'base_nvs': frozenset()}
    try:
        judge_all(args, today, rep, out, net, state)
    except CannotCheck as exc:
        rep.cannot(str(exc))
    for line in rep.lines(ci=args.ci, explain=args.explain, base_nvs=state['base_nvs']):
        out.write(line + '\n')
    if not rep.findings and not rep.unchecked:
        out.write('PASS lock_review %s\n' % ('online' if args.online else 'offline'))
    return rep.exit_code()


def judge_all(args, today, rep, out, net, state):
    policy_bytes = read_input(args.policy, SMALL_LIMIT, 'policy')
    if policy_bytes is None:
        raise CannotCheck('--policy must name a file')
    policy = load_policy(policy_bytes, today, rep)
    exc_policy, trusted, base_policy = _base_policy_context(args, policy, today, rep)
    state['trusted'] = trusted
    state['head_policy'] = policy
    _notice_expired_records(policy, today, rep)
    lock_bytes = read_input(args.lock, LOCK_LIMIT, 'lock')
    stamp_bytes = read_input(args.stamp, SMALL_LIMIT, 'stamp')
    base_lock_bytes = read_input(args.base_lock or 'none', LOCK_LIMIT, 'base lock')
    base_stamp_bytes = read_input(args.base_stamp or 'none', SMALL_LIMIT, 'base stamp')
    pkg_bytes = read_input(args.package_json, SMALL_LIMIT, PACKAGE_NAME)
    base_pkg_bytes = read_input(args.base_package_json or 'none', SMALL_LIMIT, 'base package.json')
    info, base_info = _analyse_locks(lock_bytes, stamp_bytes, base_lock_bytes, rep, state)
    # T: the pull request changes package.json, the lock or the stamp. Each comparison needs its base file named
    # (a file or the word none); a base that is not given is not guessed.
    is_t = args.t_pr or args.online \
        or (args.base_lock is not None and lock_bytes != base_lock_bytes) \
        or (args.base_stamp is not None and stamp_bytes != base_stamp_bytes) \
        or (args.base_package_json is not None and pkg_bytes != base_pkg_bytes)
    if base_policy is not None and policy.obj is not None:
        _judge_policy_widening(policy, base_policy, is_t, rep)
    stamp = None
    # What makes a pull request stamp-only (the lock equals base's, whatever package.json does): one predicate (is_stamp_only) and one
    # rule (judge_stamp_only) for CI (below) and the writer (write_stamp). state['base_inputs'] is also what the delta is computed from.
    state['base_inputs'] = (args.base_package_json is not None, base_pkg_bytes, args.base_stamp is not None, base_stamp_bytes)
    state['stamp_only_inputs'] = (args.base_lock is not None and lock_bytes == base_lock_bytes, args.base_stamp is not None, base_stamp_bytes)
    # With --write-stamp the stamp is what this run writes: the S rules judge it after it is built (write_stamp).
    if lock_bytes is not None and not args.write_stamp:
        stamp = _judge_stamp_file(args, (stamp_bytes, lock_bytes, pkg_bytes), (info, base_info), (policy, exc_policy), (today, is_t), rep, state)
    if args.online and lock_bytes is not None:
        online_phase(args, today, rep, exc_policy, stamp, (info, base_info), (policy_bytes, lock_bytes, pkg_bytes), net, out, state)


def _base_policy_context(args, policy, today, rep):
    """(exc_policy, trusted, base_policy). What judges the lock live (licences, registry keys, exceptions) is the BASE policy whenever
    one is given: a pull request cannot widen the rules it is judged by. `none` means base has no policy (the bootstrap); an
    unreadable one fails closed."""
    exc_policy = policy
    trusted = policy
    base_policy = None
    if args.base_policy is not None:
        base_policy_bytes = read_input(args.base_policy, SMALL_LIMIT, 'base policy')
        exc_policy = None
        if base_policy_bytes is not None:
            base_policy = load_policy(base_policy_bytes, today, Report())
            if base_policy.ok:
                exc_policy = trusted = base_policy
            else:
                rep.fail(S_POLICY_BASE, POLICY_NAME)
                base_policy = None
        else:
            trusted = policy
    return exc_policy, trusted, base_policy


def _notice_expired_records(policy, today, rep):
    """A notice for the exception records of the policy that have expired."""
    if policy.ok:
        expired = sum(1 for r in policy.records.values() if parse_date(r['expiry']) < today)
        if expired:
            rep.notice('expired exception records: %d (inert; a later policy PR removes them)' % expired)


def _analyse_locks(lock_bytes, stamp_bytes, base_lock_bytes, rep, state):
    """(info, base_info): the analysis of the lock and of the base lock (None for one that was not given)."""
    info = None
    base_info = None
    if lock_bytes is None and stamp_bytes is not None:
        rep.fail(S_STAMP_MISSING, STAMP_NAME, detail='a stamp without a lock')
    if lock_bytes is not None:
        info = analyse_lock(lock_bytes, rep)
    if base_lock_bytes is not None:
        base_info = analyse_lock(base_lock_bytes, Report())
        if base_info.ok:
            state['base_nvs'] = frozenset(base_info.nvs)
    return info, base_info


def _judge_policy_widening(policy, base_policy, is_t, rep):
    """What the head policy widens of the base policy: a finding for a licence (or for any widening in a T pull request), otherwise a notice."""
    route = []
    for kind, message in policy_widening(policy, base_policy):
        if kind == 'licence' or is_t:
            rep.fail(S_POLICY_WIDEN, POLICY_NAME, message)
        else:
            route.append(message)
    if route:
        rep.notice('policy-only change: %d widening(s) of the base policy (keys, exception records), to be judged by a person (the Appendix A route)' % len(route))


def _judge_stamp_file(args, files, infos, policies, when, rep, state):
    """The S rules over the stamp file of a pull request that has a lock; the loaded stamp (None when there is none)."""
    stamp_bytes, lock_bytes, pkg_bytes = files
    info, base_info = infos
    policy, exc_policy = policies
    today, is_t = when
    if stamp_bytes is None:
        rep.fail(S_STAMP_MISSING, STAMP_NAME, detail='a lock without a stamp')
        return None
    stamp = load_stamp(stamp_bytes, rep)
    if stamp.ok:
        judge_stamp(stamp, lock_bytes, info, policy, base_info, today, is_t, args.before, rep)
        # lock unchanged and the stamp changed: no additions to what later runs carry forward, except a record for a package
        # that package.json re-judges (the online run then decides whether it was used)
        base_inputs = state['base_inputs']
        if is_stamp_only(state['stamp_only_inputs'], stamp_bytes):
            judge_stamp_only(stamp, base_inputs[3], rep, rejudged_nvs(info, base_info, pkg_bytes, base_inputs, stamp.obj['before']),
                             exc_policy)
    return stamp


def _online_package_json(pkg_bytes, rep):
    """(direct, allow) of the pull request's package.json for the online run; None after an L-INPUT finding."""
    if pkg_bytes is None:
        rep.fail(L_INPUT, PACKAGE_NAME)
        return None
    try:
        pkg = strict_json(pkg_bytes, SMALL_LIMIT)
    except ValueError:
        rep.fail(L_INPUT, PACKAGE_NAME, detail='not strict JSON')
        return None
    if not isinstance(pkg, dict):
        rep.fail(L_INPUT, PACKAGE_NAME, detail='not an object')
        return None
    return package_json_info(pkg)


def online_phase(args, today, rep, exc_policy, stamp, infos, files, net, out, state):
    """L rules on the delta (the whole lock with --full), then INFORM output and the optional stamp. `infos` is (info, base_info),
    `files` is (policy bytes, lock bytes, package.json bytes); the policy that judges is state['trusted']."""
    policy = state['trusted']
    info, base_info = infos
    policy_bytes, lock_bytes, pkg_bytes = files
    writing = bool(args.write_stamp)
    if not policy.ok or not info.ok or (not writing and (stamp is None or not stamp.ok)):
        rep.cannot('the S rules failed; the L rules were not run')
        return
    package_info = _online_package_json(pkg_bytes, rep)
    if package_info is None:
        return
    direct, allow = package_info
    before = parse_before(before_for(args.today) if writing else stamp.obj['before'])
    base_records = base_context_inputs(state)[2]
    ci_delta = lock_delta(info, base_info, direct, allow, before, state['base_inputs'])
    state['ci_delta'] = ci_delta            # what CI's online run judges for this pull request (the writer's self-check uses it)
    delta = set(info.entries) if args.full else ci_delta
    entries = [(k, info.entries[k][0], info.entries[k][1], info.entries[k][2]) for k in sorted(delta)]
    network = net if net is not None else HttpNetwork()
    ctx = LiveContext(policy, exc_policy, None if writing else stamp, before, today, direct, allow, base_info, network,
                      head_policy=state.get('head_policy'))
    try:
        run_live(ctx, rep, entries)
    except Unreachable as exc:
        rep.cannot('registry or OSV unreachable: ' + str(exc))
        return
    # Two categories of recorded exception, and the same rule in the writer and in CI (r11 A.3, an unchanged entry is not re-judged):
    # USED (this review's live rules needed it for a package in the delta) and CARRIED (the base stamp already held it and its package
    # is unchanged since base). CI refuses a record that is neither; the writer writes the used ones and the carried ones still in force.
    _judge_recorded_use(ctx, rep, None if writing else stamp, base_records, info, delta)
    rows = inform_rows(ctx, info, base_info, delta)
    table = render_inform(rows)
    _write_inform_table(args, table, len(rows), out)
    if args.write_stamp and not rep.findings and not rep.unchecked:
        write_stamp(args, ctx, info, base_info, policy_bytes, lock_bytes, pkg_bytes, table, rows, today, rep, state)


def _judge_recorded_use(ctx, rep, stamp, base_records, info, delta):
    """The writer (`stamp` is None) takes the carried records; CI judges that every record of the stamp was used or carried."""
    if stamp is None:
        ctx.carried = carried_in_force(ctx, base_records, info, delta)
        return
    # the stamp is the one this review would write: it records what was used or carried, and nothing else (a recorded exception
    # that cleared nothing would be carried forward by later runs as an exclude value)
    used = {record_key(r) for r in ctx.used.values()}
    for r in unused_records(stamp.obj['exceptions'], used, base_records, info, delta):
        rep.fail(L_STAMP_UNUSED, STAMP_NAME, NAME_AT_VERSION % (r['name'], r['version']), 'rule %s' % r['rule'])


def _write_inform_table(args, table, row_count, out):
    """With --inform-out, write the INFORM table to a new file and print its hash and row count."""
    if not args.inform_out:
        return
    try:
        write_new_file(args.inform_out, table.encode('utf-8'), 0o600)
    except OSError as exc:
        raise CannotCheck('cannot write the INFORM table: %s' % exc.strerror)
    out.write('NOTICE inform sha256=%s rows=%d\n' % (sha256_hex(table.encode('utf-8')), row_count))


def carried_in_force(ctx, base_records, info, delta):
    """What the writer carries: the base stamp's records whose package is unchanged and in the lock (carried_keys), and that are still in
    force (base policy record in force and equal to head's). The record written is the policy's. A lapsed one is dropped without the
    entry being judged again."""
    out = {}
    ctx.lapsed = []
    for k in sorted(carried_keys(base_records or [], base_records, info, delta)):
        rec = exception_for(ctx, k[0], k[1], k[2])
        if rec is not None:
            out[k] = rec
        else:
            ctx.lapsed.append(k)
    return out


def base_context_inputs(state):
    """(direct, allow, stamp records, before) of base's package.json and stamp; None for a side that was not given."""
    pkg_given, pkg_bytes, stamp_given, stamp_bytes = state.get('base_inputs', (False, None, False, None))
    direct = allow = records = before = None
    if pkg_given:
        direct, allow = set(), {}
        if pkg_bytes is not None:
            try:
                obj = strict_json(pkg_bytes, SMALL_LIMIT)
                if isinstance(obj, dict):
                    direct, allow = package_json_info(obj)
            except ValueError:                  # UnicodeDecodeError is a ValueError
                pass           # unreadable base package.json: nothing was direct or allowed, so every entry is re-judged
    if stamp_given:
        records = []
        if stamp_bytes is not None:
            parsed = load_stamp(stamp_bytes, Report())
            if parsed.ok:
                records = parsed.obj['exceptions']
                before = parse_before(parsed.obj['before'])
    return direct, allow, records, before


def cooldown_end(published):
    """The first review date on which `published` (a datetime) is no newer than that date's cut-off (before_for): from then on the
    package is outside the cooldown and the npm re-resolve needs no exclude value for it."""
    published = published.astimezone(datetime.timezone.utc)
    day = published.date()
    if published > published.replace(hour=0, minute=0, second=0, microsecond=0):
        day += datetime.timedelta(days=1)
    return day + datetime.timedelta(days=MIN_AGE_DAYS)


def lapsing_age_records(ctx, delta):
    """The age records this review used (for a package of `delta`) that expire before the package leaves the cooldown, as text. The
    record is in force today; once it lapses a later writer drops it and its exclude value, and the R re-resolve of a dependency pull
    request on a date between the expiry and `cooldown_end` runs without `--min-release-age-exclude` for the package and refuses. A
    prerelease needs the record whatever its age, but the cooldown is about the publish date alone, so the same date applies."""
    out = []
    for k in sorted(ctx.used_at):
        name, version, rule_name = k
        if rule_name != 'age' or not ctx.used_at[k] & delta:
            continue
        pack = ctx.packs.get(name)
        times = pack.get('time') if isinstance(pack, dict) and isinstance(pack.get('time'), dict) else {}
        published = parse_registry_time(times.get(version))
        if published is None:
            continue            # L-TIME refused it already
        expiry = parse_date(ctx.used[k]['expiry'])
        leaves = cooldown_end(published)
        if expiry + datetime.timedelta(days=1) < leaves:
            out.append('%s@%s published %s, record expires %s, needs to run to %s'
                       % (name, version, times.get(version), expiry.isoformat(), (leaves - datetime.timedelta(days=1)).isoformat()))
    return out


def write_stamp(args, ctx, info, base_info, policy_bytes, lock_bytes, pkg_bytes, table, rows, today, rep, state):
    base_names = base_info.names if base_info is not None and base_info.ok else set()
    recorded = dict(ctx.carried)
    recorded.update(ctx.used)
    records = [recorded[k] for k in sorted(recorded)]
    stamp = {
        'schema': 1,
        'lock_sha256': sha256_hex(lock_bytes),
        'before': before_for(args.today),
        'review_date': args.today,
        'min_age_days': MIN_AGE_DAYS,
        'npm': args.npm_version,
        'node': args.node_version,
        'reviewer_sha256': sha256_hex(SCRIPT.read_bytes()),
        'policy_sha256': sha256_hex(policy_bytes),
        'counts': lock_counts(info),
        'exceptions': records,
        'exclude_values': sorted({r['name'] for r in records if r['rule'] == 'age'}),
        'acknowledged_names': sorted(info.names - base_names),
        'inform_sha256': sha256_hex(table.encode('utf-8')),
        'inform_counts': inform_counts(rows),
        'osv_queried': args.now,
    }
    data = (json.dumps(stamp, indent=2, sort_keys=True) + '\n').encode('utf-8')
    check = Report()
    parsed = load_stamp(data, check)
    ci_delta = state['ci_delta']
    if parsed.ok:
        judge_stamp(parsed, lock_bytes, info, ctx.policy, base_info, today, True, args.before, check)
        # the stamp-only rule CI applies to this stamp: the same predicate, function and inputs (a stamp CI would refuse is not written)
        if is_stamp_only(state['stamp_only_inputs'], data):
            judge_stamp_only(parsed, state['stamp_only_inputs'][2], check,
                             rejudged_nvs(info, base_info, pkg_bytes, state['base_inputs'], stamp['before']), ctx.exc_policy)
        # the L-STAMP-UNUSED rule CI's online run applies, with the delta CI judges: a --full run also uses records for packages that
        # CI does not judge (an unchanged one the base stamp no longer holds), and CI would refuse the stamp that records them
        ci_used = {k for k, paths in ctx.used_at.items() if paths & ci_delta}
        for r in unused_records(parsed.obj['exceptions'], ci_used, base_context_inputs(state)[2], info, ci_delta):
            check.fail(L_STAMP_UNUSED, STAMP_NAME, NAME_AT_VERSION % (r['name'], r['version']), 'rule %s' % r['rule'])
    if check.findings:
        raise CannotCheck('the stamp this review would write fails the %s rules (a stamp CI would refuse is not written)' % ', '.join(check.ids()))
    lapses = lapsing_age_records(ctx, ci_delta)
    if lapses:
        raise CannotCheck('an age record expires before its package leaves the %d-day cooldown (R-RESOLVE would refuse after it lapses): %s. Extend it in a '
                          'policy-only pull request merged first, or wait until the package is outside the cooldown' % (MIN_AGE_DAYS, '; '.join(lapses)))
    try:
        write_new_file(args.write_stamp, data, 0o644)
    except OSError as exc:
        raise CannotCheck('cannot write the stamp: %s' % exc.strerror)
    rep.notice('stamp written, sha256=%s' % sha256_hex(data))
    if ctx.lapsed:
        rules = sorted({k[2] for k in ctx.lapsed})
        rep.notice('lapsed exception records not carried: %d (rules: %s)' % (len(ctx.lapsed), ', '.join(rules)))
        if 'age' in rules:
            rep.notice('an age record lapsed and its package stays in the lock: while that package is newer than the cut-off, the npm '
                       're-resolve (R-RESOLVE) refuses until the cut-off passes (at most %d days)' % MIN_AGE_DAYS)
            rep.notice('renewing the record (a policy-only pull request) brings its exclude value back only for a pull request that also '
                       'makes the review re-check that package (its allowScripts or direct-dependency input)')


if __name__ == '__main__':
    sys.exit(main())
