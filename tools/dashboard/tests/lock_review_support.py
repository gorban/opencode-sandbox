"""Shared helpers for the lock reviewer tests: a consistent fake world (lock, registry, OSV, keys, stamp, policy),
a signer for the test key, a fake network that records every call, and the negative-case registry behind the
rule-ID meta-test."""
import atexit
import base64
import contextlib
import copy
import datetime
import hashlib
import io
from unittest import mock
import json
import os
import pathlib
import shutil
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import lock_review as lr  # noqa: E402

CASES = {}
CLEAR = 'ht' + 'tp://'       # a clear-text scheme, built from fragments for the negative fixtures
TODAY = '2026-12-02'
REVIEW = '2026-12-02'
OLD_PUBLISHED = '2026-11-10T08:00:00.000Z'
REAL_POLICY = ROOT / 'tools' / 'dashboard' / 'review-policy.json'


def neg(*rule_ids):
    """A negative case: the function returns the rule IDs (or a Report) its run produced; they must contain the named ones."""
    def decorate(fn):
        for rule_id in rule_ids:
            CASES.setdefault(rule_id, []).append(fn)

        def test(self):
            result = fn(self)
            got = set(result.ids()) if isinstance(result, lr.Report) else set(result)
            missing = [r for r in rule_ids if r not in got]
            self.assertFalse(missing, 'rule ids not produced: %s (got %s)' % (missing, sorted(got)))
        test.__name__ = fn.__name__
        test.__doc__ = fn.__doc__
        test.rule_ids = rule_ids
        return test
    return decorate


def uncovered_rules(rules, cases):
    return sorted(set(rules) - set(cases))


# ------------------------------------------------------------------------------------- test signing key (P-256)

TEST_D = 0x1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5061728394a5b6c7d8e9f01
TEST_POINT = lr._ec_mul(TEST_D, lr.P256_G)
TEST_DER = lr.SPKI_P256_PREFIX + b'\x04' + TEST_POINT[0].to_bytes(32, 'big') + TEST_POINT[1].to_bytes(32, 'big')
TEST_KEYID = lr.ssh_fingerprint(TEST_DER)
OTHER_D = 0x2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5061728394a5b6c7d8e9f0102
OTHER_POINT = lr._ec_mul(OTHER_D, lr.P256_G)
OTHER_DER = lr.SPKI_P256_PREFIX + b'\x04' + OTHER_POINT[0].to_bytes(32, 'big') + OTHER_POINT[1].to_bytes(32, 'big')
OTHER_KEYID = lr.ssh_fingerprint(OTHER_DER)


def _der_int(n):
    b = n.to_bytes((n.bit_length() + 7) // 8 or 1, 'big')
    if b[0] & 0x80:
        b = b'\0' + b
    return b'\x02' + bytes([len(b)]) + b


def sign(message, d=TEST_D, k=0x7777777777777777777777777777777777777777777777777777777777777777):
    z = int.from_bytes(hashlib.sha256(message).digest(), 'big')
    r = lr._ec_mul(k, lr.P256_G)[0] % lr.P256_N
    s = pow(k, -1, lr.P256_N) * (z + r * d) % lr.P256_N
    body = _der_int(r) + _der_int(s)
    return b'\x30' + bytes([len(body)]) + body


def key_record(keyid=TEST_KEYID, der=TEST_DER, expires=None):
    return {'keyid': keyid, 'keytype': 'ecdsa-sha2-nistp256', 'scheme': 'ecdsa-sha2-nistp256',
            'key': base64.b64encode(der).decode(), 'expires': expires}


def make_policy(records=(), keys=None, licences=None):
    return {
        'schema': 1,
        'licences': licences or sorted('MIT ISC Apache-2.0 BSD-2-Clause BSD-3-Clause 0BSD BlueOak-1.0.0 MPL-2.0 CC0-1.0 Python-2.0 CC-BY-4.0'.split()),
        'registry_keys': keys if keys is not None else [key_record()],
        'exceptions': list(records),
    }


def rec(name='dash', version='1.0.1', rule='age', expiry='2026-12-20', **kw):
    out = {'name': name, 'version': version, 'rule': rule, 'reason': lr.EXCEPTION_REASONS[rule], 'expiry': expiry}
    if rule == 'deprecated-direct':
        out['message_sha256'] = hashlib.sha256(b'old').hexdigest()
    out.update(kw)
    return out


# ------------------------------------------------------------------------------------- lock, registry, OSV

def integrity_of(name, version):
    return 'sha512-' + base64.b64encode(hashlib.sha512(('%s@%s' % (name, version)).encode()).digest()).decode()


def dump(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + '\n').encode()


def lock_entry(name, version, **extra):
    e = {'version': version, 'resolved': lr.canonical_resolved(name, version), 'integrity': integrity_of(name, version),
         'license': 'MIT'}
    e.update(extra)
    return e


class World:
    """A lock, the registry that matches it and the package.json that declares it, all consistent."""

    def __init__(self):
        self.entries = {}                  # lock key -> lock entry
        self.packuments = {}               # name -> packument
        self.direct = {}
        self.allow_scripts = {}
        self.osv = {}                      # (name, version) -> [ids]
        self.vulns = {}

    def add(self, name, version, key=None, published=OLD_PUBLISHED, direct=False, lock=None, reg=None, sign_with=TEST_D,
            keyid=TEST_KEYID, signed=True):
        key = key or 'node_modules/' + name
        lock_e = lock_entry(name, version)
        lock_e.update(lock or {})
        self.entries[key] = lock_e
        if direct:
            self.direct[name] = version
        vdoc = {'name': name, 'version': version, 'license': 'MIT',
                'dist': {'tarball': lr.canonical_resolved(name, version), 'integrity': lock_e['integrity']}}
        if signed:
            message = ('%s@%s:%s' % (name, version, lock_e['integrity'])).encode()
            vdoc['dist']['signatures'] = [{'keyid': keyid, 'sig': base64.b64encode(sign(message, sign_with)).decode()}]
        vdoc.update(reg or {})
        pack = self.packuments.setdefault(name, {'name': name, 'versions': {}, 'time': {}})
        pack['versions'][version] = vdoc
        pack['time'][version] = published
        return lock_e, vdoc

    def lock(self):
        packages = {'': {'name': 'app', 'version': '0.0.1', 'dependencies': dict(self.direct)}}
        packages.update(copy.deepcopy(self.entries))
        return {'name': 'app', 'version': '0.0.1', 'lockfileVersion': 3, 'requires': True, 'packages': packages}

    def lock_bytes(self):
        return dump(self.lock())

    def package_json(self):
        return dump({'name': 'app', 'version': '0.0.1', 'dependencies': dict(self.direct), 'allowScripts': dict(self.allow_scripts)})

    def net(self, **kw):
        return FakeNet(self.packuments, self.osv, self.vulns, **kw)


class FakeNet:
    """Records every call. Raises on demand to model an outage."""

    def __init__(self, packuments, osv=None, vulns=None, keys=None, unreachable=False, osv_pages=None):
        self.packuments = packuments
        self.osv = osv or {}
        self.vulns = vulns or {}
        self.keys_doc = keys if keys is not None else {'keys': [key_record()]}
        self.unreachable = unreachable
        self.calls = []
        self.osv_pages = osv_pages or {}

    def _check(self, what):
        self.calls.append(what)
        if self.unreachable:
            raise lr.Unreachable('fake outage')

    def packument(self, name):
        self._check(('packument', name))
        return copy.deepcopy(self.packuments.get(name))

    def keys(self):
        self._check(('keys',))
        return copy.deepcopy(self.keys_doc)

    def osv_batch(self, queries):
        self._check(('osv_batch', len(queries)))
        results = []
        for q in queries:
            pair = (q['package']['name'], q['version'])
            token = q.get('page_token')
            if token:
                results.append({'vulns': [{'id': i} for i in self.osv_pages.get((pair, token), [])]})
                continue
            res = {'vulns': [{'id': i} for i in self.osv.get(pair, [])]} if self.osv.get(pair) else {}
            if pair in {p for (p, _t) in self.osv_pages}:
                res['next_page_token'] = next(t for (p, t) in self.osv_pages if p == pair)
            results.append(res)
        return {'results': results}

    def osv_vuln(self, vuln_id):
        self._check(('osv_vuln', vuln_id))
        return copy.deepcopy(self.vulns.get(vuln_id))


def make_stamp(world, lock_bytes=None, review=REVIEW, base_names=(), exceptions=(), exclude=(), **over):
    lock_bytes = lock_bytes if lock_bytes is not None else world.lock_bytes()
    info = lr.analyse_lock(lock_bytes, lr.Report())
    if not info.ok:
        info = lr.analyse_lock(World().lock_bytes(), lr.Report())      # a lock that cannot be counted: stamp an empty one
    ack = sorted(info.names - set(base_names))
    stamp = {
        'schema': 1, 'lock_sha256': hashlib.sha256(lock_bytes).hexdigest(), 'before': lr.before_for(review),
        'review_date': review, 'min_age_days': 7, 'npm': '11.20.0', 'node': '26.13.1',
        'reviewer_sha256': '1' * 64, 'policy_sha256': '2' * 64, 'counts': lr.lock_counts(info),
        'exceptions': list(exceptions), 'exclude_values': sorted(exclude), 'acknowledged_names': ack,
        'inform_sha256': '3' * 64, 'inform_counts': {'new_names': len(ack), 'changed_entries': 0, 'other': 0},
        'osv_queried': review + 'T10:00:00Z',
    }
    stamp.update(over)
    return stamp


_OPEN = []


def _remove_open_cases():
    for path in _OPEN:
        shutil.rmtree(path, ignore_errors=True)


atexit.register(_remove_open_cases)


class Case:
    """Files in a scratch directory and one call of lr.main over them (removed by close() or, failing that, at exit)."""

    def __init__(self):
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix='lr-test-')).resolve()
        _OPEN.append(self.dir)
        self.files = {}

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def put(self, name, data):
        if isinstance(data, (dict, list)):
            data = dump(data)
        elif isinstance(data, str):
            data = data.encode()
        path = self.dir / name
        path.write_bytes(data)
        return str(path)

    def run(self, argv, net=None, env=None):
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.dict(os.environ, env or {}), contextlib.redirect_stderr(err):
            if 'GITHUB_ACTIONS' not in (env or {}):
                os.environ.pop('GITHUB_ACTIONS', None)
            code = lr.main(argv, net=net, stdout=out)
        return code, out.getvalue() + err.getvalue()


def offline_args(case, lock=None, stamp=None, policy=None, base_lock=None, today=TODAY, extra=()):
    argv = ['--offline', '--today', today]
    argv += ['--policy', case.put('policy.json', policy if policy is not None else make_policy())]
    argv += ['--lock', case.put('lock.json', lock) if lock is not None else 'none']
    argv += ['--stamp', case.put('stamp.json', stamp) if stamp is not None else 'none']
    if base_lock is not None:
        argv += ['--base-lock', case.put('base-lock.json', base_lock)]
    return argv + list(extra)


def ids_of_output(output):
    return {line.split()[1] for line in output.splitlines() if line.startswith('FAIL ')}
