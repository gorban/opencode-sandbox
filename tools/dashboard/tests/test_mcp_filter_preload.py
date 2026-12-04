"""svelte-docs-preload.mjs: static rules on its source, and (with OC_DASHBOARD_PODMAN=1) a real-Podman probe of its
behaviour in a throwaway rootless box with no network, plus the real 0.1.31 server through the filter in both
protocol revisions (with OC_DASHBOARD_MCP_APP naming an install of @sveltejs/mcp 0.1.31 made in a box).

Node never runs on the host: every Node process here is `podman run --rm` through /usr/bin/distrobox-host-exec."""

import hashlib
import json
import os
import pathlib
import re
import shutil
import types
import tempfile
import threading
import time
import unittest

from tools.dashboard import box, mcp_filter as mf
from tools.dashboard.tests import mcp_filter_support as sup

ROOT = sup.ROOT
PRELOAD = ROOT / 'tools' / 'dashboard' / 'svelte-docs-preload.mjs'
PODMAN = '/usr/bin/podman'
IMAGE = 'docker.io/library/node:24-alpine'
PODMAN_ON = os.environ.get('OC_DASHBOARD_PODMAN') == '1'
MCP_APP = os.environ.get('OC_DASHBOARD_MCP_APP', '')


class PreloadSourceTests(unittest.TestCase):
    TEXT = PRELOAD.read_text(encoding='utf-8')
    CODE = '\n'.join(l for l in TEXT.splitlines() if not l.lstrip().startswith('//'))

    def test_it_reads_no_environment_variable(self):
        self.assertNotIn('process.env', self.CODE)
        self.assertNotIn('NODE_OPTIONS', self.CODE)
        self.assertNotIn('process.argv', self.CODE)
        self.assertIsNone(re.search(r'\benv\b', self.CODE))

    def test_it_imports_only_three_node_builtins(self):
        imports = re.findall(r"^import .* from '([^']+)';", self.TEXT, re.M)
        self.assertEqual(sorted(imports), ['node:crypto', 'node:fs', 'node:url'])
        self.assertNotIn('require(', self.TEXT)
        self.assertNotIn('import(', self.TEXT)

    def test_it_holds_no_constant_that_changes_on_a_refresh(self):
        self.assertIsNone(re.search(r'[0-9a-f]{64}', self.TEXT), 'a digest constant would route every refresh through tools/dashboard')
        self.assertIsNone(re.search(r'(svelte|kit|cli|mcp)@\d', self.TEXT))
        self.assertIsNone(re.search(r'\b[0-9a-f]{40}\b', self.TEXT))

    def test_it_opens_files_without_following_links(self):
        self.assertIn('O_NOFOLLOW', self.TEXT)
        self.assertIn('isFile()', self.TEXT)

    def test_it_serves_exactly_the_two_documented_endpoints(self):
        self.assertIn("'/docs/experimental/sections.json'", self.TEXT)
        self.assertIn('llms\\.txt', self.TEXT)
        self.assertIn("u.protocol === 'https:'", self.TEXT)
        self.assertIn("u.hostname === 'svelte.dev'", self.TEXT)
        for part in ("u.port === ''", "u.username === ''", "u.password === ''", "u.search === ''", "u.hash === ''", "method === 'GET'"):
            self.assertIn(part, self.TEXT)

    def test_it_throws_for_every_other_fetch(self):
        self.assertIn("throw new TypeError('svelte-docs: network access refused')", self.TEXT)

    def test_the_page_pattern_is_the_gate_pattern(self):
        self.assertIn(r'[A-Za-z0-9$@_-][A-Za-z0-9$@_.-]*)\.txt$/', self.TEXT)
        self.assertIn('(cli|kit|svelte)', self.TEXT)

    def test_every_case_of_the_probe_is_read_by_the_gated_class(self):
        """The probe class is skipped without OC_DASHBOARD_PODMAN=1; a case that it runs but never reads would pass unseen when the gate is set."""
        source = pathlib.Path(__file__).read_text(encoding='utf-8')
        gated = source.split('\nclass PreloadPodmanProbe(unittest.TestCase):', 1)[1].split('\nclass RealServerThroughTheFilter', 1)[0]
        names = re.findall(r"attempt\('([^']+)'", PROBE)
        self.assertEqual(len(names), len(set(names)))
        for name in ('request post', 'url object delete', 'init get over request post', 'no url', 'undefined'):
            self.assertIn(name, names)
        for name in names:
            with self.subTest(name):
                self.assertIn("'%s'" % name, gated)

    def test_the_probe_class_is_skipped_unless_the_gate_is_set(self):
        self.assertTrue(getattr(PreloadPodmanProbe, '__unittest_skip__', False) or PODMAN_ON)

    def test_it_says_it_is_not_the_network_control(self):
        self.assertIn('NOT a network control', self.TEXT)

    def test_it_exits_one_on_any_integrity_failure(self):
        self.assertIn('process.exit(1)', self.TEXT)
        for message in ('manifest hash mismatch', 'file hash mismatch', 'lock and snapshot must both exist or both be absent',
                        'duplicate path in manifest', 'bad path in manifest', 'manifest has no sections.json'):
            self.assertIn(message, self.TEXT)


# ---- the real-Podman probe ----

def host(*args, timeout=120, stdin=None, check=False):
    """`podman ARGS` on the host through box.host_command, so through box.podman_guard. A container this test starts by name
    is recorded by the guard when its `run` passes it, which is what lets the cleanup `rm -f` it by that exact name."""
    status, out, err = box.run_command(box.host_command([PODMAN, *args]), timeout=timeout, stdin=stdin)
    if check and status != 0:
        raise RuntimeError(f'podman {args[:2]} exited {status}: {err[-200:]!r}')
    return types.SimpleNamespace(returncode=status, stdout=out, stderr=err)


PROBE = r'''
const results = {};
const attempt = async (name, fn) => {
  try { const r = await fn(); results[name] = r; } catch (e) { results[name] = 'THROW ' + (e && e.constructor && e.constructor.name) + ': ' + e.message; }
};
const text = async (r) => ({ status: r.status, type: r.headers.get('content-type'), body: await r.text() });
await attempt('sections', async () => text(await fetch('https://svelte.dev/docs/experimental/sections.json')));
await attempt('sections url object', async () => text(await fetch(new URL('https://svelte.dev/docs/experimental/sections.json'))));
await attempt('sections request object', async () => text(await fetch(new Request('https://svelte.dev/docs/experimental/sections.json'))));
await attempt('page state', async () => text(await fetch('https://svelte.dev/docs/svelte/$state/llms.txt')));
await attempt('page load', async () => text(await fetch('https://svelte.dev/docs/kit/load/llms.txt')));
await attempt('unknown slug', async () => text(await fetch('https://svelte.dev/docs/svelte/nosuch/llms.txt')));
await attempt('unknown topic', async () => text(await fetch('https://svelte.dev/docs/ai/overview/llms.txt')));
await attempt('post', async () => text(await fetch('https://svelte.dev/docs/experimental/sections.json', { method: 'POST' })));
await attempt('other host', async () => text(await fetch('https://example.com/docs/experimental/sections.json')));
await attempt('subdomain', async () => text(await fetch('https://www.svelte.dev/docs/experimental/sections.json')));
await attempt('http scheme', async () => text(await fetch('http://svelte.dev/docs/experimental/sections.json')));
await attempt('port', async () => text(await fetch('https://svelte.dev:8443/docs/experimental/sections.json')));
await attempt('credentials', async () => text(await fetch('https://u:p@svelte.dev/docs/experimental/sections.json')));
await attempt('query', async () => text(await fetch('https://svelte.dev/docs/experimental/sections.json?x=1')));
await attempt('fragment', async () => text(await fetch('https://svelte.dev/docs/experimental/sections.json#x')));
await attempt('playground', async () => text(await fetch('https://svelte.dev/playground/embed')));
await attempt('dotdot', async () => text(await fetch('https://svelte.dev/docs/svelte/../../etc/passwd/llms.txt')));
await attempt('not a url', async () => text(await fetch('not a url')));
await attempt('request post', async () => text(await fetch(new Request('https://svelte.dev/docs/experimental/sections.json', { method: 'POST', body: 'x' }))));
await attempt('url object delete', async () => text(await fetch(new URL('https://svelte.dev/docs/experimental/sections.json'), { method: 'DELETE' })));
await attempt('init get over request post', async () => text(await fetch(new Request('https://svelte.dev/docs/experimental/sections.json', { method: 'POST', body: 'x' }), { method: 'get' })));
await attempt('no url', async () => text(await fetch({})));
await attempt('undefined', async () => text(await fetch(undefined)));
console.log(JSON.stringify(results));
'''


@unittest.skipUnless(PODMAN_ON, 'real-Podman probe: set OC_DASHBOARD_PODMAN=1')
class PreloadPodmanProbe(unittest.TestCase):
    """The preload in a rootless box with no network, with the same flags as the product box (no HOME, no host
    credentials, read-only mounts)."""

    @classmethod
    def setUpClass(cls):
        have = host('image', 'exists', IMAGE)
        if have.returncode != 0:
            raise unittest.SkipTest('image %s is not present locally (the probe never pulls)' % IMAGE)
        cls.root = pathlib.Path(box.make_scratch_dir('oc-box-scratch-'))          # a directory the guard accepts as a mount source
        os.chmod(cls.root, 0o755)
        cls.names = []

    @classmethod
    def tearDownClass(cls):
        for name in cls.names:
            try:
                host('rm', '-f', name)
            except box.PodmanRefused:
                pass                      # Podman never confirmed it: nothing of ours
        box.remove_scratch_tree(str(cls.root))

    def make_docs(self, snapshot=True):
        d = pathlib.Path(tempfile.mkdtemp(dir=self.root))
        os.chmod(d, 0o755)
        shutil.copy(PRELOAD, d / 'preload.mjs')
        if snapshot:
            snap = d / 'snapshot'
            sections = {'docs/svelte/$state': {'metadata': {'title': '$state'}, 'slug': 'docs/svelte/$state'},
                        'docs/kit/load': {'metadata': {'title': 'Loading data'}, 'slug': 'docs/kit/load'}}
            files = {'sections.json': json.dumps(sections, separators=(',', ':')).encode(),
                     'pages/docs/svelte/$state.txt': b'# $state\n\nthe state page\n',
                     'pages/docs/kit/load.txt': b'# load\n\nthe load page\n'}
            entries = []
            for path, data in sorted(files.items()):
                target = snap / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                entries.append({'path': path, 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(), 'class': 'raw'})
            manifest = json.dumps({'files': entries}, sort_keys=True, separators=(',', ':')).encode()
            (snap / 'manifest.json').write_bytes(manifest)
            (d / 'svelte-docs.lock').write_text(json.dumps({'manifest_sha256': hashlib.sha256(manifest).hexdigest()}))
            for sub in (snap, snap / 'pages', snap / 'pages' / 'docs', snap / 'pages' / 'docs' / 'svelte', snap / 'pages' / 'docs' / 'kit'):
                os.chmod(sub, 0o755)
            for f in snap.rglob('*'):
                if f.is_file():
                    os.chmod(f, 0o644)
            os.chmod(d / 'svelte-docs.lock', 0o644)
        os.chmod(d / 'preload.mjs', 0o644)
        return d

    def node(self, docs, script_text=None, timeout=60, extra_mounts=()):
        probe = self.root / ('probe-%d.mjs' % len(self.names))
        probe.write_text(script_text if script_text is not None else "await import('/opt/svelte-docs/preload.mjs');\n" + PROBE.replace('const results', 'const results', 1))
        os.chmod(probe, 0o644)
        name = box.probe_name('s3probe')
        self.names.append(name)
        args = ['run', '--rm', '--name', name, '--pull=never', '--network=none', '--http-proxy=false', '--no-hosts',
                '--cap-drop=all', '--security-opt=no-new-privileges', '--read-only', '--pids-limit=64', '--memory=512m',
                '-e', 'HOME=/tmp', '-v', '%s:/opt/svelte-docs:ro,z' % docs, '-v', '%s:/opt/probe.mjs:ro,z' % probe]
        for m in extra_mounts:
            args += ['-v', m]
        args += [IMAGE, 'node', '/opt/probe.mjs']
        return host(*args, timeout=timeout)

    def results(self, docs):
        done = self.node(docs)
        self.assertEqual(done.returncode, 0, done.stderr.decode()[:500])
        return json.loads(done.stdout.decode().strip().splitlines()[-1])

    def assertRefused(self, value):
        self.assertTrue(value.startswith('THROW TypeError: svelte-docs: network access refused'), value)

    def test_no_snapshot_mode_serves_an_empty_section_list_and_404_for_every_page(self):
        r = self.results(self.make_docs(snapshot=False))
        self.assertEqual(r['sections']['status'], 200)
        self.assertEqual(r['sections']['body'], '{}')
        self.assertTrue(r['sections']['type'].startswith('application/json'))
        self.assertEqual(r['page state']['status'], 404)
        self.assertEqual(r['page load']['status'], 404)

    def test_snapshot_mode_serves_the_committed_bytes(self):
        docs = self.make_docs()
        r = self.results(docs)
        self.assertEqual(r['sections']['body'].encode(), (docs / 'snapshot' / 'sections.json').read_bytes())
        self.assertEqual(r['sections url object']['body'], r['sections']['body'])
        self.assertEqual(r['sections request object']['body'], r['sections']['body'])
        self.assertEqual(r['init get over request post']['body'], r['sections']['body'])
        self.assertEqual(r['init get over request post']['status'], 200)
        self.assertEqual(r['page state']['body'], '# $state\n\nthe state page\n')
        self.assertEqual(r['page state']['type'], 'text/plain; charset=utf-8')
        self.assertEqual(r['page load']['body'], '# load\n\nthe load page\n')

    def test_an_unknown_slug_or_topic_is_a_404_not_a_file_lookup(self):
        for docs in (self.make_docs(), self.make_docs(snapshot=False)):
            r = self.results(docs)
            self.assertEqual(r['unknown slug']['status'], 404)
            self.assertEqual(r['unknown topic']['status'], 404)

    def test_every_other_global_fetch_throws(self):
        r = self.results(self.make_docs())
        for key in ('post', 'other host', 'subdomain', 'http scheme', 'port', 'credentials', 'query', 'fragment',
                    'playground', 'not a url', 'request post', 'url object delete', 'no url', 'undefined'):
            with self.subTest(key=key):
                self.assertRefused(r[key])

    def test_a_dotdot_path_is_not_served(self):
        r = self.results(self.make_docs())
        value = r['dotdot']
        self.assertTrue(value.startswith('THROW') or value['status'] == 404, value)

    def exits(self, docs, message):
        done = self.node(docs)
        self.assertEqual(done.returncode, 1, done.stdout.decode()[:300])
        self.assertIn('svelte-docs: ' + message, done.stderr.decode())
        self.assertEqual(done.stdout, b'')

    def test_a_flipped_page_byte_stops_the_start(self):
        docs = self.make_docs()
        page = docs / 'snapshot' / 'pages' / 'docs' / 'svelte' / '$state.txt'
        data = bytearray(page.read_bytes())
        data[3] ^= 1
        page.write_bytes(bytes(data))
        self.exits(docs, 'file hash mismatch')

    def test_an_edited_manifest_stops_the_start(self):
        docs = self.make_docs()
        manifest = docs / 'snapshot' / 'manifest.json'
        manifest.write_bytes(manifest.read_bytes() + b'\n')
        self.exits(docs, 'manifest hash mismatch')

    def test_a_lock_without_a_snapshot_stops_the_start(self):
        docs = self.make_docs()
        shutil.rmtree(docs / 'snapshot')
        self.exits(docs, 'lock and snapshot must both exist or both be absent')

    def test_a_snapshot_without_a_lock_stops_the_start(self):
        docs = self.make_docs()
        (docs / 'svelte-docs.lock').unlink()
        self.exits(docs, 'lock and snapshot must both exist or both be absent')

    def test_a_lock_that_is_not_json_stops_the_start(self):
        docs = self.make_docs()
        (docs / 'svelte-docs.lock').write_text('not json')
        self.exits(docs, 'lock is not valid JSON')

    def test_a_lock_with_a_bad_digest_stops_the_start(self):
        for value in ('abc', 'A' * 64, 5, None):
            with self.subTest(value=value):
                docs = self.make_docs()
                (docs / 'svelte-docs.lock').write_text(json.dumps({'manifest_sha256': value}))
                self.exits(docs, 'lock has no manifest_sha256')

    def rewrite_manifest(self, docs, change):
        snap = docs / 'snapshot'
        manifest = json.loads((snap / 'manifest.json').read_text())
        change(manifest)
        data = json.dumps(manifest, sort_keys=True, separators=(',', ':')).encode()
        (snap / 'manifest.json').write_bytes(data)
        (docs / 'svelte-docs.lock').write_text(json.dumps({'manifest_sha256': hashlib.sha256(data).hexdigest()}))

    def test_a_manifest_path_outside_the_pattern_stops_the_start(self):
        for bad in ('pages/docs/ai/overview.txt', 'pages/docs/svelte/../../x.txt', 'pages/docs/svelte/.hidden.txt', '/etc/passwd',
                    'pages/docs/svelte/a b.txt', 'pages/docs/svelte/x.md', 'manifest.json', 'pages/docs/svelte/$state.txt/'):
            with self.subTest(bad=bad):
                docs = self.make_docs()
                self.rewrite_manifest(docs, lambda m: m['files'].append({'path': bad, 'bytes': 0, 'sha256': '0' * 64}))
                self.exits(docs, 'bad path in manifest')

    def test_a_duplicate_manifest_path_stops_the_start(self):
        docs = self.make_docs()
        self.rewrite_manifest(docs, lambda m: m['files'].append(dict(m['files'][0])))
        self.exits(docs, 'duplicate path in manifest')

    def test_a_manifest_without_sections_stops_the_start(self):
        docs = self.make_docs()
        self.rewrite_manifest(docs, lambda m: m.update(files=[e for e in m['files'] if e['path'] != 'sections.json']))
        self.exits(docs, 'manifest has no sections.json')

    def test_a_symlink_in_the_snapshot_stops_the_start(self):
        docs = self.make_docs()
        page = docs / 'snapshot' / 'pages' / 'docs' / 'svelte' / '$state.txt'
        content = page.read_bytes()
        (docs / 'snapshot' / 'real.txt').write_bytes(content)
        page.unlink()
        page.symlink_to('../../../real.txt')
        done = self.node(docs)
        self.assertEqual(done.returncode, 1)
        self.assertIn('svelte-docs: cannot open', done.stderr.decode())

    def test_a_missing_file_stops_the_start(self):
        docs = self.make_docs()
        (docs / 'snapshot' / 'pages' / 'docs' / 'kit' / 'load.txt').unlink()
        self.exits(docs, 'cannot open')

    def test_a_wrong_size_stops_the_start(self):
        docs = self.make_docs()
        self.rewrite_manifest(docs, lambda m: m['files'][0].update(bytes=m['files'][0]['bytes'] + 1))
        self.exits(docs, 'file hash mismatch')

    def test_the_container_has_no_network(self):
        script = ("import net from 'node:net';\n"
                  "const s = net.connect({host: '1.1.1.1', port: 443, timeout: 3000});\n"
                  "s.on('error', (e) => { console.log('NOCONNECT ' + e.code); process.exit(0); });\n"
                  "s.on('connect', () => { console.log('CONNECTED'); process.exit(1); });\n"
                  "s.on('timeout', () => { console.log('TIMEOUT'); process.exit(0); });\n")
        done = self.node(self.make_docs(snapshot=False), script)
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertNotIn(b'CONNECTED', done.stdout)

    def test_no_container_is_left_behind(self):
        self.results(self.make_docs(snapshot=False))
        listing = host('ps', '-a', '--filter', 'name=oc-dashboard-s3probe-', '--format', '{{.Names}}')
        self.assertEqual([n for n in listing.stdout.decode().split() if n in self.names], [])          # none of ours


# ---- the real 0.1.31 server through the filter, both revisions ----

CAPS = sup.CAPS
CLIENT = {'name': 'claude-code', 'version': '2.1.332'}
META = {mf.META_PROTOCOL: '2026-07-28', mf.META_CAPS: CAPS, mf.META_CLIENT_INFO: CLIENT}


@unittest.skipUnless(PODMAN_ON and MCP_APP, 'real server probe: set OC_DASHBOARD_PODMAN=1 and OC_DASHBOARD_MCP_APP=<dir with node_modules/@sveltejs/mcp 0.1.31>')
class RealServerThroughTheFilter(unittest.TestCase):
    """The stock server in a rootless box with --network=none, started with the preload and reached through relay()."""

    @classmethod
    def setUpClass(cls):
        if host('image', 'exists', IMAGE).returncode != 0:
            raise unittest.SkipTest('image %s is not present locally' % IMAGE)
        server_js = pathlib.Path(MCP_APP) / 'node_modules' / '@sveltejs' / 'mcp' / 'dist' / 'index.mjs'
        digest = hashlib.sha256(server_js.read_bytes()).hexdigest()
        if digest != 'c1b4f47b84ed4027ef16f2f2145c0d3fc81b1ed0ed2768870388e7c371674398':
            raise unittest.SkipTest('OC_DASHBOARD_MCP_APP is not @sveltejs/mcp 0.1.31 (index.mjs sha256 %s)' % digest)
        cls.root = pathlib.Path(box.make_scratch_dir('oc-box-scratch-'))
        os.chmod(cls.root, 0o755)
        cls.app = cls.root / 'app'          # a copy of the operator's install: the guard mounts (and relabels) only directories this process made
        shutil.copytree(MCP_APP, cls.app, symlinks=True)
        cls.docs = cls.root / 'docs'
        cls.docs.mkdir()
        os.chmod(cls.docs, 0o755)
        shutil.copy(PRELOAD, cls.docs / 'preload.mjs')
        os.chmod(cls.docs / 'preload.mjs', 0o644)
        cls.names = []

    @classmethod
    def tearDownClass(cls):
        for name in cls.names:
            try:
                host('rm', '-f', name)
            except box.PodmanRefused:
                pass                      # Podman never confirmed it: nothing of ours
        box.remove_scratch_tree(str(cls.root))

    def spawn(self, preload=True):
        """create (confirmed by Podman, so the guard knows the name), then start --attach -i: the one process this class
        holds a pipe to. The container is --rm; the cleanup removes it by its exact name if it is still there."""
        name = box.probe_name('s3srv')
        self.names.append(name)
        node = ['node'] + (['--import=/opt/svelte-docs/preload.mjs'] if preload else []) + ['/app/node_modules/@sveltejs/mcp/dist/index.mjs']
        create = [PODMAN, 'create', '-i', '--rm', '--name', name, '--pull=never', '--network=none', '--http-proxy=false',
                  '--no-hosts', '--cap-drop=all', '--security-opt=no-new-privileges', '--read-only', '--pids-limit=256',
                  '--memory=1g', '-e', 'HOME=/tmp', '-v', '%s:/app:ro,z' % self.app, '-v', '%s:/opt/svelte-docs:ro,z' % self.docs,
                  IMAGE] + node
        status, _, err = box.run_command(box.host_command(create), timeout=120)
        self.assertEqual(status, 0, err)
        self.addCleanup(host, 'rm', '-f', name)
        proc = box.spawn(box.host_command([PODMAN, 'start', '--attach', '--interactive', name]), stdin=box.PIPE,
                         stdout=box.PIPE, stderr=box.DEVNULL)
        self.addCleanup(self.close_pipes, proc)
        return proc

    @staticmethod
    def close_pipes(proc):
        for pipe in (proc.stdin, proc.stdout):
            try:
                pipe.close()
            except (OSError, ValueError):
                pass

    def session(self, revision, messages, through_filter=True, wait=2.0):
        """Run `messages` (JSON objects) through the relay (or raw) and return (status, lines the client saw)."""
        proc = self.spawn()
        lines = []
        if not through_filter:
            for message in messages:
                proc.stdin.write(sup.line(message) + b'\n')
                proc.stdin.flush()
            time.sleep(wait + 2)
            proc.stdin.close()
            lines = [l.rstrip(b'\n') for l in proc.stdout]
            proc.wait(timeout=60)
            return None, lines
        r_in, w_in = os.pipe()
        r_out, w_out = os.pipe()
        client_in, client_out = os.fdopen(r_in, 'rb'), os.fdopen(w_out, 'wb')
        harness_w, harness_r = os.fdopen(w_in, 'wb'), os.fdopen(r_out, 'rb')
        result = {}
        thread = threading.Thread(target=lambda: result.update(status=mf.relay(client_in, client_out, proc.stdin, proc.stdout, on_kill=proc.kill, eof_grace=20.0)), daemon=True)
        thread.start()
        reader = threading.Thread(target=lambda: lines.extend(l.rstrip(b'\n') for l in harness_r), daemon=True)
        reader.start()
        for message in messages:
            harness_w.write(sup.line(message) + b'\n')
            harness_w.flush()
            time.sleep(0.5)
        time.sleep(wait)
        harness_w.close()
        thread.join(60)
        client_out.close()
        reader.join(10)
        proc.kill()
        proc.wait(timeout=30)
        for f in (client_in, harness_r):
            f.close()
        self.assertFalse(thread.is_alive())
        return result.get('status'), lines

    def script(self, revision):
        ids = iter(range(1, 100))

        def req(method, params=None):
            p = dict(params or {})
            if revision != 'legacy':
                p['_meta'] = META
            m = {'jsonrpc': '2.0', 'id': next(ids), 'method': method}
            if p:
                m['params'] = p
            return m
        out = []
        if revision == 'legacy':
            out.append(req('initialize', {'protocolVersion': '2025-11-25', 'capabilities': CAPS, 'clientInfo': CLIENT}))
            out.append({'jsonrpc': '2.0', 'method': 'notifications/initialized'})
        else:
            out.append(req('server/discover'))
        out += [req('tools/list'), req('resources/list'), req('prompts/list'), req('tools/call', {'name': 'list-sections', 'arguments': {}}),
                req('tools/call', {'name': 'get-documentation', 'arguments': {'section': 'nosuch'}}),
                req('tools/call', {'name': 'svelte-autofixer', 'arguments': {'code': '<script>let a = $state(0);</script>\n{a}\n', 'desired_svelte_version': 5}}),
                req('tools/call', {'name': 'playground-link', 'arguments': {'name': 't', 'tailwind': False, 'files': {'App.svelte': '<h1>x</h1>'}}})]
        return out

    def test_both_revisions_work_and_nothing_ui_crosses(self):
        for revision in ('legacy', '2026-07-28'):
            with self.subTest(revision=revision):
                status, lines = self.session(revision, self.script(revision))
                self.assertEqual(status, mf.EXIT_OK)
                messages = [json.loads(l) for l in lines]
                for m in messages:
                    self.assertEqual(sup.ui_leaks(m), [], m)
                by_id = {m['id']: m for m in messages if 'id' in m}
                first = 1
                tools_id = first + (1 if revision == 'legacy' else 1)
                tools = [m for m in messages if 'result' in m and 'tools' in m['result']][0]['result']['tools']
                self.assertEqual([t['name'] for t in tools], ['get-documentation', 'list-sections', 'svelte-autofixer'])
                last = max(by_id)
                self.assertEqual(by_id[last]['error']['code'], -32602, 'playground-link is refused by the filter')
                prompts = [m for m in messages if 'result' in m and 'prompts' in m['result']][0]
                self.assertEqual(prompts['result']['prompts'], [])
                texts = [m['result']['content'][0]['text'] for m in messages if 'result' in m and 'content' in m['result']]
                self.assertEqual(hashlib.sha256(texts[0].encode()).hexdigest(), '0efdf89ba16e2a44155696720a8b35a7dee898bbab1df7dc7c27d5fa15a659b2')
                self.assertEqual(hashlib.sha256(texts[1].encode()).hexdigest(), 'a5a4ef569cf1b228adce2e538781291220ea3a802aa97633c0c43847a09b9ab4')
                fixed = [m for m in messages if 'result' in m and 'structuredContent' in m['result']]
                self.assertEqual(len(fixed), 1)

    def test_red_control_without_the_filter_playground_link_is_listed_and_works(self):
        status, lines = self.session('legacy', self.script('legacy'), through_filter=False)
        messages = [json.loads(l) for l in lines]
        tools = [m for m in messages if 'result' in m and 'tools' in m['result']][0]['result']['tools']
        self.assertIn('playground-link', [t['name'] for t in tools])
        self.assertTrue(any('https://svelte.dev/playground' in l.decode() for l in lines))

    def test_red_control_without_the_preload_the_server_dies_offline(self):
        proc = self.spawn(preload=False)
        started = time.time()
        try:
            proc.wait(timeout=40)
        except box.TimeoutExpired:
            proc.kill()
            self.fail('the stock server stayed up offline without the preload')
        self.assertNotEqual(proc.returncode, 0)
        self.assertLess(time.time() - started, 40)


if __name__ == '__main__':
    unittest.main()
