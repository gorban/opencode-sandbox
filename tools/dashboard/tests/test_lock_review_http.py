"""The HTTP client of lock_review.py against a fake opener: fixed hosts, no proxies, no redirects, size caps, generic headers."""
import io
import json
import pathlib
import sys
import unittest
import urllib.error
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import lock_review as lr  # noqa: E402
from tools.dashboard.tests.lock_review_support import CLEAR  # noqa: E402


class Opener:
    def __init__(self, reply=b'{}', error=None):
        self.reply = reply
        self.error = error
        self.requests = []

    def open(self, req, timeout=None):
        self.requests.append((req, timeout))
        if self.error is not None:
            raise self.error
        return io.BytesIO(self.reply)


def client(opener):
    with mock.patch.object(lr.urllib.request, 'build_opener', lambda *handlers: opener) as built:
        net = lr.HttpNetwork()
    return net


class Handlers(unittest.TestCase):
    def test_the_opener_has_no_proxy_and_no_redirect_handler(self):
        captured = []
        with mock.patch.object(lr.urllib.request, 'build_opener', lambda *handlers: captured.extend(handlers) or Opener()):
            lr.HttpNetwork()
        proxies = [h for h in captured if isinstance(h, lr.urllib.request.ProxyHandler)]
        self.assertEqual([p.proxies for p in proxies], [{}])
        self.assertIn(lr._NoRedirect, captured)
        self.assertIsNone(lr._NoRedirect().redirect_request(None, None, 302, 'Found', {}, 'https://elsewhere.example.invalid/'))


class Requests(unittest.TestCase):
    def test_a_packument_request(self):
        opener = Opener(b'{"name": "ms"}')
        net = client(opener)
        self.assertEqual(net.packument('ms'), {'name': 'ms'})
        req, timeout = opener.requests[0]
        self.assertEqual(req.full_url, 'https://registry.npmjs.org/ms')
        self.assertEqual(timeout, lr.HTTP_TIMEOUT)
        headers = {k.lower(): v for k, v in req.header_items()}
        self.assertEqual(headers, {'user-agent': 'dashboard-lock-review/1', 'accept': 'application/json'})
        self.assertIsNone(req.data)

    def test_a_scoped_name_is_one_path_component(self):
        opener = Opener()
        client(opener).packument('@scope/pkg')
        self.assertEqual(opener.requests[0][0].full_url, 'https://registry.npmjs.org/@scope%2Fpkg')

    def test_the_keys_and_osv_requests(self):
        opener = Opener(b'{"results": []}')
        net = client(opener)
        net.keys()
        net.osv_batch([{'package': {'name': 'ms', 'ecosystem': 'npm'}, 'version': '2.1.3'}])
        net.osv_vuln('GHSA-aaaa-bbbb-cccc')
        urls = [r.full_url for r, _ in opener.requests]
        self.assertEqual(urls, ['https://registry.npmjs.org/-/npm/v1/keys', 'https://api.osv.dev/v1/querybatch',
                                'https://api.osv.dev/v1/vulns/GHSA-aaaa-bbbb-cccc'])
        post = opener.requests[1][0]
        self.assertEqual(post.get_method(), 'POST')
        self.assertEqual(json.loads(post.data), {'queries': [{'package': {'name': 'ms', 'ecosystem': 'npm'}, 'version': '2.1.3'}]})
        self.assertEqual({k.lower() for k, _ in post.header_items()}, {'user-agent', 'accept', 'content-type'})

    def test_a_404_is_none_and_every_other_failure_is_unreachable(self):
        def http_error(code):
            body = io.BytesIO(b'failure')
            return urllib.error.HTTPError('https://registry.npmjs.org/x', code, 'x', {}, body), body

        missing, missing_body = http_error(404)
        self.assertIsNone(client(Opener(error=missing)).packument('ms'))
        self.assertTrue(missing_body.closed)
        for code in (500, 302, 429):
            error, body = http_error(code)
            with self.assertRaises(lr.Unreachable, msg=repr(error)):
                client(Opener(error=error)).packument('ms')
            self.assertTrue(body.closed)
        for error in (urllib.error.URLError('down'), OSError('reset'), TimeoutError()):
            with self.assertRaises(lr.Unreachable, msg=repr(error)):
                client(Opener(error=error)).packument('ms')

    def test_a_bad_body_is_unreachable_not_a_pass(self):
        for body in (b'', b'<html>', b'{"a": 1, "a": 2}', b'[NaN]', b'\xff\xfe', b'x' * 10):
            with self.assertRaises(lr.Unreachable, msg=body):
                client(Opener(body)).keys()

    def test_a_response_over_the_cap_is_unreachable(self):
        with mock.patch.object(lr, 'SMALL_LIMIT', 8):
            with self.assertRaises(lr.Unreachable):
                client(Opener(b'{"a": "' + b'x' * 20 + b'"}')).keys()

    def test_only_the_two_hosts_over_https_are_ever_requested(self):
        net = client(Opener())
        for url in (CLEAR + 'registry.npmjs.org/ms', 'https://registry.npmjs.org.example.invalid/ms', 'https://example.invalid/ms',
                    'https://user@registry.npmjs.org/ms', 'https://registry.npmjs.org:444/ms', 'file:///etc/passwd',
                    'https://api.osv.dev@example.invalid/'):
            with self.assertRaises(lr.Unreachable, msg=url):
                net._request(url)

    def test_nothing_reads_the_environment_for_credentials(self):
        opener = Opener()
        with mock.patch.dict('os.environ', {'NPM_TOKEN': 'secret-token', 'HTTPS_PROXY': 'http://proxy.example.invalid:3128',
                                            'npm_config__authToken': 'secret-token'}):
            client(opener).packument('ms')
        req = opener.requests[0][0]
        self.assertNotIn('secret-token', repr(req.header_items()))
        self.assertNotIn('authorization', {k.lower() for k, _ in req.header_items()})


if __name__ == '__main__':
    unittest.main()
