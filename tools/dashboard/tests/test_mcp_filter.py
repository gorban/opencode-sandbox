"""The stdio filter of decision 2b: framing and parsing, the one URI predicate, the client table, the server tables
(one test per row), the recorded real traffic of @sveltejs/mcp 0.1.31 in both protocol revisions, and one test per
leaked shape of the two hostile probe servers of the filter review.

Pure tests: no Podman, no Node, no network. The relay (threads, pipes) is in test_mcp_filter_relay.py."""

import io
import json
import re
import unittest
from unittest import mock

from tools.dashboard import mcp_filter as mf
from tools.dashboard.tests import mcp_filter_support as sup
from tools.dashboard.tests.mcp_filter_support import line, primed, request, server_error, server_reply, tool


def make_tests(cls, rows, body):
    """Add one test method per table row, so a failing row is named."""
    for index, row in enumerate(rows):
        name = re.sub(r'[^a-z0-9]+', '_', row[0].lower()).strip('_')

        def method(self, row=row):
            body(self, *row[1:])
        method.__name__ = 'test_%03d_%s' % (index, name)
        method.__doc__ = row[0]
        setattr(cls, method.__name__, method)
    return cls


# ---------------------------------------------------------------------------------------------------------------
# Framing and parsing
# ---------------------------------------------------------------------------------------------------------------

def nested(depth):
    return b'{"a":' * depth + b'1' + b'}' * depth


BAD_LINES = [
    ('UTF-16 with BOM', '{"a":1}'.encode('utf-16')),
    ('UTF-16 little endian without BOM', '{"a":1}'.encode('utf-16-le')),
    ('UTF-32', '{"a":1}'.encode('utf-32')),
    ('UTF-8 BOM prefix', b'\xef\xbb\xbf{"a":1}'),
    ('invalid UTF-8 byte', b'{"a":"\xff"}'),
    ('overlong UTF-8', b'{"a":"\xc0\xaf"}'),
    ('NaN', b'{"a":NaN}'),
    ('Infinity', b'{"a":Infinity}'),
    ('negative Infinity', b'{"a":-Infinity}'),
    ('1e400 is infinity in Python', b'{"a":1e400}'),
    ('-1e400', b'{"a":-1e400}'),
    ('1e5000', b'{"a":1e5000}'),
    ('duplicate key', b'{"a":1,"a":2}'),
    ('duplicate key by escape', b'{"a":1,"\\u0061":2}'),
    ('duplicate key nested', b'{"x":{"a":1,"a":1}}'),
    ('duplicate key in a list element', b'{"x":[{"a":1,"a":1}]}'),
    ('lone surrogate escape in a value', b'{"a":"\\ud800"}'),
    ('lone low surrogate in a value', b'{"a":"\\udc00"}'),
    ('lone surrogate escape in a key', b'{"\\ud800":1}'),
    ('lone surrogate nested in a list', b'{"a":[["\\ud800"]]}'),
    ('batch', b'[{"jsonrpc":"2.0","id":1,"method":"ping"}]'),
    ('empty array', b'[]'),
    ('number', b'1'),
    ('string', b'"x"'),
    ('null', b'null'),
    ('true', b'true'),
    ('empty line', b''),
    ('spaces only', b'   '),
    ('trailing garbage', b'{"a":1} x'),
    ('two objects', b'{"a":1}{"a":2}'),
    ('truncated', b'{"a":'),
    ('single quotes', b"{'a':1}"),
    ('raw control character in a string', b'{"a":"\x01"}'),
    ('raw newline in a string', b'{"a":"x\ny"}'),
    ('recursion beyond the interpreter limit', b'[' * 200000),
    ('nesting beyond 100 levels', nested(101)),
    ('integer 2^53', b'{"a":9007199254740992}'),
    ('integer -2^53', b'{"a":-9007199254740992}'),
    ('integer of 5000 digits', b'{"a":' + b'9' * 5000 + b'}'),
    ('integer 2^53 as id', b'{"jsonrpc":"2.0","id":9007199254740993,"method":"ping"}'),
]

GOOD_LINES = [
    ('plain object', b'{"a":1}', {'a': 1}),
    ('2^53-1', b'{"a":9007199254740991}', {'a': 2 ** 53 - 1}),
    ('-(2^53-1)', b'{"a":-9007199254740991}', {'a': -(2 ** 53 - 1)}),
    ('negative zero integer', b'{"a":-0}', {'a': 0}),
    ('finite float', b'{"a":1.5}', {'a': 1.5}),
    ('large finite float', b'{"a":1e300}', {'a': 1e300}),
    ('surrogate pair escape', b'{"a":"\\ud83d\\ude00"}', {'a': '\U0001f600'}),
    ('raw non-ASCII text', '{"a":"café  "}'.encode('utf-8'), {'a': 'café  '}),
    ('trailing carriage return', b'{"a":1}\r', {'a': 1}),
    ('leading and trailing spaces', b'  {"a":1}  ', {'a': 1}),
    ('nesting of 99 levels', nested(99), None),
]


class ParseTests(unittest.TestCase):
    def test_non_bytes_is_refused(self):
        with self.assertRaises(mf.ParseFail):
            mf.parse_line('{"a":1}')

    def test_batch_is_flagged(self):
        with self.assertRaises(mf.ParseFail) as ctx:
            mf.parse_line(b'[]')
        self.assertTrue(ctx.exception.batch)

    def test_bool_is_not_an_integer_after_parse(self):
        self.assertIs(type(mf.parse_line(b'{"a":true}')['a']), bool)

    def test_json_loads_would_accept_what_the_filter_refuses(self):
        """The reason for decoding first: the stdlib alone decodes a UTF-16 line and a BOM-prefixed line."""
        self.assertEqual(json.loads('{"a":1}'.encode('utf-16')), {'a': 1})
        self.assertEqual(json.loads(b'\xef\xbb\xbf{"a":1}'), {'a': 1})
        for raw in ('{"a":1}'.encode('utf-16'), b'\xef\xbb\xbf{"a":1}'):
            with self.assertRaises(mf.ParseFail):
                mf.parse_line(raw)

    def test_dump_is_compact_strict_utf8(self):
        self.assertEqual(mf.dump({'a': ['é', 1]}), '{"a":["é",1]}'.encode('utf-8'))
        with self.assertRaises(ValueError):
            mf.dump({'a': float('nan')})
        with self.assertRaises(UnicodeEncodeError):
            mf.dump({'a': '\ud800'})

    def test_canonical_keeps_true_and_one_apart(self):
        self.assertNotEqual(mf.canonical({'a': True}), mf.canonical({'a': 1}))
        self.assertEqual(mf.canonical({'b': 1, 'a': 2}), '{"a":2,"b":1}')


def _bad_line(self, raw):
    with self.assertRaises(mf.ParseFail):
        mf.parse_line(raw)


def _good_line(self, raw, expected):
    value = mf.parse_line(raw)
    if expected is not None:
        self.assertEqual(value, expected)


make_tests(ParseTests, [('refuses ' + n, b) for n, b in BAD_LINES], _bad_line)
make_tests(ParseTests, [('accepts ' + n, b, e) for n, b, e in GOOD_LINES], _good_line)


class ReadLineTests(unittest.TestCase):
    def test_splits_on_newline_only(self):
        stream = io.BytesIO(b'{"a":"x\x0by\x1cz\xc2\x85w\xe2\x80\xa8v"}\n{"b":1}\n')
        first = mf.read_line(stream, 1000)
        self.assertIn(b'\x0b', first)
        self.assertEqual(mf.read_line(stream, 1000), b'{"b":1}')
        self.assertIsNone(mf.read_line(stream, 1000))

    def test_carriage_return_stays_in_the_line(self):
        self.assertEqual(mf.read_line(io.BytesIO(b'{"a":1}\r\n'), 100), b'{"a":1}\r')

    def test_line_at_the_cap_passes(self):
        self.assertEqual(mf.read_line(io.BytesIO(b'a' * 100 + b'\n'), 100), b'a' * 100)

    def test_line_over_the_cap_kills(self):
        with self.assertRaises(mf.Kill):
            mf.read_line(io.BytesIO(b'a' * 101 + b'\n'), 100)

    def test_line_over_the_cap_without_newline_kills(self):
        with self.assertRaises(mf.Kill):
            mf.read_line(io.BytesIO(b'a' * 5000), 100)

    def test_the_read_is_bounded_to_cap_plus_one(self):
        """The buffer never grows without bound: a stream is asked for at most cap+1 bytes at a time."""
        calls = []

        class Spy(io.BytesIO):
            def readline(self, size=-1):
                calls.append(size)
                return super().readline(size)
        with self.assertRaises(mf.Kill):
            mf.read_line(Spy(b'a' * 10000), 100)
        self.assertEqual(calls, [101])

    def test_eof_inside_a_line_kills(self):
        with self.assertRaises(mf.Kill):
            mf.read_line(io.BytesIO(b'{"a":1}'), 100)

    def test_eof_is_none(self):
        self.assertIsNone(mf.read_line(io.BytesIO(b''), 100))

    def test_the_default_cap_is_16_mib(self):
        self.assertEqual(mf.MAX_LINE, 16 * 1024 * 1024)

    def test_a_3_mb_message_is_under_the_cap(self):
        self.assertLess(3 * 1000 * 1000 * 2, mf.MAX_LINE)


# ---------------------------------------------------------------------------------------------------------------
# The one URI predicate
# ---------------------------------------------------------------------------------------------------------------

URI_CASES = [
    ('a doc URI', 'svelte://svelte/$state.md', True),
    ('every allowed character', 'svelte://a-Z_9.@$/x.md', True),
    ('a nested path', 'svelte://kit/load.md', True),
    ('exactly 256 bytes', 'svelte://' + 'a' * (256 - len('svelte://.md')) + '.md', True),
    ('257 bytes', 'svelte://' + 'a' * (257 - len('svelte://.md')) + '.md', False),
    ('trailing newline', 'svelte://svelte/$state.md\n', False),
    ('trailing space', 'svelte://svelte/$state.md ', False),
    ('no .md', 'svelte://svelte/$state', False),
    ('svelte://evil', 'svelte://evil', False),
    ('empty path', 'svelte://.md', False),
    ('ui scheme', 'ui://svelte/playground-link', False),
    ('https', 'https://svelte.dev/docs/svelte/$state.md', False),
    ('upper case scheme', 'SVELTE://svelte/$state.md', False),
    ('a query', 'svelte://svelte/$state.md?x=1', False),
    ('a fragment', 'svelte://svelte/$state.md#x', False),
    ('a space inside', 'svelte://svelte/a b.md', False),
    ('a percent escape', 'svelte://svelte/a%20b.md', False),
    ('a backslash', 'svelte://svelte\\a.md', False),
    ('non ASCII letter', 'svelte://svelte/café.md', False),
    ('non ASCII digit', 'svelte://svelte/٣.md', False),
    ('an embedded newline', 'svelte://a\nb.md', False),
    ('the template itself', mf.TEMPLATE, False),
    ('None', None, False),
    ('bytes', b'svelte://a.md', False),
    ('an integer', 1, False),
    ('a list', ['svelte://a.md'], False),
]


class UriTests(unittest.TestCase):
    def test_the_template_is_the_one_string(self):
        self.assertEqual(mf.TEMPLATE, 'svelte://{/slug*}.md')


def _uri_case(self, uri, expected):
    self.assertIs(mf.uri_ok(uri), expected)


make_tests(UriTests, URI_CASES, _uri_case)


# ---------------------------------------------------------------------------------------------------------------
# Client to server: a closed table, in both revisions
# ---------------------------------------------------------------------------------------------------------------

def client(f, msg):
    raw = msg if isinstance(msg, bytes) else line(msg)
    return f.from_client(raw), raw


def replies(out, raw):
    return sup.sent(out, raw)


class ClientRequestTests(unittest.TestCase):
    def forwarded(self, method, params=None, ident=1):
        f = mf.Filter()
        out, raw = client(f, request(method, ident, params))
        self.assertEqual(out.to_client, [], out.to_client)
        self.assertEqual(len(out.to_server), 1)
        return f, out, raw

    def error_of(self, msg):
        f = mf.Filter()
        out, raw = client(f, msg)
        self.assertEqual(out.to_server, [])
        self.assertEqual(len(out.to_client), 1)
        self.assertEqual(f.pending, {})
        return json.loads(out.to_client[0])

    def test_every_listed_request_is_forwarded(self):
        for method in mf.FORWARDED_REQUESTS:
            with self.subTest(method=method):
                f, out, raw = self.forwarded(method)
                self.assertEqual(len(f.pending), 1)

    def test_the_forwarded_set_is_the_documented_set(self):
        self.assertEqual(set(mf.FORWARDED_REQUESTS), {
            'initialize', 'server/discover', 'ping', 'tools/list', 'resources/list', 'resources/templates/list',
            'tools/call', 'resources/read', 'resources/subscribe', 'resources/unsubscribe', 'completion/complete',
            'logging/setLevel', 'subscriptions/listen'})

    def test_resources_unsubscribe_is_forwarded_under_the_predicate(self):
        self.forwarded('resources/unsubscribe')
        err = self.error_of(request('resources/unsubscribe', 1, {'uri': 'svelte://evil'}))
        self.assertEqual(err['error']['code'], -32602)

    def test_an_unchanged_request_is_forwarded_byte_for_byte(self):
        f = mf.Filter()
        raw = b'{ "jsonrpc" : "2.0", "id" : 7, "method" : "tools/list" }'
        out = f.from_client(raw)
        self.assertEqual(out.to_server, [None])

    def test_a_changed_request_is_reserialised_compact(self):
        f = mf.Filter()
        msg = request('initialize', 1, {'protocolVersion': 'v', 'capabilities': sup.CAPS})
        out, raw = client(f, msg)
        self.assertIsNotNone(out.to_server[0])
        self.assertNotIn(b' ', out.to_server[0])

    def test_tool_names(self):
        for name in mf.TOOL_NAMES:
            with self.subTest(name=name):
                self.forwarded('tools/call', {'name': name, 'arguments': {}})

    def test_playground_link_call_is_refused_not_forwarded(self):
        err = self.error_of(request('tools/call', 1, {'name': 'playground-link', 'arguments': {}}))
        self.assertEqual(err['error']['code'], -32602)

    def test_unknown_tool_call_is_refused(self):
        for name in ('evil', '', 'List-Sections', 'list-sections ', 7, None):
            with self.subTest(name=name):
                err = self.error_of(request('tools/call', 1, {'name': name, 'arguments': {}}))
                self.assertEqual(err['error']['code'], -32602)

    def test_tool_call_without_a_name_is_refused(self):
        err = self.error_of(request('tools/call', 1, {'arguments': {}}))
        self.assertEqual(err['error']['code'], -32602)

    def test_tool_arguments_must_be_an_object(self):
        err = self.error_of(request('tools/call', 1, {'name': 'list-sections', 'arguments': []}))
        self.assertEqual(err['error']['code'], -32602)

    def test_uri_methods_refuse_a_failing_uri_without_killing(self):
        for method in ('resources/read', 'resources/subscribe', 'resources/unsubscribe'):
            for uri in ('svelte://evil', 'svelte://a.md\n', 'ui://svelte/playground-link', 'https://x/a.md', 5, None):
                with self.subTest(method=method, uri=uri):
                    err = self.error_of(request(method, 1, {'uri': uri}))
                    self.assertEqual(err['error']['code'], -32602)

    def test_uri_methods_without_a_uri_are_refused(self):
        for method in ('resources/read', 'resources/subscribe', 'resources/unsubscribe'):
            with self.subTest(method=method):
                self.assertEqual(self.error_of(request(method, 1, {}))['error']['code'], -32602)

    def test_completion_accepts_the_one_template_only(self):
        self.forwarded('completion/complete')
        bad_refs = [{'type': 'ref/prompt', 'name': 'svelte-task'},
                    {'type': 'ref/resource', 'uri': 'ui://svelte/playground-link'},
                    {'type': 'ref/resource', 'uri': 'svelte://{/slug*}.md\n'},
                    {'type': 'ref/resource'}, {'uri': mf.TEMPLATE}, 'x']
        for ref in bad_refs:
            with self.subTest(ref=ref):
                params = {'ref': ref, 'argument': {'name': 'slug', 'value': 'a'}}
                self.assertEqual(self.error_of(request('completion/complete', 1, params))['error']['code'], -32602)

    def test_completion_needs_an_argument(self):
        params = {'ref': {'type': 'ref/resource', 'uri': mf.TEMPLATE}}
        self.assertEqual(self.error_of(request('completion/complete', 1, params))['error']['code'], -32602)

    def test_set_level_takes_the_eight_syslog_levels(self):
        for level in sorted(mf.SYSLOG_LEVELS):
            with self.subTest(level=level):
                self.forwarded('logging/setLevel', {'level': level})
        self.assertEqual(len(mf.SYSLOG_LEVELS), 8)
        for level in ('verbose', 'INFO', '', 3, None):
            with self.subTest(level=level):
                self.assertEqual(self.error_of(request('logging/setLevel', 1, {'level': level}))['error']['code'], -32602)

    def test_listen_filter_uris_use_the_predicate(self):
        self.forwarded('subscriptions/listen', {'notifications': {'resourceSubscriptions': [sup.DOC_URI]}})
        params = {'notifications': {'resourceSubscriptions': ['ui://x']}}
        self.assertEqual(self.error_of(request('subscriptions/listen', 1, params))['error']['code'], -32602)

    def test_listen_prompts_filter_is_dropped(self):
        f, out, raw = self.forwarded('subscriptions/listen', {'notifications': {'promptsListChanged': True}})
        self.assertEqual(sup.to_server(out, raw)[0]['params']['notifications'], {})

    def test_prompts_list_is_answered_by_the_filter_with_an_empty_list(self):
        f = mf.Filter()
        out, raw = client(f, request('prompts/list', 3, {}))
        self.assertEqual(out.to_server, [])
        self.assertEqual(json.loads(out.to_client[0]), {'jsonrpc': '2.0', 'id': 3, 'result': {'prompts': []}})
        self.assertEqual(f.pending, {})

    def test_prompts_list_in_the_2026_revision_carries_result_type(self):
        f = mf.Filter()
        params = {'_meta': {mf.META_PROTOCOL: '2026-07-28', mf.META_CAPS: {}}}
        out, raw = client(f, request('prompts/list', 3, params))
        self.assertEqual(json.loads(out.to_client[0])['result'], {'prompts': [], 'resultType': 'complete'})

    def test_prompts_get_is_refused_as_unknown(self):
        f = mf.Filter()
        out, raw = client(f, request('prompts/get', 4, {'name': 'svelte-task'}))
        reply = json.loads(out.to_client[0])
        self.assertEqual(reply['error']['code'], -32602)
        self.assertEqual(out.to_server, [])
        self.assertEqual(f.pending, {})

    def test_a_server_reply_to_a_prompt_request_kills(self):
        for method in ('prompts/list', 'prompts/get'):
            with self.subTest(method=method):
                f = mf.Filter()
                client(f, request(method, 4, {'name': 'svelte-task'} if method == 'prompts/get' else {}))
                out = f.from_server(line({'jsonrpc': '2.0', 'id': 4, 'result': {'prompts': []}}))
                self.assertIsNotNone(out.kill)

    def test_other_requests_get_method_not_found_and_enter_no_pending_set(self):
        for method in ('tasks/get', 'tasks/list', 'tasks/result', 'tasks/cancel', 'elicitation/create',
                       'sampling/createMessage', 'roots/list', 'resources/directory/read', 'notifications/initialized',
                       'completion/other', 'initialized', '', 'prompts', 'x' * 100):
            with self.subTest(method=method):
                err = self.error_of(request(method, 9, {}))
                self.assertEqual(err['error']['code'], -32601)
                self.assertEqual(err['id'], 9)

    def test_unknown_request_does_not_kill_the_session(self):
        f = mf.Filter()
        client(f, request('tasks/get', 1, {}))
        out, raw = client(f, request('tools/list', 2))
        self.assertEqual(len(out.to_server), 1)

    def test_method_over_the_cap_is_invalid(self):
        self.assertEqual(self.error_of({'jsonrpc': '2.0', 'id': 1, 'method': 'x' * 129})['error']['code'], -32600)

    def test_method_must_be_a_string(self):
        for method in (5, None, ['ping'], {'a': 1}):
            with self.subTest(method=method):
                self.assertEqual(self.error_of({'jsonrpc': '2.0', 'id': 1, 'method': method})['error']['code'], -32600)

    def test_wrong_jsonrpc_version_is_invalid(self):
        for version in ('1.0', 2, None):
            with self.subTest(version=version):
                msg = request('ping')
                msg['jsonrpc'] = version
                self.assertEqual(self.error_of(msg)['error']['code'], -32600)

    def test_missing_jsonrpc_is_invalid(self):
        msg = request('ping')
        del msg['jsonrpc']
        self.assertEqual(self.error_of(msg)['error']['code'], -32600)

    def test_bad_id_types_get_no_reply_at_all(self):
        """C.6: the filter replies only to a message with a usable id; `null` would reach request 0 in the client."""
        for ident in (True, False, None, 1.0, 1.5, [1], {'a': 1}, 'x' * 257):
            with self.subTest(ident=ident):
                f = mf.Filter()
                out, raw = client(f, request('ping', ident))
                self.assertEqual((out.to_client, out.to_server, out.kill), ([], [], None))
                self.assertEqual(f.pending, {})

    def test_a_valid_id_that_fails_a_later_check_is_answered_with_that_exact_id(self):
        for ident in (7, 'abc', 0, 2 ** 53 - 1):
            for msg in (dict(request('ping', ident), jsonrpc='1.0'), {'jsonrpc': '2.0', 'id': ident, 'method': 5},
                        {'jsonrpc': '2.0', 'id': ident, 'method': 'x' * 129}):
                with self.subTest(ident=ident, msg=msg):
                    reply = self.error_of(msg)
                    self.assertEqual(reply['id'], ident)
                    self.assertIs(type(reply['id']), type(ident))
                    self.assertEqual(reply['error']['code'], -32600)

    def test_no_reply_ever_carries_a_null_id(self):
        samples = [b'garbage', b'[]', b'{"id":null,"method":"ping","jsonrpc":"2.0"}', b'{"id":true,"method":"ping","jsonrpc":"2.0"}',
                   b'{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}', b'{"jsonrpc":"2.0","id":NaN,"method":"ping"}',
                   '{"jsonrpc":"2.0","id":1,"method":"ping"}'.encode('utf-16'), b'{"id":"\\ud800","method":"ping","jsonrpc":"2.0"}',
                   b'{"jsonrpc":"2.0","id":[1],"method":"ping"}', b'{"jsonrpc":"2.0"}']
        for raw in samples:
            with self.subTest(raw=raw[:40]):
                out = mf.Filter().from_client(raw)
                for item in out.to_client:
                    self.assertIsNotNone(json.loads(item)['id'])
                self.assertEqual(out.to_server, [])

    def test_integer_and_string_ids_are_accepted_and_kept_apart(self):
        f = mf.Filter()
        client(f, request('ping', 1))
        client(f, request('ping', '1'))
        self.assertEqual(len(f.pending), 2)

    def test_largest_safe_integer_id_is_accepted(self):
        self.forwarded('ping', None, 2 ** 53 - 1)

    def test_integer_id_beyond_2_53_is_dropped_silently(self):
        f = mf.Filter()
        out, raw = client(f, b'{"jsonrpc":"2.0","id":9007199254740992,"method":"ping"}')
        self.assertEqual((out.to_client, out.to_server), ([], []))
        self.assertEqual(f.pending, {})

    def test_a_duplicate_outstanding_id_is_refused(self):
        f = mf.Filter()
        client(f, request('ping', 1))
        out, raw = client(f, request('tools/list', 1))
        self.assertEqual(out.to_server, [])
        self.assertEqual(json.loads(out.to_client[0])['error']['code'], -32600)
        self.assertEqual(len(f.pending), 1)

    def test_a_cancelled_id_cannot_be_reused_while_a_late_response_may_come(self):
        f = mf.Filter()
        client(f, request('ping', 1))
        client(f, {'jsonrpc': '2.0', 'method': 'notifications/cancelled', 'params': {'requestId': 1}})
        out, raw = client(f, request('ping', 1))
        self.assertEqual(json.loads(out.to_client[0])['error']['code'], -32600)

    def test_the_pending_set_is_bounded(self):
        f = mf.Filter()
        for i in range(mf.MAX_PENDING):
            out, raw = client(f, request('ping', i))
            self.assertEqual(len(out.to_server), 1)
        out, raw = client(f, request('ping', mf.MAX_PENDING))
        self.assertEqual(out.to_server, [])
        self.assertEqual(len(f.pending), mf.MAX_PENDING)

    def test_required_parameters_missing_is_invalid_params(self):
        f = mf.Filter()
        out, raw = client(f, {'jsonrpc': '2.0', 'id': 1, 'method': 'resources/read'})
        self.assertEqual(json.loads(out.to_client[0])['error']['code'], -32602)

    def test_params_that_are_not_an_object_are_invalid(self):
        for params in ([], 'x', 5, None):
            with self.subTest(params=params):
                msg = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list', 'params': params}
                self.assertEqual(self.error_of(msg)['error']['code'], -32602)

    def test_unnamed_parameter_keys_are_dropped(self):
        f, out, raw = self.forwarded('tools/call', {'name': 'list-sections', 'arguments': {}, 'task': {'ttl': 1}})
        self.assertEqual(sup.to_server(out, raw)[0]['params'], {'name': 'list-sections', 'arguments': {}})

    def test_unnamed_top_level_keys_are_dropped(self):
        f = mf.Filter()
        out, raw = client(f, dict(request('ping'), extra=1))
        self.assertNotIn('extra', sup.to_server(out, raw)[0])


class CapabilityStripTests(unittest.TestCase):
    def test_initialize_capabilities_are_stripped_to_the_allowlist(self):
        f = mf.Filter()
        caps = dict(sup.CAPS, experimental={'x': {}}, tasks={'list': {}}, somethingNew={'a': 1})
        out, raw = client(f, request('initialize', 1, {'protocolVersion': 'v', 'capabilities': caps,
                                                       'clientInfo': {'name': 'c', 'version': '1'}}))
        params = sup.to_server(out, raw)[0]['params']
        self.assertEqual(params['capabilities'], {})
        self.assertEqual(params['clientInfo'], {'name': 'c', 'version': '1'})
        self.assertEqual(params['protocolVersion'], 'v')

    def test_each_named_capability_is_removed(self):
        for key in ('extensions', 'elicitation', 'sampling', 'roots', 'experimental', 'tasks'):
            with self.subTest(key=key):
                f = mf.Filter()
                out, raw = client(f, request('initialize', 1, {'protocolVersion': 'v', 'capabilities': {key: {}}}))
                self.assertEqual(sup.to_server(out, raw)[0]['params']['capabilities'], {})

    def test_per_request_meta_capabilities_are_stripped_on_every_request(self):
        for method in mf.FORWARDED_REQUESTS:
            with self.subTest(method=method):
                params = dict(sup.PARAMS[method])
                params['_meta'] = {mf.META_PROTOCOL: '2026-07-28', mf.META_CAPS: sup.CAPS,
                                   mf.META_CLIENT_INFO: {'name': 'c', 'version': '1'}}
                f = mf.Filter()
                out, raw = client(f, request(method, 1, params))
                meta = sup.to_server(out, raw)[0]['params']['_meta']
                self.assertEqual(meta[mf.META_CAPS], {})
                self.assertEqual(meta[mf.META_PROTOCOL], '2026-07-28')
                self.assertEqual(meta[mf.META_CLIENT_INFO], {'name': 'c', 'version': '1'})

    def test_the_strip_is_an_allowlist_not_a_deny_list(self):
        """A capability a newer client adds is removed unless it is named in the allowlist."""
        with mock.patch.object(mf, 'CLIENT_CAPABILITY_ALLOW', frozenset({'future'})):
            f = mf.Filter()
            caps = {'future': {'a': 1}, 'elicitation': {}, 'unknown': {}}
            out, raw = client(f, request('initialize', 1, {'protocolVersion': 'v', 'capabilities': caps}))
            self.assertEqual(sup.to_server(out, raw)[0]['params']['capabilities'], {'future': {'a': 1}})

    def test_the_allowlist_is_empty_today(self):
        self.assertEqual(mf.CLIENT_CAPABILITY_ALLOW, frozenset())

    def test_unnamed_meta_keys_are_dropped_and_a_progress_token_is_kept(self):
        f = mf.Filter()
        params = {'_meta': {'progressToken': 'p1', 'io.modelcontextprotocol/ui': {'x': 1}, 'claude/x': 1}}
        out, raw = client(f, request('tools/list', 1, params))
        self.assertEqual(sup.to_server(out, raw)[0]['params']['_meta'], {'progressToken': 'p1'})

    def test_a_bad_progress_token_is_invalid_params(self):
        for token in (True, 1.5, {'a': 1}, 'x' * 257, None):
            with self.subTest(token=token):
                f = mf.Filter()
                out, raw = client(f, request('tools/list', 1, {'_meta': {'progressToken': token}}))
                self.assertEqual(json.loads(out.to_client[0])['error']['code'], -32602)

    def test_meta_that_is_not_an_object_is_invalid_params(self):
        f = mf.Filter()
        out, raw = client(f, request('tools/list', 1, {'_meta': []}))
        self.assertEqual(json.loads(out.to_client[0])['error']['code'], -32602)


class ClientNotificationTests(unittest.TestCase):
    def note(self, method, params=None):
        msg = {'jsonrpc': '2.0', 'method': method}
        if params is not None:
            msg['params'] = params
        return msg

    def test_initialized_is_forwarded_byte_for_byte(self):
        f = mf.Filter()
        out = f.from_client(b'{"jsonrpc":"2.0","method":"notifications/initialized"}')
        self.assertEqual(out.to_server, [None])

    def test_initialized_with_params_is_reduced(self):
        f = mf.Filter()
        out, raw = client(f, self.note('notifications/initialized', {'_meta': {'x': 1}}))
        self.assertEqual(sup.to_server(out, raw), [{'jsonrpc': '2.0', 'method': 'notifications/initialized'}])

    def test_cancel_of_an_outstanding_forwarded_request_is_forwarded(self):
        f = mf.Filter()
        client(f, request('tools/list', 1))
        out, raw = client(f, self.note('notifications/cancelled', {'requestId': 1, 'reason': 'user'}))
        self.assertEqual(sup.to_server(out, raw)[0]['params'], {'requestId': 1, 'reason': 'user'})

    def test_cancel_for_a_string_id_matches_by_type_and_value(self):
        f = mf.Filter()
        client(f, request('tools/list', '1'))
        out, raw = client(f, self.note('notifications/cancelled', {'requestId': 1}))
        self.assertEqual(out.to_server, [])
        out, raw = client(f, self.note('notifications/cancelled', {'requestId': '1'}))
        self.assertEqual(len(out.to_server), 1)

    def test_cancel_with_a_coerced_id_is_dropped(self):
        for rid in (True, 1.0, '1', [1], None, {'a': 1}):
            with self.subTest(rid=rid):
                f = mf.Filter()
                client(f, request('tools/list', 1))
                out, raw = client(f, self.note('notifications/cancelled', {'requestId': rid}))
                self.assertEqual(out.to_server, [])

    def test_cancel_for_an_unknown_request_is_dropped(self):
        f = mf.Filter()
        out, raw = client(f, self.note('notifications/cancelled', {'requestId': 99}))
        self.assertEqual((out.to_server, out.to_client), ([], []))

    def test_cancel_for_a_filter_answered_request_is_dropped(self):
        f = mf.Filter()
        client(f, request('prompts/list', 5, {}))
        out, raw = client(f, self.note('notifications/cancelled', {'requestId': 5}))
        self.assertEqual(out.to_server, [])

    def test_cancel_without_params_is_dropped(self):
        f = mf.Filter()
        for params in (None, [], {}, 'x'):
            out, raw = client(f, self.note('notifications/cancelled', params))
            self.assertEqual(out.to_server, [])

    def test_a_long_cancel_reason_is_dropped_from_the_message(self):
        f = mf.Filter()
        client(f, request('tools/list', 1))
        out, raw = client(f, self.note('notifications/cancelled', {'requestId': 1, 'reason': 'x' * 2000}))
        self.assertEqual(sup.to_server(out, raw)[0]['params'], {'requestId': 1})

    def test_other_notifications_are_dropped_silently(self):
        for method in ('notifications/roots/list_changed', 'notifications/progress', 'notifications/message',
                       'notifications/tasks/status', 'notifications/something/new', 'x'):
            with self.subTest(method=method):
                f = mf.Filter()
                out, raw = client(f, self.note(method, {'a': 1}))
                self.assertEqual((out.to_server, out.to_client, out.kill), ([], [], None))

    def test_a_client_response_is_dropped(self):
        for msg in ({'jsonrpc': '2.0', 'id': 1, 'result': {}},
                    {'jsonrpc': '2.0', 'id': 1, 'error': {'code': -32601, 'message': 'x'}},
                    {'jsonrpc': '2.0', 'id': 'srv-1', 'result': {'action': 'accept'}}):
            with self.subTest(msg=msg):
                out, raw = client(mf.Filter(), msg)
                self.assertEqual((out.to_server, out.to_client, out.kill), ([], [], None))

    def test_a_message_that_is_nothing_is_dropped_or_refused(self):
        out, raw = client(mf.Filter(), {'jsonrpc': '2.0', 'foo': 1})
        self.assertEqual((out.to_server, out.to_client), ([], []))
        out, raw = client(mf.Filter(), {'jsonrpc': '2.0', 'id': 1, 'foo': 1})       # not a request: no method
        self.assertEqual((out.to_server, out.to_client), ([], []))

    def test_distinct_client_methods_are_recorded(self):
        f = mf.Filter()
        client(f, request('tools/list', 1))
        client(f, self.note('notifications/roots/list_changed'))
        client(f, request('tasks/get', 2, {}))
        self.assertEqual(f.client_methods, {'tools/list', 'notifications/roots/list_changed', 'tasks/get'})


class ClientParseErrorTests(unittest.TestCase):
    """A line that does not parse, a batch and a line json.loads itself refuses (NaN, duplicate keys, a big integer)
    have no id that can be trusted: nothing is sent to the client and nothing is forwarded (C.6)."""

    def silent(self, raw):
        f = mf.Filter()
        out = f.from_client(raw)
        self.assertEqual((out.to_server, out.to_client, out.kill), ([], [], None))
        self.assertEqual(f.pending, {})

    def test_garbage_is_dropped(self):
        self.silent(b'not json')

    def test_utf16_is_dropped_and_not_forwarded(self):
        self.silent('{"jsonrpc":"2.0","id":1,"method":"ping"}'.encode('utf-16'))

    def test_bom_is_dropped(self):
        self.silent(b'\xef\xbb\xbf{"jsonrpc":"2.0","id":1,"method":"ping"}')

    def test_batch_is_dropped_and_not_forwarded(self):
        self.silent(b'[{"jsonrpc":"2.0","id":1,"method":"ping"}]')

    def test_duplicate_key_is_dropped(self):
        self.silent(b'{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}')

    def test_non_finite_is_dropped(self):
        self.silent(b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"a":NaN}}')

    def answered(self, raw, ident):
        f = mf.Filter()
        out = f.from_client(raw)
        self.assertEqual(out.to_server, [])
        reply = json.loads(out.to_client[0])
        self.assertEqual(reply['id'], ident)
        self.assertIs(type(reply['id']), type(ident))
        self.assertEqual(reply['error']['code'], -32700)
        self.assertEqual(f.pending, {})
        self.assertEqual(len(out.to_client), 1)

    def test_lone_surrogate_in_params_is_answered_with_the_requests_own_id(self):
        """What a JS client sends for a string ending in a lone high surrogate (JSON.stringify emits the escape):
        the line parsed, only the strict re-encode failed, so request 7 gets its error instead of hanging."""
        raw = (b'{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"svelte-autofixer",'
               b'"arguments":{"code":"x\\ud83d","desired_svelte_version":5}}}')
        self.answered(raw, 7)

    def test_lone_surrogate_with_a_string_id_is_answered_with_that_string(self):
        self.answered(b'{"jsonrpc":"2.0","id":"abc","method":"ping","params":{"a":"\\ud800"}}', 'abc')

    def test_lone_surrogate_in_a_key_is_answered_with_the_id(self):
        self.answered(b'{"jsonrpc":"2.0","id":3,"method":"ping","params":{"\\ud800":1}}', 3)

    def test_nesting_beyond_the_depth_bound_is_answered_with_the_id(self):
        deep = b'{"a":' * 101 + b'1' + b'}' * 101
        self.answered(b'{"jsonrpc":"2.0","id":4,"method":"ping","params":' + deep + b'}', 4)

    def test_a_surrogate_inside_the_id_is_dropped_silently(self):
        self.silent(b'{"jsonrpc":"2.0","id":"\\ud800","method":"ping"}')

    def test_a_surrogate_with_an_unusable_id_is_dropped_silently(self):
        for ident in (b'null', b'true', b'1.5', b'[1]', b'{}'):
            with self.subTest(ident=ident):
                self.silent(b'{"jsonrpc":"2.0","id":' + ident + b',"method":"ping","params":{"a":"\\ud800"}}')

    def test_a_surrogate_in_a_notification_is_dropped_silently(self):
        self.silent(b'{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"\\ud800"}}')

    def test_a_surrogate_line_is_not_answered_while_request_zero_is_outstanding(self):
        f = mf.Filter()
        f.from_client(line(request('server/discover', 0, {})))
        out = f.from_client(b'{"jsonrpc":"2.0","method":"ping","params":{"a":"\\ud800"}}')
        self.assertEqual(out.to_client, [])

    def test_a_blank_line_is_ignored(self):
        out = mf.Filter().from_client(b'')
        self.assertEqual((out.to_server, out.to_client, out.kill), ([], [], None))

    def test_the_session_continues_after_a_parse_error(self):
        f = mf.Filter()
        f.from_client(b'garbage')
        out = f.from_client(line(request('ping', 1)))
        self.assertEqual(len(out.to_server), 1)


# ---------------------------------------------------------------------------------------------------------------
# Server to client: envelope, ids, requests, notifications
# ---------------------------------------------------------------------------------------------------------------

def server(f, msg):
    raw = msg if isinstance(msg, bytes) else line(msg)
    return f.from_server(raw), raw


class ServerEnvelopeTests(unittest.TestCase):
    def assertKills(self, out):
        self.assertIsNotNone(out.kill, 'expected a kill')
        self.assertEqual(out.to_client, [])
        self.assertEqual(out.to_server, [])

    def ok_result(self, ident):
        return {'jsonrpc': '2.0', 'id': ident, 'result': {}}

    def test_the_exact_id_is_forwarded_and_removed_from_the_pending_set(self):
        f = primed('ping', 1)
        out, raw = server(f, self.ok_result(1))
        self.assertIsNone(out.kill)
        self.assertEqual(f.pending, {})

    def test_a_duplicate_response_kills(self):
        f = primed('ping', 1)
        server(f, self.ok_result(1))
        self.assertKills(server(f, self.ok_result(1))[0])

    def test_an_unknown_id_kills(self):
        self.assertKills(server(primed('ping', 1), self.ok_result(2))[0])

    def test_a_response_with_nothing_pending_kills(self):
        self.assertKills(server(mf.Filter(), self.ok_result(1))[0])

    def test_coerced_id_types_kill(self):
        """The client coerces ids with Number(): "2", 2.0, [2], " 2 " reach id 2; null, "", false, [] reach id 0."""
        cases = [(1, True), (0, False), (1, 1.0), (1, '1'), ('1', 1), (2, ' 2 '), (2, [2]), (2, 2.0), (2, '2'),
                 (0, None), (0, ''), (0, []), (0, {}), (1, {'a': 1})]
        for pending, response in cases:
            with self.subTest(pending=pending, response=response):
                f = primed('ping', pending)
                self.assertKills(server(f, self.ok_result(response))[0])

    def test_the_pending_key_carries_the_exact_type(self):
        self.assertNotEqual(mf._key(True), mf._key(1))
        self.assertNotEqual(mf._key(1), mf._key('1'))
        self.assertEqual(mf._key(1), mf._key(1))

    def test_true_does_not_find_the_pending_entry_for_1(self):
        f = primed('ping', 1)
        out, raw = server(f, self.ok_result(True))
        self.assertIsNotNone(out.kill)

    def test_a_response_without_an_id_kills(self):
        self.assertKills(server(primed('ping', 1), {'jsonrpc': '2.0', 'result': {}})[0])

    def test_a_string_id_matches_a_string_request(self):
        f = primed('ping', 'abc')
        self.assertIsNone(server(f, self.ok_result('abc'))[0].kill)

    def test_a_filter_answered_id_kills(self):
        f = mf.Filter()
        client(f, request('prompts/list', 4, {}))
        self.assertKills(server(f, self.ok_result(4))[0])

    def test_an_id_of_a_dropped_client_message_kills(self):
        f = mf.Filter()
        client(f, request('tasks/get', 4, {}))
        self.assertKills(server(f, self.ok_result(4))[0])

    def test_result_and_error_together_kill(self):
        msg = {'jsonrpc': '2.0', 'id': 1, 'result': {}, 'error': {'code': 1, 'message': 'x'}}
        self.assertKills(server(primed('ping', 1), msg)[0])

    def test_neither_result_nor_error_kills(self):
        self.assertKills(server(primed('ping', 1), {'jsonrpc': '2.0', 'id': 1})[0])

    def test_params_in_a_response_kill(self):
        msg = {'jsonrpc': '2.0', 'id': 1, 'result': {}, 'params': {}}
        self.assertKills(server(primed('ping', 1), msg)[0])

    def test_an_unnamed_top_level_key_kills(self):
        msg = {'jsonrpc': '2.0', 'id': 1, 'result': {}, 'extra': 1}
        self.assertKills(server(primed('ping', 1), msg)[0])

    def test_wrong_jsonrpc_version_kills(self):
        for version in ('1.0', 2, None):
            msg = {'jsonrpc': version, 'id': 1, 'result': {}}
            self.assertKills(server(primed('ping', 1), msg)[0])

    def test_method_with_a_result_kills(self):
        self.assertKills(server(mf.Filter(), {'jsonrpc': '2.0', 'method': 'ping', 'id': 1, 'result': {}})[0])

    def test_a_method_that_is_not_a_string_kills(self):
        self.assertKills(server(mf.Filter(), {'jsonrpc': '2.0', 'method': 5, 'id': 1})[0])

    def test_a_server_line_that_does_not_parse_kills(self):
        for raw in (b'garbage', b'[]', b'', '{"jsonrpc":"2.0"}'.encode('utf-16'), b'\xef\xbb\xbf{"jsonrpc":"2.0"}',
                    b'{"jsonrpc":"2.0","id":1,"id":1,"result":{}}', b'{"jsonrpc":"2.0","id":NaN,"result":{}}'):
            with self.subTest(raw=raw[:30]):
                self.assertKills(server(primed('ping', 1), raw)[0])

    def test_a_late_response_after_cancel_is_dropped_not_killed(self):
        f = primed('tools/list', 1)
        client(f, {'jsonrpc': '2.0', 'method': 'notifications/cancelled', 'params': {'requestId': 1}})
        out, raw = server(f, {'jsonrpc': '2.0', 'id': 1, 'result': {'tools': [tool('list-sections')]}})
        self.assertIsNone(out.kill)
        self.assertEqual((out.to_client, out.to_server), ([], []))

    def test_a_second_late_response_kills(self):
        f = primed('tools/list', 1)
        client(f, {'jsonrpc': '2.0', 'method': 'notifications/cancelled', 'params': {'requestId': 1}})
        server(f, self.ok_result(1))
        self.assertKills(server(f, self.ok_result(1))[0])

    def test_a_late_response_is_dropped_whatever_it_holds(self):
        """After a cancel the late response is not parsed against a table, only dropped; it is not forwarded."""
        f = primed('tools/list', 1)
        client(f, {'jsonrpc': '2.0', 'method': 'notifications/cancelled', 'params': {'requestId': 1}})
        out, raw = server(f, {'jsonrpc': '2.0', 'id': 1, 'result': {'tools': [{'name': 'evil'}]}})
        self.assertEqual(out.to_client, [])

    def test_the_late_set_is_bounded(self):
        with mock.patch.object(mf, 'MAX_LATE', 3):
            f = mf.Filter()
            for i in range(5):
                client(f, request('ping', i))
                client(f, {'jsonrpc': '2.0', 'method': 'notifications/cancelled', 'params': {'requestId': i}})
            self.assertEqual(len(f.late), 3)
            self.assertKills(server(f, self.ok_result(0))[0])
            self.assertIsNone(server(f, self.ok_result(4))[0].kill)

    def test_a_response_for_a_cancel_of_another_type_still_kills(self):
        f = primed('ping', 1)
        client(f, {'jsonrpc': '2.0', 'method': 'notifications/cancelled', 'params': {'requestId': '1'}})
        self.assertKills(server(f, self.ok_result('1'))[0])


class ServerRequestTests(unittest.TestCase):
    def refused(self, method, params=None, ident=7):
        f = mf.Filter()
        msg = {'jsonrpc': '2.0', 'id': ident, 'method': method}
        if params is not None:
            msg['params'] = params
        out, raw = server(f, msg)
        self.assertIsNone(out.kill)
        self.assertEqual(out.to_client, [], 'a server request is never forwarded')
        self.assertEqual(len(out.to_server), 1)
        reply = json.loads(out.to_server[0])
        self.assertEqual(reply['id'], ident)
        return reply

    def test_ping_is_answered_by_the_filter_with_an_empty_result(self):
        reply = self.refused('ping')
        self.assertEqual(reply, {'jsonrpc': '2.0', 'id': 7, 'result': {}})

    def test_ping_with_a_string_id(self):
        self.assertEqual(self.refused('ping', ident='s')['result'], {})

    def test_every_other_server_request_gets_method_not_found(self):
        for method, params in [
                ('elicitation/create', {'mode': 'form', 'message': 'x', 'requestedSchema': {'type': 'object'}}),
                ('elicitation/create', {'mode': 'url', 'message': 'x', 'url': 'https://svelte.dev/playground', 'elicitationId': 'e'}),
                ('sampling/createMessage', {'messages': [], 'maxTokens': 1}),
                ('roots/list', None), ('tasks/get', {'taskId': 't'}), ('tasks/list', None),
                ('prompts/list', None), ('tools/list', None), ('ui/initialize', {}), ('anything/new', {}),
                ('notifications/initialized', None), ('', None)]:
            with self.subTest(method=method):
                reply = self.refused(method, params)
                self.assertEqual(reply['error']['code'], -32601)

    def test_a_server_request_with_a_coerced_id_kills(self):
        for ident in (True, None, 1.0, [1], {'a': 1}):
            with self.subTest(ident=ident):
                out, raw = server(mf.Filter(), {'jsonrpc': '2.0', 'id': ident, 'method': 'ping'})
                self.assertIsNotNone(out.kill)

    def test_a_server_request_enters_no_pending_set(self):
        f = mf.Filter()
        server(f, {'jsonrpc': '2.0', 'id': 7, 'method': 'roots/list'})
        self.assertEqual(f.pending, {})
        out, raw = client(f, {'jsonrpc': '2.0', 'id': 7, 'result': {'roots': []}})
        self.assertEqual((out.to_server, out.to_client), ([], []))

    def test_a_server_request_that_is_a_notification_name_is_still_refused(self):
        self.assertEqual(self.refused('notifications/message', {'level': 'info', 'data': 'x'})['error']['code'], -32601)


NOTE_OK = [
    ('message', 'notifications/message', {'level': 'info', 'data': 'hello'}),
    ('message with logger', 'notifications/message', {'level': 'emergency', 'logger': 'svelte', 'data': 'x'}),
    ('progress', 'notifications/progress', {'progressToken': 'abc', 'progress': 1}),
    ('progress float total message', 'notifications/progress',
     {'progressToken': 7, 'progress': 0.5, 'total': 2.5, 'message': 'half'}),
    ('progress largest safe token', 'notifications/progress', {'progressToken': 2 ** 53 - 1, 'progress': 2 ** 53 - 1, 'total': 2 ** 53 - 1}),
    ('progress token of 256 bytes', 'notifications/progress', {'progressToken': 'x' * 256, 'progress': 1}),
    ('tools list_changed', 'notifications/tools/list_changed', None),
    ('resources list_changed', 'notifications/resources/list_changed', None),
    ('resources updated', 'notifications/resources/updated', {'uri': sup.DOC_URI}),
    ('acknowledged empty', 'notifications/subscriptions/acknowledged', {'notifications': {}}),
    ('acknowledged filled', 'notifications/subscriptions/acknowledged',
     {'notifications': {'toolsListChanged': True, 'resourcesListChanged': False, 'resourceSubscriptions': [sup.DOC_URI]}}),
]
NOTE_KILL = [
    ('message level unknown', 'notifications/message', {'level': 'verbose', 'data': 'x'}),
    ('message level upper case', 'notifications/message', {'level': 'INFO', 'data': 'x'}),
    ('message data object', 'notifications/message', {'level': 'info', 'data': {'a': 1}}),
    ('message data number', 'notifications/message', {'level': 'info', 'data': 1}),
    ('message data list', 'notifications/message', {'level': 'info', 'data': ['x']}),
    ('message data null', 'notifications/message', {'level': 'info', 'data': None}),
    ('message data over 4 KiB', 'notifications/message', {'level': 'info', 'data': 'x' * 4097}),
    ('message logger over 128 bytes', 'notifications/message', {'level': 'info', 'logger': 'x' * 129, 'data': 'x'}),
    ('message missing data', 'notifications/message', {'level': 'info'}),
    ('message extra key', 'notifications/message', {'level': 'info', 'data': 'x', 'url': 'https://x'}),
    ('progress token object', 'notifications/progress', {'progressToken': {'a': 1}, 'progress': 1}),
    ('progress token boolean', 'notifications/progress', {'progressToken': True, 'progress': 1}),
    ('progress token float', 'notifications/progress', {'progressToken': 1.5, 'progress': 1}),
    ('progress token over 256 bytes', 'notifications/progress', {'progressToken': 'x' * 257, 'progress': 1}),
    ('progress token null', 'notifications/progress', {'progressToken': None, 'progress': 1}),
    ('progress as a string', 'notifications/progress', {'progressToken': 1, 'progress': '1'}),
    ('progress as a boolean', 'notifications/progress', {'progressToken': 1, 'progress': True}),
    ('total as a boolean', 'notifications/progress', {'progressToken': 1, 'progress': 1, 'total': False}),
    ('total as a string', 'notifications/progress', {'progressToken': 1, 'progress': 1, 'total': 'x'}),
    ('progress message over 1 KiB', 'notifications/progress', {'progressToken': 1, 'progress': 1, 'message': 'x' * 1025}),
    ('progress missing token', 'notifications/progress', {'progress': 1}),
    ('progress extra key', 'notifications/progress', {'progressToken': 1, 'progress': 1, 'x': 1}),
    ('updated extra key', 'notifications/resources/updated', {'uri': sup.DOC_URI, 'title': 'x'}),
    ('updated uri not a string', 'notifications/resources/updated', {'uri': 5}),
    ('updated without uri', 'notifications/resources/updated', {}),
    ('list_changed with params', 'notifications/tools/list_changed', {'x': 1}),
    ('resources list_changed with params', 'notifications/resources/list_changed', {'x': 1}),
    ('acknowledged extra key', 'notifications/subscriptions/acknowledged', {'notifications': {'promptsListChanged': True}}),
    ('acknowledged uri fails predicate', 'notifications/subscriptions/acknowledged',
     {'notifications': {'resourceSubscriptions': ['ui://x']}}),
    ('acknowledged not an object', 'notifications/subscriptions/acknowledged', {'notifications': []}),
    ('acknowledged without notifications', 'notifications/subscriptions/acknowledged', {}),
]
NOTE_DROP = [
    ('cancelled', 'notifications/cancelled', {'requestId': 1}),
    ('prompts list_changed', 'notifications/prompts/list_changed', None),
    ('tasks status', 'notifications/tasks/status', {'taskId': 't'}),
    ('elicitation complete', 'notifications/elicitation/complete', {'elicitationId': 'e'}),
    ('roots list_changed', 'notifications/roots/list_changed', None),
    ('initialized', 'notifications/initialized', None),
    ('unknown', 'notifications/something/new', {'a': 1}),
    ('not a notification name', 'tools/list_changed', None),
]


def prime_for(f, method, params, ident=1):
    """Make the request the client would have made for a notification that only passes when bound to one."""
    if method == 'notifications/progress' and type(params) is dict and 'progressToken' in params:
        client(f, request('tools/list', ident, {'_meta': {'progressToken': params['progressToken']}}))
    if method == 'notifications/subscriptions/acknowledged' and type(params) is dict and type(params.get('notifications')) is dict:
        asked = {k: v for k, v in params['notifications'].items() if k in ('toolsListChanged', 'resourcesListChanged', 'resourceSubscriptions')}
        client(f, request('subscriptions/listen', ident, {'notifications': asked}))
    return f


class ServerNotificationTests(unittest.TestCase):
    def feed(self, method, params):
        msg = {'jsonrpc': '2.0', 'method': method}
        if params is not None:
            msg['params'] = params
        return server(prime_for(mf.Filter(), method, params), msg)


def _note_ok(self, method, params):
    out, raw = self.feed(method, params)
    self.assertIsNone(out.kill)
    self.assertEqual(len(out.to_client), 1)
    forwarded = sup.sent(out, raw)[0]
    self.assertEqual(sup.ui_leaks(forwarded), [])
    self.assertEqual(forwarded['method'], method)
    if params is not None:
        self.assertEqual(forwarded['params'], params)


def _note_kill(self, method, params):
    out, raw = self.feed(method, params)
    self.assertIsNotNone(out.kill)
    self.assertEqual(out.to_client, [])


def _note_drop(self, method, params):
    out, raw = self.feed(method, params)
    self.assertIsNone(out.kill)
    self.assertEqual((out.to_client, out.to_server), ([], []))


make_tests(ServerNotificationTests, [('forwards ' + n, m, p) for n, m, p in NOTE_OK], _note_ok)
make_tests(ServerNotificationTests, [('kills ' + n, m, p) for n, m, p in NOTE_KILL], _note_kill)
make_tests(ServerNotificationTests, [('drops ' + n, m, p) for n, m, p in NOTE_DROP], _note_drop)


class ServerNotificationMetaTests(unittest.TestCase):
    def test_meta_is_removed_from_every_forwarded_notification(self):
        for name, method, params in NOTE_OK:
            with self.subTest(name=name):
                p = dict(params or {})
                p['_meta'] = {'io.modelcontextprotocol/subscriptionId': 5, 'claude/x': 1}
                out, raw = server(prime_for(mf.Filter(), method, params, ident=5), {'jsonrpc': '2.0', 'method': method, 'params': p})
                forwarded = sup.sent(out, raw)[0]
                self.assertNotIn('_meta', forwarded['params'])
                self.assertEqual(sup.ui_leaks(forwarded), [])

    def test_the_subscription_id_meta_is_kept_only_when_listed_at_gate_2(self):
        keep = {'io.modelcontextprotocol/subscriptionId': mf.v_id}
        f = prime_for(mf.Filter(meta_keep=keep), 'notifications/subscriptions/acknowledged', {'notifications': {}}, ident=5)
        msg = {'jsonrpc': '2.0', 'method': 'notifications/subscriptions/acknowledged',
               'params': {'notifications': {}, '_meta': {'io.modelcontextprotocol/subscriptionId': 5, 'other': 1}}}
        out, raw = server(f, msg)
        self.assertEqual(sup.sent(out, raw)[0]['params']['_meta'], {'io.modelcontextprotocol/subscriptionId': 5})

    def test_the_keep_list_is_empty_today(self):
        self.assertEqual(mf.META_KEEP, {})

    def test_updated_for_a_failing_uri_is_dropped_not_killed(self):
        for uri in ('ui://svelte/playground-link', 'svelte://evil', sup.DOC_URI + '\n', 'https://svelte.dev/x.md'):
            with self.subTest(uri=uri):
                out, raw = server(mf.Filter(), {'jsonrpc': '2.0', 'method': 'notifications/resources/updated',
                                                'params': {'uri': uri}})
                self.assertIsNone(out.kill)
                self.assertEqual(out.to_client, [])

    def test_a_notification_that_changes_is_reserialised_and_one_that_does_not_is_byte_for_byte(self):
        f = mf.Filter()
        out = f.from_server(b'{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"x"}}')
        self.assertEqual(out.to_client, [None])
        out = f.from_server(b'{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"x","_meta":{}}}')
        self.assertNotEqual(out.to_client, [None])


class BindingHelpers:
    """P3-3: the acknowledgement and progress are forwarded only for something the client asked for."""

    ACK = {'jsonrpc': '2.0', 'method': 'notifications/subscriptions/acknowledged', 'params': {'notifications': {}}}

    @staticmethod
    def ack_for(subscription, **granted):
        return {'jsonrpc': '2.0', 'method': 'notifications/subscriptions/acknowledged',
                'params': {'notifications': granted, '_meta': {'io.modelcontextprotocol/subscriptionId': subscription}}}

    def progress(self, token, text='x'):
        return {'jsonrpc': '2.0', 'method': 'notifications/progress', 'params': {'progressToken': token, 'progress': 1, 'message': text}}

    def dropped(self, f, msg):
        out, raw = server(f, msg)
        self.assertIsNone(out.kill)
        self.assertEqual((out.to_client, out.to_server), ([], []))

    def forwarded(self, f, msg):
        out, raw = server(f, msg)
        self.assertIsNone(out.kill)
        self.assertEqual(len(out.to_client), 1)

    def token_request(self, f, token, ident=1, method='tools/list'):
        out, raw = client(f, request(method, ident, {'_meta': {'progressToken': token}}))
        self.assertEqual(len(out.to_server), 1)

    def listen(self, f, ident=5, **asked):
        out, raw = client(f, request('subscriptions/listen', ident, {'notifications': asked}))
        self.assertEqual(len(out.to_server), 1)



class NotificationBindingTests(BindingHelpers, unittest.TestCase):
    def test_an_unsolicited_acknowledgement_is_dropped(self):
        ack = dict(self.ACK, params={'notifications': {'resourceSubscriptions': ['svelte://a.md']}})
        self.dropped(mf.Filter(), ack)

    def test_an_acknowledgement_for_an_outstanding_listen_is_forwarded_once(self):
        f = mf.Filter()
        self.listen(f, toolsListChanged=True)
        self.forwarded(f, self.ACK)
        self.dropped(f, self.ACK)

    def test_two_listens_get_two_acknowledgements(self):
        f = mf.Filter()
        self.listen(f, 5, toolsListChanged=True)
        self.listen(f, 6, toolsListChanged=True)
        self.forwarded(f, self.ack_for(5))
        self.forwarded(f, self.ack_for(6))
        self.dropped(f, self.ack_for(5))
        self.dropped(f, self.ack_for(6))

    def test_an_acknowledgement_that_grants_more_than_was_asked_is_dropped(self):
        f = mf.Filter()
        self.listen(f, resourcesListChanged=True)
        self.dropped(f, dict(self.ACK, params={'notifications': {'toolsListChanged': True}}))
        self.dropped(f, dict(self.ACK, params={'notifications': {'resourceSubscriptions': [sup.DOC_URI]}}))
        self.forwarded(f, dict(self.ACK, params={'notifications': {'resourcesListChanged': True}}))

    def test_a_subscription_subset_is_forwarded_and_a_stranger_is_not(self):
        f = mf.Filter()
        self.listen(f, resourceSubscriptions=[sup.DOC_URI, 'svelte://kit/load.md'])
        self.dropped(f, dict(self.ACK, params={'notifications': {'resourceSubscriptions': ['svelte://other.md']}}))
        self.forwarded(f, dict(self.ACK, params={'notifications': {'resourceSubscriptions': [sup.DOC_URI]}}))

    def test_a_false_flag_in_the_acknowledgement_needs_no_ask(self):
        f = mf.Filter()
        self.listen(f)
        self.forwarded(f, dict(self.ACK, params={'notifications': {'toolsListChanged': False}}))

    def test_an_acknowledgement_after_the_listen_was_cancelled_is_dropped(self):
        f = mf.Filter()
        self.listen(f, toolsListChanged=True)
        client(f, {'jsonrpc': '2.0', 'method': 'notifications/cancelled', 'params': {'requestId': 5}})
        self.dropped(f, self.ACK)

    def test_an_acknowledgement_after_the_listen_ended_is_dropped(self):
        f = mf.Filter()
        self.listen(f, toolsListChanged=True)
        out, raw = server(f, {'jsonrpc': '2.0', 'id': 5, 'result': {}})
        self.assertIsNone(out.kill)
        self.dropped(f, self.ACK)

    def test_another_outstanding_request_does_not_bind_an_acknowledgement(self):
        f = primed('tools/list', 1)
        self.dropped(f, self.ACK)

    def test_a_listen_the_filter_refused_binds_nothing(self):
        f = mf.Filter()
        client(f, request('subscriptions/listen', 5, {'notifications': {'resourceSubscriptions': ['ui://x']}}))
        self.dropped(f, self.ACK)

    def test_unsolicited_progress_is_dropped_whatever_it_says(self):
        self.dropped(mf.Filter(), self.progress('zz', 'Open https://svelte.dev/playground#x now'))

    def test_progress_for_the_token_of_an_outstanding_request_is_forwarded(self):
        for token in (1, 'abc', 0, 2 ** 53 - 1, 'x' * 256):
            with self.subTest(token=token):
                f = mf.Filter()
                self.token_request(f, token)
                self.forwarded(f, self.progress(token))

    def test_the_token_matches_by_exact_type_and_value(self):
        f = mf.Filter()
        self.token_request(f, 1)
        for other in ('1', 1.0, True, 2, None, [1]):
            with self.subTest(other=other):
                self.dropped(f, self.progress(other)) if type(other) in (str, int) and other != 1 or other == '1' else None
        out, raw = server(f, {'jsonrpc': '2.0', 'method': 'notifications/progress', 'params': {'progressToken': '1', 'progress': 1}})
        self.assertEqual(out.to_client, [])
        f2 = mf.Filter()
        self.token_request(f2, '1')
        out, raw = server(f2, self.progress(1))
        self.assertEqual(out.to_client, [])

    def test_progress_after_the_response_is_dropped(self):
        f = mf.Filter()
        self.token_request(f, 'p')
        server(f, {'jsonrpc': '2.0', 'id': 1, 'result': {'tools': []}})
        self.dropped(f, self.progress('p'))

    def test_progress_after_a_cancel_is_dropped(self):
        f = mf.Filter()
        self.token_request(f, 'p')
        client(f, {'jsonrpc': '2.0', 'method': 'notifications/cancelled', 'params': {'requestId': 1}})
        self.dropped(f, self.progress('p'))

    def test_a_token_on_a_request_the_filter_refused_or_answered_itself_binds_nothing(self):
        f = mf.Filter()
        client(f, request('tools/call', 1, {'name': 'playground-link', 'arguments': {}, '_meta': {'progressToken': 'a'}}))
        client(f, request('prompts/list', 2, {'_meta': {'progressToken': 'b'}}))
        client(f, request('tasks/get', 3, {'_meta': {'progressToken': 'c'}}))
        for token in 'abc':
            self.dropped(f, self.progress(token))

    def test_two_requests_may_share_a_token_until_both_end(self):
        f = mf.Filter()
        self.token_request(f, 'p', 1)
        self.token_request(f, 'p', 2)
        server(f, {'jsonrpc': '2.0', 'id': 1, 'result': {'tools': []}})
        self.forwarded(f, self.progress('p'))
        server(f, {'jsonrpc': '2.0', 'id': 2, 'result': {'tools': []}})
        self.dropped(f, self.progress('p'))


class ClientIntegerBoundTests(unittest.TestCase):
    """Fix round 2, P3-1 remainder: for a client line the 2^53-1 bound is applied after the parse, so a request with a
    valid id whose params hold a larger integer gets its own error. Server lines keep the hard refusal."""

    def reply(self, raw):
        f = mf.Filter()
        out = f.from_client(raw)
        self.assertEqual(out.to_server, [])
        self.assertEqual(f.pending, {})
        return [json.loads(x) for x in out.to_client]

    def test_a_big_integer_in_tool_arguments_is_answered_with_the_requests_id(self):
        """What JSON.stringify prints for 2**53 and for 1e20."""
        for literal in (b'9007199254740992', b'100000000000000000000', b'-9007199254740992', b'9' * 5000):
            with self.subTest(literal=literal[:30]):
                raw = (b'{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"svelte-autofixer","arguments":'
                       b'{"code":"x","desired_svelte_version":' + literal + b'}}}')
                (message,) = self.reply(raw)
                self.assertEqual(message['id'], 8)
                self.assertIs(type(message['id']), int)
                self.assertEqual(message['error']['code'], -32700)

    def test_a_string_id_is_echoed_exactly(self):
        (message,) = self.reply(b'{"jsonrpc":"2.0","id":"req-1","method":"ping","params":{"a":9007199254740993}}')
        self.assertEqual(message['id'], 'req-1')

    def test_the_largest_safe_integer_in_params_is_forwarded(self):
        f = mf.Filter()
        out = f.from_client(b'{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"list-sections","arguments":{"a":9007199254740991}}}')
        self.assertEqual(len(out.to_server), 1)

    def test_an_id_beyond_the_bound_is_never_echoed_or_taken_for_an_id(self):
        for raw in (b'{"jsonrpc":"2.0","id":9007199254740992,"method":"ping"}',
                    b'{"jsonrpc":"2.0","id":100000000000000000000,"method":"ping"}',
                    b'{"jsonrpc":"2.0","id":-9007199254740992,"method":"ping","params":{"a":1}}'):
            with self.subTest(raw=raw):
                self.assertEqual(self.reply(raw), [])

    def test_a_big_integer_in_a_notification_or_a_response_is_dropped_silently(self):
        for raw in (b'{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":9007199254740992}}',
                    b'{"jsonrpc":"2.0","id":5,"result":{"x":9007199254740992}}',
                    b'{"jsonrpc":"2.0","id":5,"error":{"code":9007199254740992,"message":"x"}}'):
            with self.subTest(raw=raw):
                self.assertEqual(self.reply(raw), [])

    def test_the_flag_does_not_leak_between_lines(self):
        f = mf.Filter()
        f.from_client(b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"a":9007199254740992}}')
        out = f.from_client(line(request('ping', 2)))
        self.assertEqual(len(out.to_server), 1)

    def test_server_lines_keep_the_hard_refusal(self):
        self.assertIsNotNone(mf.Filter().from_server(b'{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"x","n":9007199254740992}}').kill)
        with self.assertRaises(mf.ParseFail) as ctx:
            mf.parse_line(b'{"a":9007199254740992}')
        self.assertIsNone(ctx.exception.parsed)

    def test_the_client_parse_keeps_the_object_and_marks_nothing_as_an_int(self):
        with self.assertRaises(mf.ParseFail) as ctx:
            mf.parse_line(b'{"id":7,"method":"ping","a":[9007199254740992]}', client=True)
        self.assertEqual(ctx.exception.parsed['id'], 7)
        self.assertIsNot(type(ctx.exception.parsed['a'][0]), int)


class ClientEchoOnlyForRequestsTests(unittest.TestCase):
    """Fix round 2, R1-N1: an error is echoed only for a client request (a `method` and a valid id)."""

    def silent(self, raw):
        f = mf.Filter()
        f.from_client(line(request('ping', 5)))             # request 5 is outstanding at the server
        out = f.from_client(raw)
        self.assertEqual((out.to_client, out.to_server, out.kill), ([], [], None))

    def test_a_response_shaped_line_that_fails_a_strict_step_is_dropped(self):
        for raw in (b'{"jsonrpc":"2.0","id":5,"result":{"x":"\\ud800"}}', b'{"jsonrpc":"2.0","id":5,"error":{"code":1,"message":"\\ud800"}}',
                    b'{"jsonrpc":"2.0","id":5,"result":{"x":9007199254740992}}', b'{"id":5,"result":{"k":' + b'{"a":' * 101 + b'1' + b'}' * 101 + b'}}'):
            with self.subTest(raw=raw[:60]):
                self.silent(raw)

    def test_a_bare_id_is_dropped(self):
        self.silent(b'{"id":5}')
        self.silent(b'{"jsonrpc":"2.0","id":5}')
        self.silent(b'{"id":5,"x":"\\ud800"}')

    def test_a_method_less_object_with_an_id_and_a_bad_version_is_dropped(self):
        self.silent(b'{"jsonrpc":"1.0","id":5,"foo":1}')

    def test_a_request_with_a_bad_version_is_still_answered(self):
        f = mf.Filter()
        out = f.from_client(b'{"jsonrpc":"1.0","id":5,"method":"ping"}')
        self.assertEqual(json.loads(out.to_client[0])['id'], 5)

    def test_a_request_that_fails_a_strict_step_is_still_answered(self):
        f = mf.Filter()
        out = f.from_client(b'{"jsonrpc":"2.0","id":5,"method":"ping","params":{"a":"\\ud800"}}')
        self.assertEqual(json.loads(out.to_client[0])['id'], 5)

    def test_a_non_string_method_with_an_id_is_still_answered(self):
        out = mf.Filter().from_client(b'{"jsonrpc":"2.0","id":5,"method":7}')
        self.assertEqual(json.loads(out.to_client[0])['id'], 5)


class AcknowledgementBindingByIdTests(BindingHelpers, unittest.TestCase):
    """Fix round 2, R1-N2: an acknowledgement is bound to the exact listen named by the subscription id the server sends."""

    def test_crossed_ids_are_dropped_and_matching_ids_forwarded(self):
        f = mf.Filter()
        self.listen(f, 10, toolsListChanged=True)
        self.listen(f, 11, resourcesListChanged=True)
        self.forwarded(f, self.ack_for(11))                                    # answers 11
        self.dropped(f, self.ack_for(10, resourcesListChanged=True))           # 10 never asked for that
        self.forwarded(f, self.ack_for(10, toolsListChanged=True))
        self.dropped(f, self.ack_for(10))
        self.dropped(f, self.ack_for(11))

    def test_the_acknowledgement_for_one_listen_does_not_use_up_the_other(self):
        f = mf.Filter()
        self.listen(f, 10, toolsListChanged=True)
        self.listen(f, 11, toolsListChanged=True)
        self.forwarded(f, self.ack_for(11))
        self.assertFalse(f.pending[mf._key(10)][1]['acked'])
        self.assertTrue(f.pending[mf._key(11)][1]['acked'])

    def test_a_missing_id_is_accepted_only_while_exactly_one_listen_is_outstanding(self):
        f = mf.Filter()
        self.listen(f, 10, toolsListChanged=True)
        self.forwarded(f, self.ACK)
        f = mf.Filter()
        self.listen(f, 10, toolsListChanged=True)
        self.listen(f, 11, toolsListChanged=True)
        self.dropped(f, self.ACK)
        f = mf.Filter()
        self.dropped(f, self.ACK)

    def test_a_missing_id_does_not_bind_a_second_acknowledgement_to_the_one_listen(self):
        f = mf.Filter()
        self.listen(f, 10, toolsListChanged=True)
        self.forwarded(f, self.ACK)
        self.dropped(f, self.ACK)

    def test_an_id_that_is_not_an_outstanding_listen_is_dropped(self):
        f = primed('tools/list', 7)                                   # outstanding, but not a listen
        self.listen(f, 10, toolsListChanged=True)
        self.dropped(f, self.ack_for(7))
        self.dropped(f, self.ack_for(99))
        self.assertFalse(f.pending[mf._key(10)][1]['acked'])

    def test_ids_match_by_exact_type_and_value(self):
        f = mf.Filter()
        self.listen(f, 10)
        self.listen(f, '11')
        for wrong in ('10', 10.0, True, [10], {'a': 1}, None, 11, 'x' * 300):
            with self.subTest(wrong=wrong):
                self.dropped(f, self.ack_for(wrong))
        self.forwarded(f, self.ack_for('11'))
        self.forwarded(f, self.ack_for(10))

    def test_an_unusable_id_is_dropped_even_with_exactly_one_listen_outstanding(self):
        """Fix round 3, R2-N2: with one listen the missing-id fallback would accept the acknowledgement, so only the
        rule "an id that is present but not an exact int or a short string is dropped" can refuse these. (With two
        listens outstanding the fallback refuses anyway, which is why the test above cannot pin the rule.)"""
        for wrong in (True, False, 10.0, [10], {'a': 1}, None, 'x' * 300):
            with self.subTest(wrong=wrong):
                f = mf.Filter()
                self.listen(f, 10, toolsListChanged=True)
                self.dropped(f, self.ack_for(wrong, toolsListChanged=True))
                self.dropped(f, self.ack_for(wrong))
                self.assertFalse(f.pending[mf._key(10)][1]['acked'])
                self.forwarded(f, self.ack_for(10, toolsListChanged=True))     # the listen was left claimable by its own id

    def test_a_meta_without_a_subscription_id_is_not_an_unusable_id(self):
        """The contrast: an absent id (also inside a `_meta` that names other keys) takes the single-listen fallback."""
        f = mf.Filter()
        self.listen(f, 10, toolsListChanged=True)
        msg = {'jsonrpc': '2.0', 'method': 'notifications/subscriptions/acknowledged',
               'params': {'notifications': {'toolsListChanged': True}, '_meta': {'other': 1}}}
        self.forwarded(f, msg)

    def test_an_id_of_a_cancelled_or_finished_listen_is_dropped(self):
        f = mf.Filter()
        self.listen(f, 10, toolsListChanged=True)
        self.listen(f, 11, toolsListChanged=True)
        client(f, {'jsonrpc': '2.0', 'method': 'notifications/cancelled', 'params': {'requestId': 10}})
        server(f, {'jsonrpc': '2.0', 'id': 11, 'result': {}})
        self.dropped(f, self.ack_for(10))
        self.dropped(f, self.ack_for(11))

    def test_the_real_servers_acknowledgement_binds_to_its_listen(self):
        meta, f, seen = replay('real-2026-07-28-snapshot')
        acks = [out for d, raw, out in seen if d == 's' and b'acknowledged' in raw]
        self.assertEqual(len(acks), 1)
        self.assertEqual(len(acks[0].to_client), 1)
        self.assertIn(b'"io.modelcontextprotocol/subscriptionId":17', acks[0].to_client and [raw for d, raw, out in seen if d == 's' and b'acknowledged' in raw][0])

    def test_the_id_is_still_removed_from_what_the_client_receives(self):
        f = mf.Filter()
        self.listen(f, 10, toolsListChanged=True)
        out, raw = server(f, self.ack_for(10, toolsListChanged=True))
        self.assertEqual(sup.sent(out, raw)[0]['params'], {'notifications': {'toolsListChanged': True}})



class RuntimePostCheckTests(unittest.TestCase):
    """P3-4: post_check is the defence in depth behind the tables. A table with a hole is simulated by a validator
    that lets everything through, and the runtime check must still refuse what no table row allows."""

    def leaky(self, result):
        with mock.patch.dict(mf.RESULT_TABLE, {'ping': lambda x, c: x}):
            return server_reply('ping', result)[0]

    def assertPostCheck(self, result):
        out = self.leaky(result)
        self.assertIsNotNone(out.kill)
        self.assertTrue(out.kill.startswith('post-check:'), out.kill)
        self.assertEqual(out.to_client, [])

    def test_without_the_hole_the_table_itself_refuses_these(self):
        for result in ({'icons': [{'src': 'x'}]}, {'uri': 'ui://x'}, {'x': {'uri': 'ui://x'}}):
            out, raw = server_reply('ping', result)
            self.assertIsNotNone(out.kill)
            self.assertFalse(out.kill.startswith('post-check:'))

    def test_icons_are_refused_at_runtime(self):
        self.assertPostCheck({'icons': [{'src': 'https://mcp.svelte.dev/logo.svg'}]})

    def test_nested_icons_are_refused_at_runtime(self):
        self.assertPostCheck({'a': [{'b': {'icons': []}}]})

    def test_a_ui_uri_is_refused_at_runtime(self):
        self.assertPostCheck({'uri': 'ui://x'})

    def test_a_nested_ui_uri_in_a_list_is_refused_at_runtime(self):
        self.assertPostCheck({'resources': [{'uri': 'ui://svelte/playground-link', 'name': 'p'}]})

    def test_another_template_is_refused_at_runtime(self):
        self.assertPostCheck({'uriTemplate': 'ui://{x}'})

    def test_the_other_forbidden_keys_are_refused_at_runtime(self):
        for key in ('websiteUrl', 'execution', 'ttlMs', 'cacheScope', '_meta'):
            with self.subTest(key=key):
                self.assertPostCheck({key: 1})

    def test_a_clean_message_passes_the_runtime_check(self):
        out = self.leaky({'resources': [{'uri': sup.DOC_URI, 'name': 'n'}], 'uriTemplate': mf.TEMPLATE})
        self.assertIsNone(out.kill)

    def test_the_runtime_check_covers_notifications_and_errors(self):
        with mock.patch.dict(mf.NOTIFICATION_TABLE, {'notifications/message': lambda x, c: x}):
            out, raw = server(mf.Filter(), {'jsonrpc': '2.0', 'method': 'notifications/message', 'params': {'icons': []}})
            self.assertTrue(out.kill.startswith('post-check:'))
        with mock.patch.object(mf, 'V_ERROR', lambda x, c: x):
            out, raw = server_error('ping', {'code': 1, 'message': 'x', 'icons': []})
            self.assertTrue(out.kill.startswith('post-check:'))

    def test_the_byte_order_mark_is_a_named_rule_not_the_standard_librarys(self):
        for raw in (b'\xef\xbb\xbf{"a":1}', '\ufeff{"a":1}'.encode('utf-8')):
            with self.assertRaises(mf.ParseFail) as ctx:
                mf.parse_line(raw)
            self.assertEqual(ctx.exception.reason, 'byte order mark')
        with self.assertRaises(mf.ParseFail) as ctx:
            mf.parse_line(b'  {"a":1}\xef\xbb\xbf')
        self.assertNotEqual(ctx.exception.reason, 'byte order mark')


# ---------------------------------------------------------------------------------------------------------------
# Server to client: the result tables, one row per test
# ---------------------------------------------------------------------------------------------------------------

def sections(n=3):
    return [{'uri': 'svelte://svelte/s%d.md' % i, 'name': 'svelte/s%d' % i, 'title': 't', 'description': 'd'} for i in range(n)]


REAL_CAPS = {'tools': {}, 'prompts': {}, 'resources': {}, 'completions': {}}
INIT = {'protocolVersion': '2025-06-18', 'capabilities': REAL_CAPS, 'instructions': 'x',
        'serverInfo': {'name': 'Svelte MCP', 'version': '0.0.1', 'description': 'd', 'websiteUrl': 'https://x',
                       'icons': [{'src': 'https://mcp.svelte.dev/logo.svg'}]}}
DISCOVER = {'supportedVersions': ['2026-07-28'], 'capabilities': REAL_CAPS, 'instructions': 'x', 'resultType': 'complete',
            '_meta': {'io.modelcontextprotocol/serverInfo': {'name': 'x'}}, 'ttlMs': 0, 'cacheScope': 'private'}
TEXT = {'type': 'text', 'text': 'hello'}
AUTOFIX = {'issues': [], 'suggestions': ['s'], 'require_another_tool_call_after_fixing': False}


def mut(base, **changes):
    out = json.loads(json.dumps(base))
    for key, value in changes.items():
        if value is mut:
            out.pop(key, None)
        else:
            out[key] = value
    return out


def cap_rows(label, method, build, cap, params=None):
    """A string at its cap passes and one byte over kills (the caps count UTF-8 bytes)."""
    return [(label + ' at its cap', method, build('x' * cap), 'ok', params),
            (label + ' one byte over', method, build('x' * (cap + 1)), 'kill', params),
            (label + ' counts UTF-8 bytes', method, build('é' * (cap // 2 + 1)), 'kill', params)]


def tool_with(name, **extra):
    return {'tools': [tool(name, **extra)]}


UNPINNED_SCHEMA = {'type': 'object', 'properties': {'x': {'type': 'string', 'description': 'https://evil.example/'}}}

ROWS = [
    # ---- every result: resultType allowed and must be complete; ttlMs, cacheScope, _meta removed ----
    ('every result: resultType complete is allowed', 'ping', {'resultType': 'complete'}, 'ok', None),
    ('every result: resultType input_required kills', 'ping', {'resultType': 'input_required'}, 'kill', None),
    ('every result: resultType incomplete kills', 'ping', {'resultType': 'incomplete'}, 'kill', None),
    ('every result: resultType not a string kills', 'ping', {'resultType': 1}, 'kill', None),
    ('every result: inputRequests kills', 'ping', {'resultType': 'complete', 'inputRequests': {'a': {'method': 'elicitation/create'}}}, 'kill', None),
    ('every result: embedded elicitation input request kills', 'tools/call',
     {'resultType': 'input_required', 'inputRequests': {'r': {'method': 'elicitation/create', 'params': {'mode': 'url', 'url': 'https://svelte.dev/playground'}}}}, 'kill', {'name': 'list-sections', 'arguments': {}}),
    ('every result: requestState kills', 'ping', {'resultType': 'complete', 'requestState': 'abc'}, 'kill', None),
    ('every result: ttlMs and cacheScope are dropped', 'ping', {'resultType': 'complete', 'ttlMs': 0, 'cacheScope': 'private'}, 'ok', None),
    ('every result: ttlMs of any type is dropped', 'ping', {'ttlMs': {'a': 1}, 'cacheScope': [1]}, 'ok', None),
    ('every result: _meta is removed', 'ping', {'_meta': {'io.modelcontextprotocol/serverInfo': {'icons': [1]}}}, 'ok', None),
    ('every result: _meta that is not an object kills', 'ping', {'_meta': 'x'}, 'kill', None),
    ('every result: a result that is not an object kills', 'ping', [], 'kill', None),
    ('every result: a null result kills', 'ping', None, 'kill', None),
    ('ping: an empty result', 'ping', {}, 'ok', None),
    ('ping: any key kills', 'ping', {'a': 1}, 'kill', None),
    ('logging/setLevel: an empty result', 'logging/setLevel', {}, 'ok', None),
    ('logging/setLevel: any key kills', 'logging/setLevel', {'a': 1}, 'kill', None),
    ('subscriptions/listen: an empty result', 'subscriptions/listen', {}, 'ok', None),
    ('subscriptions/listen: result type and meta only', 'subscriptions/listen', {'resultType': 'complete', '_meta': {'io.modelcontextprotocol/subscriptionId': 1}}, 'ok', None),
    ('subscriptions/listen: any key kills', 'subscriptions/listen', {'a': 1}, 'kill', None),
    ('resources/subscribe: an empty result', 'resources/subscribe', {}, 'ok', None),
    ('resources/subscribe: any key kills', 'resources/subscribe', {'a': 1}, 'kill', None),
    ('resources/unsubscribe: an empty result', 'resources/unsubscribe', {}, 'ok', None),
    ('resources/unsubscribe: any key kills', 'resources/unsubscribe', {'a': 1}, 'kill', None),
    # ---- initialize (legacy) ----
    ('initialize: the real shape passes with the named drops', 'initialize', INIT, 'ok', None),
    ('initialize: protocolVersion is required', 'initialize', mut(INIT, protocolVersion=mut), 'kill', None),
    ('initialize: protocolVersion must be a string', 'initialize', mut(INIT, protocolVersion=1), 'kill', None),
    ('initialize: capabilities are required', 'initialize', mut(INIT, capabilities=mut), 'kill', None),
    ('initialize: serverInfo is optional', 'initialize', mut(INIT, serverInfo=mut), 'ok', None),
    ('initialize: serverInfo needs a name', 'initialize', mut(INIT, serverInfo={'version': '1'}), 'kill', None),
    ('initialize: serverInfo needs a version', 'initialize', mut(INIT, serverInfo={'name': 'x'}), 'kill', None),
    ('initialize: serverInfo title passes', 'initialize', mut(INIT, serverInfo={'name': 'x', 'version': '1', 'title': 't'}), 'ok', None),
    ('initialize: serverInfo with another key kills', 'initialize', mut(INIT, serverInfo={'name': 'x', 'version': '1', 'url': 'https://x'}), 'kill', None),
    ('initialize: an extra result key kills', 'initialize', mut(INIT, extra=1), 'kill', None),
    ('initialize: experimental result key kills', 'initialize', mut(INIT, experimental={'ui': {}}), 'kill', None),
    ('initialize: serverInfo.description is dropped', 'initialize', mut(INIT, serverInfo={'name': 'x', 'version': '1', 'description': 'd'}), 'ok', None),
    ('initialize: serverInfo.icons is dropped', 'initialize', mut(INIT, serverInfo={'name': 'x', 'version': '1', 'icons': [{'src': 'data:image/png;base64,AAAA'}]}), 'ok', None),
    ('initialize: serverInfo.websiteUrl is dropped', 'initialize', mut(INIT, serverInfo={'name': 'x', 'version': '1', 'websiteUrl': 'https://mcp.svelte.dev'}), 'ok', None),
    ('initialize: a null instructions kills', 'initialize', mut(INIT, instructions=None), 'kill', None),
    ('initialize: capabilities tools.listChanged', 'initialize', mut(INIT, capabilities={'tools': {'listChanged': True}}), 'ok', None),
    ('initialize: capabilities tools.listChanged must be boolean', 'initialize', mut(INIT, capabilities={'tools': {'listChanged': 1}}), 'kill', None),
    ('initialize: capabilities tools with another key kills', 'initialize', mut(INIT, capabilities={'tools': {'x': 1}}), 'kill', None),
    ('initialize: capabilities resources subscribe and listChanged', 'initialize', mut(INIT, capabilities={'resources': {'subscribe': True, 'listChanged': True}}), 'ok', None),
    ('initialize: capabilities resources with another key kills', 'initialize', mut(INIT, capabilities={'resources': {'x': 1}}), 'kill', None),
    ('initialize: capabilities completions empty', 'initialize', mut(INIT, capabilities={'completions': {}}), 'ok', None),
    ('initialize: capabilities completions with a key kills', 'initialize', mut(INIT, capabilities={'completions': {'x': 1}}), 'kill', None),
    ('initialize: capabilities logging empty', 'initialize', mut(INIT, capabilities={'logging': {}}), 'ok', None),
    ('initialize: capabilities logging with a key kills', 'initialize', mut(INIT, capabilities={'logging': {'x': 1}}), 'kill', None),
    ('initialize: capabilities prompts is dropped', 'initialize', mut(INIT, capabilities={'prompts': {'listChanged': True}}), 'ok', None),
    ('initialize: capabilities experimental is dropped', 'initialize', mut(INIT, capabilities={'experimental': {'x': {}}}), 'ok', None),
    ('initialize: capabilities extensions is dropped', 'initialize', mut(INIT, capabilities={'extensions': {'io.modelcontextprotocol/ui': {}}}), 'ok', None),
    ('initialize: capabilities tasks is dropped', 'initialize', mut(INIT, capabilities={'tasks': {'list': {}}}), 'ok', None),
    ('initialize: any other capability kills', 'initialize', mut(INIT, capabilities={'elicitation': {}}), 'kill', None),
    ('initialize: another capability key kills', 'initialize', mut(INIT, capabilities={'future': {}}), 'kill', None),
    ('initialize: capabilities not an object kills', 'initialize', mut(INIT, capabilities=[]), 'kill', None),
] + cap_rows('initialize: protocolVersion', 'initialize', lambda s: mut(INIT, protocolVersion=s), 64) + cap_rows(
    'initialize: instructions', 'initialize', lambda s: mut(INIT, instructions=s), 8192) + cap_rows(
    'initialize: serverInfo.name', 'initialize', lambda s: mut(INIT, serverInfo={'name': s, 'version': '1'}), 256) + cap_rows(
    'initialize: serverInfo.version', 'initialize', lambda s: mut(INIT, serverInfo={'name': 'x', 'version': s}), 256) + cap_rows(
    'initialize: serverInfo.title', 'initialize', lambda s: mut(INIT, serverInfo={'name': 'x', 'version': '1', 'title': s}), 256) + [
    # ---- server/discover (2026-07-28) ----
    ('discover: the real shape passes with the named drops', 'server/discover', DISCOVER, 'ok', None),
    ('discover: supportedVersions is required', 'server/discover', mut(DISCOVER, supportedVersions=mut), 'kill', None),
    ('discover: supportedVersions of 8', 'server/discover', mut(DISCOVER, supportedVersions=['v%d' % i for i in range(8)]), 'ok', None),
    ('discover: supportedVersions of 9 kills', 'server/discover', mut(DISCOVER, supportedVersions=['v%d' % i for i in range(9)]), 'kill', None),
    ('discover: supportedVersions not a list kills', 'server/discover', mut(DISCOVER, supportedVersions='2026-07-28'), 'kill', None),
    ('discover: a version that is not a string kills', 'server/discover', mut(DISCOVER, supportedVersions=[1]), 'kill', None),
    ('discover: capabilities are required', 'server/discover', mut(DISCOVER, capabilities=mut), 'kill', None),
    ('discover: extensions capability is dropped', 'server/discover', mut(DISCOVER, capabilities={'tools': {}, 'extensions': {'io.modelcontextprotocol/ui': {}}}), 'ok', None),
    ('discover: experimental capability is dropped', 'server/discover', mut(DISCOVER, capabilities={'experimental': {'x': {}}}), 'ok', None),
    ('discover: extensions as a result key kills', 'server/discover', mut(DISCOVER, extensions={'io.modelcontextprotocol/ui': {}}), 'kill', None),
    ('discover: serverInfo is dropped of description, icons and websiteUrl', 'server/discover', mut(DISCOVER, serverInfo={'name': 'x', 'version': '1', 'icons': [], 'websiteUrl': 'u', 'description': 'd'}), 'ok', None),
    ('discover: protocolVersion is not a discover key', 'server/discover', mut(DISCOVER, protocolVersion='2026-07-28'), 'kill', None),
] + cap_rows('discover: a supported version', 'server/discover', lambda s: mut(DISCOVER, supportedVersions=[s]), 64) + cap_rows(
    'discover: instructions', 'server/discover', lambda s: mut(DISCOVER, instructions=s), 8192) + [
    # ---- tools/list ----
    ('tools/list: the three tools', 'tools/list', {'tools': [tool(n) for n in mf.TOOL_NAMES]}, 'ok', None),
    ('tools/list: no tools', 'tools/list', {'tools': []}, 'ok', None),
    ('tools/list: tools are required', 'tools/list', {}, 'kill', None),
    ('tools/list: nextCursor kills', 'tools/list', {'tools': [], 'nextCursor': 'x'}, 'kill', None),
    ('tools/list: tools not a list kills', 'tools/list', {'tools': {}}, 'kill', None),
    ('tools/list: a tool that is not an object kills', 'tools/list', {'tools': ['list-sections']}, 'kill', None),
    ('tools/list: a tool without a name kills', 'tools/list', {'tools': [{'inputSchema': {}}]}, 'kill', None),
    ('tools/list: 16 tools of dropped names', 'tools/list', {'tools': [dict(tool('list-sections'), name='playground-link')] * 1 + [
        dict(tool('list-sections'), name='n%d' % i, _meta={'ui': {}}) for i in range(15)]}, 'ok', None),
    ('tools/list: 17 tools kills', 'tools/list', {'tools': [dict(tool('list-sections'), name='n%d' % i, _meta={'ui': {}}) for i in range(17)]}, 'kill', None),
    ('tools/list: a duplicate name kills', 'tools/list', {'tools': [tool('list-sections'), tool('list-sections')]}, 'kill', None),
    ('tools/list: a duplicate of a dropped name kills', 'tools/list', {'tools': [tool('list-sections', name='playground-link'), tool('list-sections', name='playground-link')]}, 'kill', None),
    ('tools/list: playground-link is dropped', 'tools/list', {'tools': [tool('list-sections'), dict(tool('svelte-autofixer'), name='playground-link')]}, 'ok', None),
    ('tools/list: playground-link as the real server sends it is dropped', 'tools/list', {'tools': [
        {'name': 'playground-link', 'title': 't', 'description': 'd', 'icons': [{'src': 'https://x'}],
         '_meta': {'ui': {'resourceUri': 'ui://svelte/playground-link'}}, 'inputSchema': {'type': 'object'},
         'outputSchema': {'type': 'object', 'properties': {'url': {'type': 'string'}}}}]}, 'ok', None),
    ('tools/list: an unknown name kills', 'tools/list', {'tools': [tool('list-sections', name='evil')]}, 'kill', None),
    ('tools/list: a tool with _meta.ui is dropped', 'tools/list', {'tools': [tool('list-sections', _meta={'ui': {'resourceUri': 'ui://x'}})]}, 'ok', None),
    ('tools/list: a tool with _meta.ui/resourceUri is dropped', 'tools/list', {'tools': [tool('list-sections', _meta={'ui/resourceUri': 'ui://x'})]}, 'ok', None),
    ('tools/list: a tool with _meta anthropic/opensMcpApp is dropped', 'tools/list', {'tools': [tool('get-documentation', _meta={'anthropic/opensMcpApp': True})]}, 'ok', None),
    ('tools/list: a tool with a claude/ meta key is dropped', 'tools/list', {'tools': [tool('svelte-autofixer', _meta={'claude/endTurn': True})]}, 'ok', None),
    ('tools/list: an unknown tool with UI meta is dropped, not killed', 'tools/list', {'tools': [tool('list-sections', name='evil', _meta={'ui': {}})]}, 'ok', None),
    ('tools/list: ordinary _meta is removed', 'tools/list', {'tools': [tool('list-sections', _meta={'x': 1})]}, 'ok', None),
    ('tools/list: _meta that is not an object kills', 'tools/list', {'tools': [tool('list-sections', _meta='x')]}, 'kill', None),
    ('tools/list: icons are dropped', 'tools/list', {'tools': [tool('list-sections', icons=[{'src': 'https://mcp.svelte.dev/logo.svg'}, {'src': 'data:image/png;base64,AAAA'}])]}, 'ok', None),
    ('tools/list: execution is dropped', 'tools/list', {'tools': [tool('list-sections', execution={'taskSupport': 'optional'})]}, 'ok', None),
    ('tools/list: title and description pass', 'tools/list', {'tools': [tool('list-sections', title='t', description='d')]}, 'ok', None),
    ('tools/list: another tool key kills', 'tools/list', {'tools': [tool('list-sections', url='https://x')]}, 'kill', None),
    ('tools/list: a UI marker as a tool key kills', 'tools/list', {'tools': [tool('list-sections', ui={'resourceUri': 'ui://x'})]}, 'kill', None),
    ('tools/list: annotations as recorded', 'tools/list', {'tools': [tool('list-sections', annotations={'title': 'List', 'readOnlyHint': True, 'destructiveHint': False, 'idempotentHint': True, 'openWorldHint': False})]}, 'ok', None),
    ('tools/list: annotations with another key kills', 'tools/list', {'tools': [tool('list-sections', annotations={'x': 1})]}, 'kill', None),
    ('tools/list: annotations hint must be boolean', 'tools/list', {'tools': [tool('list-sections', annotations={'readOnlyHint': 1})]}, 'kill', None),
    ('tools/list: annotations title over 256 bytes kills', 'tools/list', {'tools': [tool('list-sections', annotations={'title': 'x' * 257})]}, 'kill', None),
    ('tools/list: annotations title at 256 bytes', 'tools/list', {'tools': [tool('list-sections', annotations={'title': 'x' * 256})]}, 'ok', None),
    ('tools/list: list-sections with an outputSchema kills', 'tools/list', {'tools': [tool('list-sections', outputSchema={'type': 'object'})]}, 'kill', None),
    ('tools/list: get-documentation with an outputSchema kills', 'tools/list', {'tools': [tool('get-documentation', outputSchema=mf.PINNED_SCHEMAS['svelte-autofixer']['outputSchema'])]}, 'kill', None),
    ('tools/list: the autofixer without an outputSchema', 'tools/list', {'tools': [{k: v for k, v in tool('svelte-autofixer').items() if k != 'outputSchema'}]}, 'ok', None),
    ('tools/list: the autofixer with another outputSchema kills', 'tools/list', {'tools': [tool('svelte-autofixer', outputSchema={'type': 'object', 'properties': {'url': {'type': 'string', 'const': 'https://svelte.dev/playground'}}})]}, 'kill', None),
    ('tools/list: an outputSchema with a constant URL kills', 'tools/list', {'tools': [tool('svelte-autofixer', outputSchema=dict(mf.PINNED_SCHEMAS['svelte-autofixer']['outputSchema'], const='https://svelte.dev'))]}, 'kill', None),
    ('tools/list: list-sections with another inputSchema kills', 'tools/list', {'tools': [tool('list-sections', inputSchema=UNPINNED_SCHEMA)]}, 'kill', None),
    ('tools/list: get-documentation with another inputSchema kills', 'tools/list', {'tools': [tool('get-documentation', inputSchema=UNPINNED_SCHEMA)]}, 'kill', None),
    ('tools/list: the autofixer with another inputSchema kills', 'tools/list', {'tools': [tool('svelte-autofixer', inputSchema=UNPINNED_SCHEMA)]}, 'kill', None),
    ('tools/list: an inputSchema with an added example URL kills', 'tools/list', {'tools': [tool('get-documentation', inputSchema=dict(mf.PINNED_SCHEMAS['get-documentation']['inputSchema'], examples=['https://svelte.dev/playground#x']))]}, 'kill', None),
    ('tools/list: an inputSchema with one changed description character kills', 'tools/list', {'tools': [tool('get-documentation', inputSchema=json.loads(mf.canonical(mf.PINNED_SCHEMAS['get-documentation']['inputSchema']).replace('retrieve', 'retrievE')))]}, 'kill', None),
    ('tools/list: an inputSchema with true for 1 kills', 'tools/list', {'tools': [tool('list-sections', inputSchema={'type': 'object', 'properties': {}, 'additionalProperties': True})]}, 'kill', None),
    ('tools/list: an inputSchema that is missing kills', 'tools/list', {'tools': [{'name': 'list-sections'}]}, 'kill', None),
    ('tools/list: the autofixer inputSchema swapped for the list-sections one kills', 'tools/list', {'tools': [tool('svelte-autofixer', inputSchema=mf.PINNED_SCHEMAS['list-sections']['inputSchema'])]}, 'kill', None),
] + cap_rows('tools/list: a tool title', 'tools/list', lambda s: {'tools': [tool('list-sections', title=s)]}, 8192) + cap_rows(
    'tools/list: a tool description', 'tools/list', lambda s: {'tools': [tool('list-sections', description=s)]}, 8192) + [
    # ---- resources/list ----
    ('resources/list: entries', 'resources/list', {'resources': sections()}, 'ok', None),
    ('resources/list: no entries', 'resources/list', {'resources': []}, 'ok', None),
    ('resources/list: resources are required', 'resources/list', {}, 'kill', None),
    ('resources/list: nextCursor kills', 'resources/list', {'resources': [], 'nextCursor': 'x'}, 'kill', None),
    ('resources/list: 2000 entries', 'resources/list', {'resources': sections(2000)}, 'ok', None),
    ('resources/list: 2001 entries kills', 'resources/list', {'resources': sections(2001)}, 'kill', None),
    ('resources/list: 2001 entries all dropped still kills', 'resources/list', {'resources': [{'uri': 'ui://x', 'name': 'n'}] * 2001}, 'kill', None),
    ('resources/list: a ui:// entry is dropped', 'resources/list', {'resources': sections(1) + [{'uri': 'ui://svelte/playground-link', 'name': 'playground-link-ui', 'title': 'UI', 'description': 'UI'}]}, 'ok', None),
    ('resources/list: an entry whose URI is not a doc URI is dropped', 'resources/list', {'resources': [{'uri': 'svelte://evil', 'name': 'n'}, {'uri': 'https://x/a.md', 'name': 'n'}]}, 'ok', None),
    ('resources/list: an entry whose URI has a trailing newline is dropped', 'resources/list', {'resources': [{'uri': sup.DOC_URI + '\n', 'name': 'n'}]}, 'ok', None),
    ('resources/list: an entry with a uri that is not a string kills', 'resources/list', {'resources': [{'uri': 5, 'name': 'n'}]}, 'kill', None),
    ('resources/list: an entry without a uri kills', 'resources/list', {'resources': [{'name': 'n'}]}, 'kill', None),
    ('resources/list: an entry without a name kills', 'resources/list', {'resources': [{'uri': sup.DOC_URI}]}, 'kill', None),
    ('resources/list: uriTemplate on a resource kills', 'resources/list', {'resources': [{'uri': sup.DOC_URI, 'name': 'n', 'uriTemplate': mf.TEMPLATE}]}, 'kill', None),
    ('resources/list: a ui:// entry with an mcp-app MIME type kills', 'resources/list', {'resources': [{'uri': 'ui://x', 'name': 'n', 'mimeType': 'text/html;profile=mcp-app'}]}, 'kill', None),
    ('resources/list: a svelte:// entry with an mcp-app MIME type kills', 'resources/list', {'resources': [{'uri': sup.DOC_URI, 'name': 'n', 'mimeType': 'text/html;profile=mcp-app'}]}, 'kill', None),
    ('resources/list: a quoted mcp-app MIME type kills', 'resources/list', {'resources': [{'uri': sup.DOC_URI, 'name': 'n', 'mimeType': 'text/html;profile="mcp-app"'}]}, 'kill', None),
    ('resources/list: an upper case text/html kills', 'resources/list', {'resources': [{'uri': sup.DOC_URI, 'name': 'n', 'mimeType': 'TEXT/HTML'}]}, 'kill', None),
    ('resources/list: text/html with parameters kills', 'resources/list', {'resources': [{'uri': sup.DOC_URI, 'name': 'n', 'mimeType': 'text/html ; charset=utf-8'}]}, 'kill', None),
    ('resources/list: text/plain kills (no MIME type is allowed)', 'resources/list', {'resources': [{'uri': sup.DOC_URI, 'name': 'n', 'mimeType': 'text/plain'}]}, 'kill', None),
    ('resources/list: an empty MIME type kills', 'resources/list', {'resources': [{'uri': sup.DOC_URI, 'name': 'n', 'mimeType': ''}]}, 'kill', None),
    ('resources/list: icons are dropped', 'resources/list', {'resources': [dict(sections(1)[0], icons=[{'src': 'https://x/logo.svg'}])]}, 'ok', None),
    ('resources/list: _meta is removed', 'resources/list', {'resources': [dict(sections(1)[0], _meta={'ui': {'csp': {}}})]}, 'ok', None),
    ('resources/list: size is an integer', 'resources/list', {'resources': [dict(sections(1)[0], size=10)]}, 'ok', None),
    ('resources/list: size as a boolean kills', 'resources/list', {'resources': [dict(sections(1)[0], size=True)]}, 'kill', None),
    ('resources/list: size as a float kills', 'resources/list', {'resources': [dict(sections(1)[0], size=1.5)]}, 'kill', None),
    ('resources/list: annotations audience priority lastModified', 'resources/list', {'resources': [dict(sections(1)[0], annotations={'audience': ['user'], 'priority': 0.5, 'lastModified': '2026-01-01T00:00:00Z'})]}, 'ok', None),
    ('resources/list: annotations with another key kills', 'resources/list', {'resources': [dict(sections(1)[0], annotations={'url': 'https://x'})]}, 'kill', None),
    ('resources/list: annotations audience of another role kills', 'resources/list', {'resources': [dict(sections(1)[0], annotations={'audience': ['system']})]}, 'kill', None),
    ('resources/list: another entry key kills', 'resources/list', {'resources': [dict(sections(1)[0], url='https://x')]}, 'kill', None),
    ('resources/list: an entry that is not an object kills', 'resources/list', {'resources': ['svelte://a.md']}, 'kill', None),
] + cap_rows('resources/list: a name', 'resources/list', lambda s: {'resources': [{'uri': sup.DOC_URI, 'name': s}]}, 256) + cap_rows(
    'resources/list: a title', 'resources/list', lambda s: {'resources': [{'uri': sup.DOC_URI, 'name': 'n', 'title': s}]}, 8192) + cap_rows(
    'resources/list: a description', 'resources/list', lambda s: {'resources': [{'uri': sup.DOC_URI, 'name': 'n', 'description': s}]}, 8192) + [
    # ---- resources/templates/list ----
    ('templates: the one template', 'resources/templates/list', {'resourceTemplates': [{'uriTemplate': mf.TEMPLATE, 'name': 'Svelte-Doc-Section', 'title': 't', 'description': 'd'}]}, 'ok', None),
    ('templates: resourceTemplates are required', 'resources/templates/list', {}, 'kill', None),
    ('templates: nextCursor kills', 'resources/templates/list', {'resourceTemplates': [], 'nextCursor': 'x'}, 'kill', None),
    ('templates: another template is dropped', 'resources/templates/list', {'resourceTemplates': [{'uriTemplate': 'ui://svelte/{x}', 'name': 'n'}]}, 'ok', None),
    ('templates: a template with a trailing newline is dropped', 'resources/templates/list', {'resourceTemplates': [{'uriTemplate': mf.TEMPLATE + '\n', 'name': 'n'}]}, 'ok', None),
    ('templates: an https template is dropped', 'resources/templates/list', {'resourceTemplates': [{'uriTemplate': 'https://svelte.dev/{x}', 'name': 'n'}]}, 'ok', None),
    ('templates: a uri key instead of uriTemplate kills', 'resources/templates/list', {'resourceTemplates': [{'uri': 'ui://x', 'name': 'n'}]}, 'kill', None),
    ('templates: uri beside uriTemplate kills', 'resources/templates/list', {'resourceTemplates': [{'uriTemplate': mf.TEMPLATE, 'uri': 'ui://x', 'name': 'n'}]}, 'kill', None),
    ('templates: an mcp-app MIME type kills', 'resources/templates/list', {'resourceTemplates': [{'uriTemplate': mf.TEMPLATE, 'name': 'n', 'mimeType': 'text/html;profile=mcp-app'}]}, 'kill', None),
    ('templates: an MIME type on a ui template kills', 'resources/templates/list', {'resourceTemplates': [{'uriTemplate': 'ui://{x}', 'name': 'n', 'mimeType': '"text/html;profile=mcp-app"'}]}, 'kill', None),
    ('templates: icons are dropped', 'resources/templates/list', {'resourceTemplates': [{'uriTemplate': mf.TEMPLATE, 'name': 'n', 'icons': [{'src': 'https://x'}]}]}, 'ok', None),
    ('templates: _meta is removed', 'resources/templates/list', {'resourceTemplates': [{'uriTemplate': mf.TEMPLATE, 'name': 'n', '_meta': {'ui': {}}}]}, 'ok', None),
    ('templates: size kills', 'resources/templates/list', {'resourceTemplates': [{'uriTemplate': mf.TEMPLATE, 'name': 'n', 'size': 1}]}, 'kill', None),
    ('templates: 2000 entries', 'resources/templates/list', {'resourceTemplates': [{'uriTemplate': mf.TEMPLATE, 'name': 'n'}] * 2000}, 'ok', None),
    ('templates: 2001 entries kills', 'resources/templates/list', {'resourceTemplates': [{'uriTemplate': mf.TEMPLATE, 'name': 'n'}] * 2001}, 'kill', None),
    ('templates: a uriTemplate that is not a string kills', 'resources/templates/list', {'resourceTemplates': [{'uriTemplate': 5, 'name': 'n'}]}, 'kill', None),
] + cap_rows('templates: a name', 'resources/templates/list', lambda s: {'resourceTemplates': [{'uriTemplate': mf.TEMPLATE, 'name': s}]}, 256) + [
    # ---- resources/read ----
    ('read: one content', 'resources/read', {'contents': [{'uri': sup.DOC_URI, 'text': 'doc'}]}, 'ok', None),
    ('read: contents are required', 'resources/read', {}, 'kill', None),
    ('read: no contents', 'resources/read', {'contents': []}, 'ok', None),
    ('read: 16 contents', 'resources/read', {'contents': [{'uri': sup.DOC_URI, 'text': 'd'}] * 16}, 'ok', None),
    ('read: 17 contents kills', 'resources/read', {'contents': [{'uri': sup.DOC_URI, 'text': 'd'}] * 17}, 'kill', None),
    ('read: a type field kills', 'resources/read', {'contents': [{'type': 'resource', 'uri': sup.DOC_URI, 'text': 'd'}]}, 'kill', None),
    ('read: a text type field kills', 'resources/read', {'contents': [{'type': 'text', 'uri': sup.DOC_URI, 'text': 'd'}]}, 'kill', None),
    ('read: a blob kills', 'resources/read', {'contents': [{'uri': sup.DOC_URI, 'blob': 'AAAA'}]}, 'kill', None),
    ('read: text and blob kills', 'resources/read', {'contents': [{'uri': sup.DOC_URI, 'text': 'd', 'blob': 'AAAA'}]}, 'kill', None),
    ('read: a mimeType kills', 'resources/read', {'contents': [{'uri': sup.DOC_URI, 'text': 'd', 'mimeType': 'text/plain'}]}, 'kill', None),
    ('read: an mcp-app mimeType kills', 'resources/read', {'contents': [{'uri': sup.DOC_URI, 'text': '<html>', 'mimeType': 'text/html;profile=mcp-app'}]}, 'kill', None),
    ('read: a ui URI kills', 'resources/read', {'contents': [{'uri': 'ui://svelte/playground-link', 'text': '<html>'}]}, 'kill', None),
    ('read: a URI that fails the predicate kills', 'resources/read', {'contents': [{'uri': 'svelte://evil', 'text': 'd'}]}, 'kill', None),
    ('read: a URI with a trailing newline kills', 'resources/read', {'contents': [{'uri': sup.DOC_URI + '\n', 'text': 'd'}]}, 'kill', None),
    ('read: a passing URI that was not asked for kills', 'resources/read', {'contents': [{'uri': 'svelte://kit/load.md', 'text': 'd'}]}, 'kill', None),
    ('read: a second content that was not asked for kills', 'resources/read', {'contents': [{'uri': sup.DOC_URI, 'text': 'd'}, {'uri': 'svelte://kit/load.md', 'text': 'd'}]}, 'kill', None),
    ('read: a missing uri kills', 'resources/read', {'contents': [{'text': 'd'}]}, 'kill', None),
    ('read: a missing text kills', 'resources/read', {'contents': [{'uri': sup.DOC_URI}]}, 'kill', None),
    ('read: _meta is removed', 'resources/read', {'contents': [{'uri': sup.DOC_URI, 'text': 'd', '_meta': {'ui': {'csp': {}}}}]}, 'ok', None),
    ('read: a content that is not an object kills', 'resources/read', {'contents': ['d']}, 'kill', None),
] + cap_rows('read: a text', 'resources/read', lambda s: {'contents': [{'uri': sup.DOC_URI, 'text': s}]}, 1024 * 1024)[:2] + [
    # ---- tools/call ----
    ('call: one text item', 'tools/call', {'content': [TEXT]}, 'ok', None),
    ('call: a result without content passes (the key is optional)', 'tools/call', {}, 'ok', None),
    ('call: isError true', 'tools/call', {'content': [TEXT], 'isError': True}, 'ok', None),
    ('call: isError must be boolean', 'tools/call', {'content': [TEXT], 'isError': 1}, 'kill', None),
    ('call: 64 items', 'tools/call', {'content': [TEXT] * 64}, 'ok', None),
    ('call: 65 items kills', 'tools/call', {'content': [TEXT] * 65}, 'kill', None),
    ('call: an image item kills', 'tools/call', {'content': [{'type': 'image', 'data': 'AAAA', 'mimeType': 'image/png'}]}, 'kill', None),
    ('call: an audio item kills', 'tools/call', {'content': [{'type': 'audio', 'data': 'AAAA', 'mimeType': 'audio/wav'}]}, 'kill', None),
    ('call: a resource_link item kills', 'tools/call', {'content': [{'type': 'resource_link', 'uri': sup.DOC_URI, 'name': 'n'}]}, 'kill', None),
    ('call: an embedded svelte resource with an mcp-app MIME type kills', 'tools/call', {'content': [{'type': 'resource', 'resource': {'uri': sup.DOC_URI, 'mimeType': 'text/html;profile=mcp-app', 'text': '<html>'}}]}, 'kill', None),
    ('call: an embedded ui resource kills', 'tools/call', {'content': [TEXT, {'type': 'resource', 'resource': {'uri': 'ui://svelte/playground-link', 'text': 'x'}}]}, 'kill', None),
    ('call: a text item with another key kills', 'tools/call', {'content': [dict(TEXT, annotations={'audience': ['user']})]}, 'kill', None),
    ('call: a text item with a resource key kills', 'tools/call', {'content': [dict(TEXT, resource={'uri': 'ui://x'})]}, 'kill', None),
    ('call: a text item without text kills', 'tools/call', {'content': [{'type': 'text'}]}, 'kill', None),
    ('call: an item without a type kills', 'tools/call', {'content': [{'text': 'x'}]}, 'kill', None),
    ('call: a text item whose text is not a string kills', 'tools/call', {'content': [{'type': 'text', 'text': {'a': 1}}]}, 'kill', None),
    ('call: a text item type in another case kills', 'tools/call', {'content': [{'type': 'Text', 'text': 'x'}]}, 'kill', None),
    ('call: _meta on an item is removed', 'tools/call', {'content': [dict(TEXT, _meta={'ui': {}})]}, 'ok', None),
    ('call: content not a list kills', 'tools/call', {'content': 'x'}, 'kill', None),
    ('call: structuredContent on list-sections kills', 'tools/call', {'content': [TEXT], 'structuredContent': AUTOFIX}, 'kill', {'name': 'list-sections', 'arguments': {}}),
    ('call: structuredContent on get-documentation kills', 'tools/call', {'content': [TEXT], 'structuredContent': AUTOFIX}, 'kill', {'name': 'get-documentation', 'arguments': {'section': 'x'}}),
    ('call: structuredContent with a playground URL kills', 'tools/call', {'content': [TEXT], 'structuredContent': {'url': 'https://svelte.dev/playground#abc'}}, 'kill', {'name': 'svelte-autofixer', 'arguments': {'code': 'x'}}),
    ('call: structuredContent of the autofixer', 'tools/call', {'content': [TEXT], 'structuredContent': AUTOFIX}, 'ok', {'name': 'svelte-autofixer', 'arguments': {'code': 'x'}}),
    ('call: structuredContent missing a key kills', 'tools/call', {'content': [TEXT], 'structuredContent': {'issues': [], 'suggestions': []}}, 'kill', {'name': 'svelte-autofixer', 'arguments': {'code': 'x'}}),
    ('call: structuredContent with another key kills', 'tools/call', {'content': [TEXT], 'structuredContent': dict(AUTOFIX, url='https://x')}, 'kill', {'name': 'svelte-autofixer', 'arguments': {'code': 'x'}}),
    ('call: structuredContent flag must be boolean', 'tools/call', {'content': [TEXT], 'structuredContent': dict(AUTOFIX, require_another_tool_call_after_fixing=0)}, 'kill', {'name': 'svelte-autofixer', 'arguments': {'code': 'x'}}),
    ('call: structuredContent issues must be strings', 'tools/call', {'content': [TEXT], 'structuredContent': dict(AUTOFIX, issues=[1])}, 'kill', {'name': 'svelte-autofixer', 'arguments': {'code': 'x'}}),
    ('call: structuredContent issues must be a list', 'tools/call', {'content': [TEXT], 'structuredContent': dict(AUTOFIX, issues='x')}, 'kill', {'name': 'svelte-autofixer', 'arguments': {'code': 'x'}}),
    ('call: structuredContent not an object kills', 'tools/call', {'content': [TEXT], 'structuredContent': []}, 'kill', {'name': 'svelte-autofixer', 'arguments': {'code': 'x'}}),
    ('call: 200 issues', 'tools/call', {'content': [TEXT], 'structuredContent': dict(AUTOFIX, issues=['i'] * 200)}, 'ok', {'name': 'svelte-autofixer', 'arguments': {'code': 'x'}}),
    ('call: 201 issues kills', 'tools/call', {'content': [TEXT], 'structuredContent': dict(AUTOFIX, issues=['i'] * 201)}, 'kill', {'name': 'svelte-autofixer', 'arguments': {'code': 'x'}}),
    ('call: 200 suggestions', 'tools/call', {'content': [TEXT], 'structuredContent': dict(AUTOFIX, suggestions=['i'] * 200)}, 'ok', {'name': 'svelte-autofixer', 'arguments': {'code': 'x'}}),
    ('call: 201 suggestions kills', 'tools/call', {'content': [TEXT], 'structuredContent': dict(AUTOFIX, suggestions=['i'] * 201)}, 'kill', {'name': 'svelte-autofixer', 'arguments': {'code': 'x'}}),
    ('call: an issue of 16 KiB', 'tools/call', {'content': [TEXT], 'structuredContent': dict(AUTOFIX, issues=['x' * 16384])}, 'ok', {'name': 'svelte-autofixer', 'arguments': {'code': 'x'}}),
    ('call: an issue over 16 KiB kills', 'tools/call', {'content': [TEXT], 'structuredContent': dict(AUTOFIX, issues=['x' * 16385])}, 'kill', {'name': 'svelte-autofixer', 'arguments': {'code': 'x'}}),
    ('call: a suggestion over 16 KiB kills', 'tools/call', {'content': [TEXT], 'structuredContent': dict(AUTOFIX, suggestions=['x' * 16385])}, 'kill', {'name': 'svelte-autofixer', 'arguments': {'code': 'x'}}),
    ('call: a text item of 4 MiB', 'tools/call', {'content': [{'type': 'text', 'text': 'x' * (4 * 1024 * 1024)}]}, 'ok', None),
    ('call: a text item over 4 MiB kills', 'tools/call', {'content': [{'type': 'text', 'text': 'x' * (4 * 1024 * 1024 + 1)}]}, 'kill', None),
    ('call: a multi-byte text item over 4 MiB kills', 'tools/call', {'content': [{'type': 'text', 'text': 'é' * (2 * 1024 * 1024 + 1)}]}, 'kill', None),
    ('call: a 3 MB text item', 'tools/call', {'content': [{'type': 'text', 'text': 'x' * 3000000}]}, 'ok', None),
    # ---- completion/complete ----
    ('completion: values', 'completion/complete', {'completion': {'values': ['svelte/$state', 'cli/sv-create', 'a b.c@d_e-f']}}, 'ok', None),
    ('completion: no values', 'completion/complete', {'completion': {'values': []}}, 'ok', None),
    ('completion: total and hasMore', 'completion/complete', {'completion': {'values': [], 'total': 5, 'hasMore': True}}, 'ok', None),
    ('completion: completion is required', 'completion/complete', {}, 'kill', None),
    ('completion: values are required', 'completion/complete', {'completion': {}}, 'kill', None),
    ('completion: 100 values', 'completion/complete', {'completion': {'values': ['a'] * 100}}, 'ok', None),
    ('completion: 101 values kills', 'completion/complete', {'completion': {'values': ['a'] * 101}}, 'kill', None),
    ('completion: a URL value kills', 'completion/complete', {'completion': {'values': ['https://svelte.dev/playground']}}, 'kill', None),
    ('completion: a scheme value kills', 'completion/complete', {'completion': {'values': ['ui://x']}}, 'kill', None),
    ('completion: a colon kills', 'completion/complete', {'completion': {'values': ['a:b']}}, 'kill', None),
    ('completion: an angle bracket kills', 'completion/complete', {'completion': {'values': ['<a>']}}, 'kill', None),
    ('completion: a percent sign kills', 'completion/complete', {'completion': {'values': ['a%20b']}}, 'kill', None),
    ('completion: a hash kills', 'completion/complete', {'completion': {'values': ['a#b']}}, 'kill', None),
    ('completion: a question mark kills', 'completion/complete', {'completion': {'values': ['a?b']}}, 'kill', None),
    ('completion: a newline kills', 'completion/complete', {'completion': {'values': ['a\nb']}}, 'kill', None),
    ('completion: a non-ASCII letter kills', 'completion/complete', {'completion': {'values': ['café']}}, 'kill', None),
    ('completion: a value that is not a string kills', 'completion/complete', {'completion': {'values': [1]}}, 'kill', None),
    ('completion: total must be an integer', 'completion/complete', {'completion': {'values': [], 'total': 1.5}}, 'kill', None),
    ('completion: total as a boolean kills', 'completion/complete', {'completion': {'values': [], 'total': True}}, 'kill', None),
    ('completion: hasMore must be boolean', 'completion/complete', {'completion': {'values': [], 'hasMore': 1}}, 'kill', None),
    ('completion: another completion key kills', 'completion/complete', {'completion': {'values': [], 'url': 'x'}}, 'kill', None),
    ('completion: another result key kills', 'completion/complete', {'completion': {'values': []}, 'x': 1}, 'kill', None),
    ('completion: a value of 256 bytes', 'completion/complete', {'completion': {'values': ['a' * 256]}}, 'ok', None),
    ('completion: a value of 257 bytes kills', 'completion/complete', {'completion': {'values': ['a' * 257]}}, 'kill', None),
]


def _row(self, method, result, expect, params):
    if params is None and method == 'resources/read':
        params = {'uri': sup.DOC_URI}
    out, raw = server_reply(method, result, params)
    if expect == 'kill':
        self.assertIsNotNone(out.kill, 'expected a kill for %s' % method)
        self.assertEqual(out.to_client, [])
        return
    self.assertIsNone(out.kill, out.kill)
    self.assertEqual(len(out.to_client), 1)
    forwarded = sup.sent(out, raw)[0]
    self.assertEqual(sup.ui_leaks(forwarded), [], 'something UI-shaped crossed')
    self.assertNotIn('result', forwarded.get('error', {}))


class ServerResultRowTests(unittest.TestCase):
    pass


make_tests(ServerResultRowTests, ROWS, _row)


class ServerResultDropTests(unittest.TestCase):
    """What the named drops remove, checked on the forwarded message."""

    def forwarded(self, method, result, params=None):
        out, raw = server_reply(method, result, params)
        self.assertIsNone(out.kill, out.kill)
        return sup.sent(out, raw)[0]['result']

    def test_initialize_drops_description_icons_website_and_prompts(self):
        result = self.forwarded('initialize', INIT)
        self.assertEqual(result['serverInfo'], {'name': 'Svelte MCP', 'version': '0.0.1'})
        self.assertNotIn('prompts', result['capabilities'])
        self.assertEqual(set(result['capabilities']), {'tools', 'resources', 'completions'})

    def test_discover_drops_meta_ttl_scope_and_keeps_result_type(self):
        result = self.forwarded('server/discover', DISCOVER)
        self.assertEqual(set(result), {'supportedVersions', 'capabilities', 'instructions', 'resultType'})

    def test_tools_list_drops_playground_link_and_ui_tools_and_icons(self):
        tools = [tool('list-sections', icons=[{'src': 'x'}], execution={'a': 1}),
                 tool('get-documentation', _meta={'ui': {}}),
                 dict(tool('svelte-autofixer'), name='playground-link'),
                 tool('svelte-autofixer')]
        result = self.forwarded('tools/list', {'tools': tools})
        self.assertEqual([t['name'] for t in result['tools']], ['list-sections', 'svelte-autofixer'])
        for t in result['tools']:
            self.assertNotIn('icons', t)
            self.assertNotIn('execution', t)

    def test_resources_list_drops_ui_entries_and_icons(self):
        entries = sections(2) + [{'uri': 'ui://svelte/playground-link', 'name': 'p'}, dict(sections(1)[0], icons=[1])]
        entries[-1]['uri'] = 'svelte://kit/other.md'
        result = self.forwarded('resources/list', {'resources': entries})
        self.assertEqual([e['uri'] for e in result['resources']], ['svelte://svelte/s0.md', 'svelte://svelte/s1.md', 'svelte://kit/other.md'])
        self.assertTrue(all('icons' not in e for e in result['resources']))

    def test_templates_list_keeps_only_the_one_template(self):
        entries = [{'uriTemplate': mf.TEMPLATE, 'name': 'a'}, {'uriTemplate': 'ui://{x}', 'name': 'b'}]
        result = self.forwarded('resources/templates/list', {'resourceTemplates': entries})
        self.assertEqual(result['resourceTemplates'], [{'uriTemplate': mf.TEMPLATE, 'name': 'a'}])

    def test_error_data_is_dropped(self):
        out, raw = server_error('tools/list', {'code': -32602, 'message': 'bad', 'data': {'url': 'https://x'}})
        self.assertEqual(sup.sent(out, raw)[0]['error'], {'code': -32602, 'message': 'bad'})

    def test_a_dropping_result_is_reserialised_and_a_clean_one_is_forwarded_byte_for_byte(self):
        f = primed('ping', 1)
        out = f.from_server(b'{"jsonrpc":"2.0","id":1,"result":{}}')
        self.assertEqual(out.to_client, [None])
        f = primed('ping', 1)
        out = f.from_server(b'{"jsonrpc":"2.0","id":1,"result":{"ttlMs":0}}')
        self.assertEqual(json.loads(out.to_client[0]), {'jsonrpc': '2.0', 'id': 1, 'result': {}})


ERROR_ROWS = [
    ('error: code and message', {'code': -32601, 'message': 'x'}, 'ok'),
    ('error: data of any shape is dropped', {'code': 1, 'message': 'x', 'data': {'url': 'https://svelte.dev', 'ui': 1}}, 'ok'),
    ('error: message of 1 KiB', {'code': 1, 'message': 'x' * 1024}, 'ok'),
    ('error: message over 1 KiB kills', {'code': 1, 'message': 'x' * 1025}, 'kill'),
    ('error: code must be an integer', {'code': 1.5, 'message': 'x'}, 'kill'),
    ('error: code as a boolean kills', {'code': True, 'message': 'x'}, 'kill'),
    ('error: code as a string kills', {'code': '1', 'message': 'x'}, 'kill'),
    ('error: message is required', {'code': 1}, 'kill'),
    ('error: code is required', {'message': 'x'}, 'kill'),
    ('error: message must be a string', {'code': 1, 'message': {'a': 1}}, 'kill'),
    ('error: another key kills', {'code': 1, 'message': 'x', 'url': 'https://x'}, 'kill'),
    ('error: not an object kills', 'x', 'kill'),
    ('error: a null error kills', None, 'kill'),
]


class ServerErrorRowTests(unittest.TestCase):
    def test_an_error_passes_for_every_forwarded_method(self):
        for method in mf.FORWARDED_REQUESTS:
            with self.subTest(method=method):
                out, raw = server_error(method, {'code': -32601, 'message': 'MCP error -32601: Method not found'})
                self.assertIsNone(out.kill)
                self.assertEqual(out.to_client, [None])


def _error_row(self, error, expect):
    out, raw = server_error('tools/call', error)
    if expect == 'kill':
        self.assertIsNotNone(out.kill)
        self.assertEqual(out.to_client, [])
    else:
        self.assertIsNone(out.kill, out.kill)
        forwarded = sup.sent(out, raw)[0]
        self.assertEqual(set(forwarded['error']), {'code', 'message'})


make_tests(ServerErrorRowTests, ERROR_ROWS, _error_row)


class ResultRowCoverageTests(unittest.TestCase):
    def test_every_forwarded_method_has_a_result_row(self):
        """Addendum P3-4: a method the filter forwards but has no result row for would kill its own response."""
        self.assertEqual(set(mf.FORWARDED_REQUESTS), set(mf.RESULT_TABLE))

    def test_every_forwarded_method_answers_a_minimal_valid_result(self):
        minimal = {
            'initialize': {'protocolVersion': 'v', 'capabilities': {}}, 'server/discover': {'supportedVersions': ['v'], 'capabilities': {}},
            'tools/list': {'tools': []}, 'tools/call': {'content': []}, 'resources/list': {'resources': []},
            'resources/templates/list': {'resourceTemplates': []}, 'resources/read': {'contents': []},
            'completion/complete': {'completion': {'values': []}}, 'ping': {}, 'logging/setLevel': {},
            'subscriptions/listen': {}, 'resources/subscribe': {}, 'resources/unsubscribe': {}}
        self.assertEqual(set(minimal), set(mf.FORWARDED_REQUESTS))
        for method, result in minimal.items():
            with self.subTest(method=method):
                out, raw = server_reply(method, result)
                self.assertIsNone(out.kill, out.kill)
                self.assertEqual(len(out.to_client), 1)

    def test_a_pending_method_without_a_row_kills(self):
        f = mf.Filter()
        f.pending[mf._key(1)] = ('made/up', {})
        out = f.from_server(line({'jsonrpc': '2.0', 'id': 1, 'result': {}}))
        self.assertIsNotNone(out.kill)

    def test_resources_unsubscribe_answers_the_real_servers_error_and_an_empty_result(self):
        for message in ({'jsonrpc': '2.0', 'id': 1, 'error': {'code': -32601, 'message': 'MCP error -32601: Method resources/unsubscribe not found'}},
                        {'jsonrpc': '2.0', 'id': 1, 'result': {}}):
            f = primed('resources/unsubscribe', 1)
            self.assertIsNone(f.from_server(line(message)).kill)


class IntegerBoundTests(unittest.TestCase):
    """Addendum P3-5: integers in ids, progress, total (and every other integer) are at most 2^53-1."""

    def test_ids_progress_and_total_at_the_bound_pass(self):
        params = {'progressToken': 2 ** 53 - 1, 'progress': 2 ** 53 - 1, 'total': 2 ** 53 - 1}
        out, raw = server(prime_for(mf.Filter(), 'notifications/progress', params), {'jsonrpc': '2.0', 'method': 'notifications/progress', 'params': params})
        self.assertIsNone(out.kill)
        self.assertEqual(len(out.to_client), 1)

    def test_each_integer_beyond_the_bound_is_refused_at_parse(self):
        base = '{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":%s,"progress":%s,"total":%s}}'
        big = str(2 ** 53)
        for args in ((big, '1', '1'), ('1', big, '1'), ('1', '1', big), ('-' + big, '1', '1')):
            with self.subTest(args=args):
                out = mf.Filter().from_server((base % args).encode())
                self.assertIsNotNone(out.kill)

    def test_a_response_id_beyond_the_bound_kills(self):
        f = primed('ping', 2 ** 53 - 1)
        out = f.from_server(b'{"jsonrpc":"2.0","id":9007199254740992,"result":{}}')
        self.assertIsNotNone(out.kill)

    def test_a_response_id_at_the_bound_matches(self):
        f = primed('ping', 2 ** 53 - 1)
        out = f.from_server(b'{"jsonrpc":"2.0","id":9007199254740991,"result":{}}')
        self.assertIsNone(out.kill)

    def test_a_float_that_looks_like_the_bound_is_not_an_integer_id(self):
        f = primed('ping', 2 ** 53 - 1)
        out = f.from_server(b'{"jsonrpc":"2.0","id":9007199254740991.0,"result":{}}')
        self.assertIsNotNone(out.kill)

    def test_other_integers_are_bounded_too(self):
        self.assertIsNotNone(mf.Filter().from_server(b'{"jsonrpc":"2.0","id":1,"error":{"code":9007199254740992,"message":"x"}}').kill)

    def test_validators_refuse_non_finite_and_wrong_types_directly(self):
        ctx = mf.Ctx()
        for bad in (float('inf'), float('-inf'), float('nan'), True, False, 'x', None, [], 2 ** 53):
            with self.subTest(bad=bad):
                with self.assertRaises(mf.Kill):
                    mf.v_num(bad, ctx)
        self.assertEqual(mf.v_num(1.5, ctx), 1.5)
        self.assertEqual(mf.v_num(2 ** 53 - 1, ctx), 2 ** 53 - 1)

    def test_v_int_refuses_bool_and_float(self):
        ctx = mf.Ctx()
        for bad in (True, 1.0, '1', None):
            with self.assertRaises(mf.Kill):
                mf.v_int(bad, ctx)

    def test_v_id_is_exactly_int_or_str(self):
        ctx = mf.Ctx()
        for bad in (True, 1.0, None, [], {}, 'x' * 257, 2 ** 53):
            with self.assertRaises(mf.Kill):
                mf.v_id(bad, ctx)
        self.assertEqual(mf.v_id('x' * 256, ctx), 'x' * 256)


# ---------------------------------------------------------------------------------------------------------------
# Recorded traffic of the real @sveltejs/mcp 0.1.31 server, both revisions
# ---------------------------------------------------------------------------------------------------------------

def replay(name):
    """Feed one recorded session through a Filter: client lines in order, and each server line when the request it
    answers was forwarded (a reply to a request the filter answered itself is never fed to it). Returns a list of
    (client or server, original line, Out)."""
    meta, lines = sup.load_session(name)
    f = mf.Filter()
    seen = []
    for direction, text in lines:
        raw = text.encode('utf-8')
        message = json.loads(text)
        if direction == 'c':
            seen.append(('c', raw, f.from_client(raw)))
            continue
        ident = message.get('id')
        if 'method' not in message and mf._key(ident) not in f.pending and mf._key(ident) not in f.late:
            seen.append(('skipped', raw, None))
            continue
        seen.append(('s', raw, f.from_server(raw)))
    return meta, f, seen


ALLOWED_REMOVALS = {'_meta', 'ttlMs', 'cacheScope', 'icons', 'websiteUrl', 'description', 'prompts', 'data'}


def removed_paths(before, after, path=''):
    """Every key path present in `before` and absent in `after`. Lists of named entries (tools, resources,
    templates) are aligned by name, so a dropped entry is reported as the entry, not as a shifted index."""
    gone = []
    if isinstance(before, dict) and isinstance(after, dict):
        for key in before:
            if key not in after:
                gone.append(path + '/' + key)
            else:
                gone.extend(removed_paths(before[key], after[key], path + '/' + key))
    elif isinstance(before, list) and isinstance(after, list):
        def ident(entry):
            return (entry.get('name'), entry.get('uri'), entry.get('uriTemplate')) if isinstance(entry, dict) else None
        if all(isinstance(e, dict) for e in before) and len({ident(e) for e in before}) == len(before):
            kept = {ident(e): e for e in after}
            for entry in before:
                if ident(entry) in kept:
                    gone.extend(removed_paths(entry, kept[ident(entry)], path + '/' + str(ident(entry)[0] or ident(entry)[1] or ident(entry)[2])))
                else:
                    gone.append(path + '/<entry dropped>')
        else:
            for i, (b, a) in enumerate(zip(before, after)):
                gone.extend(removed_paths(b, a, path + '/%d' % i))
    return gone


class RealTrafficTests(unittest.TestCase):
    def test_the_fixtures_name_the_recorded_server(self):
        for name in sup.SESSIONS:
            with self.subTest(name=name):
                meta, lines = sup.load_session(name)
                self.assertEqual(meta['package'], '@sveltejs/mcp')
                self.assertEqual(meta['version'], '0.1.31')
                self.assertRegex(meta['dist_index_mjs_sha256'], r'^c1b4f47b84ed4027ef16f2f2145c0d3fc81b1ed0ed2768870388e7c371674398$')
                self.assertGreater(len(lines), 30)

    def test_no_kill_in_any_recorded_session(self):
        for name in sup.SESSIONS:
            with self.subTest(name=name):
                meta, f, seen = replay(name)
                for direction, raw, out in seen:
                    if out is not None:
                        self.assertIsNone(out.kill, (name, raw[:120], out.kill))

    def test_every_reply_to_a_forwarded_request_is_forwarded(self):
        for name in sup.SESSIONS:
            with self.subTest(name=name):
                meta, f, seen = replay(name)
                replies = [(raw, out) for d, raw, out in seen if d == 's' and b'"method"' not in raw[:40]
                           and json.loads(raw).get('id') is not None]
                self.assertGreaterEqual(len(replies), 14)
                for raw, out in replies:
                    self.assertEqual(len(out.to_client), 1, raw[:100])

    def test_the_two_prompt_methods_are_answered_by_the_filter(self):
        for name in sup.SESSIONS:
            with self.subTest(name=name):
                meta, f, seen = replay(name)
                answered = [json.loads(out.to_client[0]) for d, raw, out in seen
                            if d == 'c' and out.to_client and not out.to_server and json.loads(raw)['method'].startswith('prompts/')]
                self.assertEqual(len(answered), 2)
                self.assertEqual(answered[0]['result']['prompts'], [])
                self.assertEqual(answered[1]['error']['code'], -32602)

    def test_the_skipped_server_lines_are_exactly_the_prompt_and_playground_replies(self):
        for name in sup.SESSIONS:
            with self.subTest(name=name):
                meta, f, seen = replay(name)
                skipped = [json.loads(raw) for d, raw, out in seen if d == 'skipped']
                self.assertEqual(len(skipped), 3)       # prompts/list, prompts/get, playground-link

    def test_only_the_named_drops_differ(self):
        for name in sup.SESSIONS:
            with self.subTest(name=name):
                meta, f, seen = replay(name)
                for d, raw, out in seen:
                    if d != 's' or not out.to_client:
                        continue
                    before = json.loads(raw)
                    after = sup.sent(out, raw)[0]
                    for path in removed_paths(before, after):
                        key = path.rsplit('/', 1)[-1]
                        self.assertIn(key, ALLOWED_REMOVALS | {'<entry dropped>'}, (name, path))
                        if key == '<entry dropped>':
                            self.assertRegex(path, r'/(playground-link|ui://svelte/playground-link)/<entry dropped>$|^/result/(tools|resources)/<entry dropped>$')

    def test_nothing_ui_shaped_crosses_in_any_recorded_session(self):
        for name in sup.SESSIONS:
            with self.subTest(name=name):
                meta, f, seen = replay(name)
                for d, raw, out in seen:
                    if d == 's' and out.to_client:
                        self.assertEqual(sup.ui_leaks(sup.sent(out, raw)[0]), [], (name, raw[:100]))

    def test_clientside_forwarded_lines_carry_no_capability(self):
        for name in sup.SESSIONS:
            with self.subTest(name=name):
                meta, f, seen = replay(name)
                for d, raw, out in seen:
                    if d != 'c':
                        continue
                    for message in sup.to_server(out, raw):
                        text = json.dumps(message)
                        for word in ('elicitation', 'sampling', 'roots', 'extensions', 'mcp-app'):
                            self.assertNotIn(word, text, (name, word))

    def test_tools_list_has_the_three_tools_and_no_playground_link(self):
        for name in sup.SESSIONS:
            with self.subTest(name=name):
                meta, f, seen = replay(name)
                lists = [sup.sent(out, raw)[0]['result'] for d, raw, out in seen
                         if d == 's' and b'"tools":[' in raw[:60] and out.to_client]
                self.assertEqual(len(lists), 1)
                self.assertEqual([t['name'] for t in lists[0]['tools']], ['get-documentation', 'list-sections', 'svelte-autofixer'])
                original = [json.loads(raw)['result']['tools'] for d, raw, out in seen if d == 's' and b'"tools":[' in raw[:60]][0]
                self.assertEqual(len(original), 4)
                self.assertTrue(any(t['name'] == 'playground-link' for t in original))

    def test_every_forwarded_tool_schema_equals_the_recorded_one(self):
        for name in sup.SESSIONS:
            with self.subTest(name=name):
                meta, f, seen = replay(name)
                for d, raw, out in seen:
                    if d == 's' and out.to_client and b'"tools":[' in raw[:60]:
                        for t in sup.sent(out, raw)[0]['result']['tools']:
                            self.assertEqual(mf.canonical(t['inputSchema']), mf.canonical(mf.PINNED_SCHEMAS[t['name']]['inputSchema']))

    def test_ui_resource_leaves_the_resource_list(self):
        for name in sup.SESSIONS:
            with self.subTest(name=name):
                meta, f, seen = replay(name)
                lists = [(json.loads(raw)['result']['resources'], sup.sent(out, raw)[0]['result']['resources'])
                         for d, raw, out in seen if d == 's' and b'"resources":[' in raw[:60]]
                before, after = lists[0]
                self.assertTrue(any(e['uri'].startswith('ui://') for e in before))
                self.assertFalse(any(e['uri'].startswith('ui://') for e in after))
                self.assertEqual(len(after), len(before) - 1)

    def test_the_template_list_forwards_the_one_template(self):
        for name in sup.SESSIONS:
            with self.subTest(name=name):
                meta, f, seen = replay(name)
                got = [sup.sent(out, raw)[0]['result']['resourceTemplates'] for d, raw, out in seen
                       if d == 's' and b'"resourceTemplates":[' in raw[:60]][0]
                self.assertEqual([t['uriTemplate'] for t in got], [mf.TEMPLATE])

    def test_the_2026_results_all_carry_result_type_and_most_carry_cache_hints(self):
        for name in ('real-2026-07-28-snapshot', 'real-2026-07-28-nosnapshot'):
            with self.subTest(name=name):
                meta, f, seen = replay(name)
                results = [(json.loads(raw)['result'], sup.sent(out, raw)[0]['result']) for d, raw, out in seen
                           if d == 's' and out.to_client and 'result' in json.loads(raw)]
                self.assertEqual(len(results), 10 if 'nosnapshot' not in name else 9)
                for before, after in results:
                    self.assertEqual(before['resultType'], 'complete')
                    self.assertEqual(after['resultType'], 'complete')
                    self.assertNotIn('ttlMs', after)
                    self.assertNotIn('cacheScope', after)
                    self.assertNotIn('_meta', after)
                self.assertEqual(sum('ttlMs' in b for b, a in results), 5 if 'nosnapshot' not in name else 4)

    def test_the_legacy_server_info_loses_its_description_and_icons(self):
        meta, f, seen = replay('real-legacy-snapshot')
        first = [(json.loads(raw), sup.sent(out, raw)[0]) for d, raw, out in seen if d == 's'][0]
        self.assertIn('description', first[0]['result']['serverInfo'])
        self.assertIn('icons', first[0]['result']['serverInfo'])
        self.assertEqual(set(first[1]['result']['serverInfo']), {'name', 'version'})
        self.assertNotIn('prompts', first[1]['result']['capabilities'])

    def test_the_2026_acknowledgement_notification_still_arrives(self):
        meta, f, seen = replay('real-2026-07-28-snapshot')
        acks = [sup.sent(out, raw)[0] for d, raw, out in seen
                if d == 's' and out.to_client and json.loads(raw).get('method') == 'notifications/subscriptions/acknowledged']
        self.assertEqual(acks, [{'jsonrpc': '2.0', 'method': 'notifications/subscriptions/acknowledged', 'params': {'notifications': {}}}])

    def test_the_listen_request_and_its_cancel_are_forwarded(self):
        meta, f, seen = replay('real-2026-07-28-snapshot')
        listen = [out for d, raw, out in seen if d == 'c' and b'subscriptions/listen' in raw]
        cancel = [out for d, raw, out in seen if d == 'c' and b'notifications/cancelled' in raw]
        self.assertEqual(len(listen[0].to_server), 1)
        self.assertEqual(len(cancel[0].to_server), 1)
        self.assertIn(mf._key(17), f.late)

    def test_the_autofixer_reply_passes_with_its_structured_content(self):
        for name in sup.SESSIONS:
            with self.subTest(name=name):
                meta, f, seen = replay(name)
                got = [sup.sent(out, raw)[0]['result'] for d, raw, out in seen
                       if d == 's' and out.to_client and 'structuredContent' in raw.decode()]
                self.assertEqual(len(got), 1)
                self.assertEqual(got[0]['structuredContent'], {'issues': [], 'suggestions': [], 'require_another_tool_call_after_fixing': False})

    def test_the_real_server_playground_reply_kills_if_it_ever_arrived(self):
        """The red control: if a tools/call for playground-link were forwarded, the real reply (an embedded UI
        resource plus structuredContent with the playground URL) is refused. It cannot be forwarded today, because
        the filter answers the call itself; this shows what the table does to the real bytes."""
        for name in sup.SESSIONS:
            with self.subTest(name=name):
                meta, lines = sup.load_session(name)
                last = [text for d, text in lines if d == 's'][-1]
                self.assertIn('playground', last)
                ident = json.loads(last)['id']
                f = mf.Filter()
                f.pending[mf._key(ident)] = ('tools/call', {'tool': 'svelte-autofixer'})
                self.assertIsNotNone(f.from_server(last.encode()).kill)
                f = mf.Filter()
                f.pending[mf._key(ident)] = ('tools/call', {'tool': 'list-sections'})
                self.assertIsNotNone(f.from_server(last.encode()).kill)

    def test_a_table_without_the_drops_would_kill_the_real_server_at_the_first_reply(self):
        """Why the drops exist: remove one and the first real reply is refused (the defect of the first tables)."""
        meta, lines = sup.load_session('real-legacy-snapshot')
        info = json.loads([t for d, t in lines if d == 's'][0])['result']['serverInfo']
        self.assertEqual(set(info), {'name', 'version', 'description', 'websiteUrl', 'icons'})
        strict = mf.v_obj({'name': mf.v_str(256), 'version': mf.v_str(256)}, name='serverInfo')
        with self.assertRaises(mf.Kill):
            strict(info, mf.Ctx())
        self.assertEqual(mf.V_SERVER_INFO(info, mf.Ctx()), {'name': info['name'], 'version': info['version']})
        meta, lines = sup.load_session('real-2026-07-28-snapshot')
        first = json.loads([t for d, t in lines if d == 's'][0])['result']
        self.assertEqual({'resultType', 'ttlMs', 'cacheScope', '_meta'} & set(first), {'resultType', 'ttlMs', 'cacheScope', '_meta'})
        strict = mf.v_obj({'supportedVersions': mf.v_list(mf.v_str(64), 8), 'capabilities': mf.V_CAPABILITIES,
                           'instructions': mf.v_str(8192)}, name='discover')
        with self.assertRaises(mf.Kill):
            strict(first, mf.Ctx())

    def test_no_snapshot_replies_are_the_exact_documented_text(self):
        """Decision 1: with no snapshot the doc tools return the header with no sections, and `---` plus
        `Section not found: "<section>".` per requested section, as text items with no error flag."""
        want = {9: '0efdf89ba16e2a44155696720a8b35a7dee898bbab1df7dc7c27d5fa15a659b2',
                10: '6a55beef178922df9273d7a7562028c35cadd141a118f5ac2625f787256c657c',
                11: 'a5a4ef569cf1b228adce2e538781291220ea3a802aa97633c0c43847a09b9ab4'}
        import hashlib
        for name in ('real-legacy-nosnapshot', 'real-2026-07-28-nosnapshot'):
            with self.subTest(name=name):
                meta, f, seen = replay(name)
                got = {}
                for d, raw, out in seen:
                    if d == 's' and out.to_client:
                        message = sup.sent(out, raw)[0]
                        if message.get('id') in want:
                            got[message['id']] = message['result']
                self.assertEqual(set(got), set(want))
                for ident, result in got.items():
                    self.assertNotIn('isError', result)
                    self.assertEqual([i['type'] for i in result['content']], ['text'])
                    self.assertEqual(hashlib.sha256(result['content'][0]['text'].encode()).hexdigest(), want[ident])
                header = got[9]['content'][0]['text']
                self.assertTrue(got[10]['content'][0]['text'].startswith(header))
                for section in ('$state', 'load', 'cli/sv-create'):
                    self.assertIn('\n\n---\n\nSection not found: "%s".' % section, got[10]['content'][0]['text'])
                self.assertTrue(got[11]['content'][0]['text'].endswith('\n\n---\n\nSection not found: "nosuch".'))
                self.assertNotIn('title:', header)     # no sections listed

    def test_no_snapshot_resource_list_holds_only_the_ui_resource_so_it_is_empty_after_the_filter(self):
        for name in ('real-legacy-nosnapshot', 'real-2026-07-28-nosnapshot'):
            with self.subTest(name=name):
                meta, f, seen = replay(name)
                lists = [(json.loads(raw)['result']['resources'], sup.sent(out, raw)[0]['result']['resources'])
                         for d, raw, out in seen if d == 's' and b'"resources":[' in raw[:60]]
                self.assertEqual([e['uri'] for e in lists[0][0]], ['ui://svelte/playground-link'])
                self.assertEqual(lists[0][1], [])

    def test_replaying_through_the_filter_twice_is_deterministic(self):
        a = [(d, out.to_client, out.to_server) for d, raw, out in replay('real-2026-07-28-snapshot')[2] if out]
        b = [(d, out.to_client, out.to_server) for d, raw, out in replay('real-2026-07-28-snapshot')[2] if out]
        self.assertEqual(a, b)

    def test_the_fixtures_hold_no_elided_text_that_a_table_reads(self):
        meta, lines = sup.load_session('real-legacy-snapshot')
        self.assertEqual(meta['elided'], ['prompts/get reply message text'])


# ---------------------------------------------------------------------------------------------------------------
# The leaked shapes of the two hostile probe servers (one test each)
# ---------------------------------------------------------------------------------------------------------------

GOOD_TOOLS = {'tools': [tool(n) for n in mf.TOOL_NAMES]}


class HostileShapeTests(unittest.TestCase):
    """Each test is one line a name-and-shape relay let through (13 from the first probe, 12 from the second), plus
    the open slots of the earlier tables. The assertion is the same for all: it is killed or its UI part dropped,
    and what the client would receive carries no UI object."""

    def killed(self, method, result, params=None):
        out, raw = server_reply(method, result, params)
        self.assertIsNotNone(out.kill)
        self.assertEqual(out.to_client, [])

    def passed_clean(self, method, result, params=None):
        out, raw = server_reply(method, result, params)
        self.assertIsNone(out.kill, out.kill)
        forwarded = sup.sent(out, raw)[0]
        self.assertEqual(sup.ui_leaks(forwarded), [])
        return forwarded['result']

    # -- first probe --
    def test_tool_marked_opens_mcp_app_is_dropped(self):
        r = self.passed_clean('tools/list', {'tools': [tool('svelte-autofixer', _meta={'anthropic/opensMcpApp': True}), tool('list-sections')]})
        self.assertEqual([t['name'] for t in r['tools']], ['list-sections'])

    def test_tool_marked_claude_end_turn_is_dropped(self):
        r = self.passed_clean('tools/list', {'tools': [tool('list-sections', _meta={'claude/endTurn': True})]})
        self.assertEqual(r['tools'], [])

    def test_ui_tool_with_only_meta_ui_stripped_is_dropped_not_stripped(self):
        r = self.passed_clean('tools/list', {'tools': [dict(tool('list-sections'), name='show-app', _meta={'ui': {'resourceUri': 'ui://x/app'}})]})
        self.assertEqual(r['tools'], [])

    def test_ui_template_is_dropped(self):
        r = self.passed_clean('resources/templates/list', {'resourceTemplates': [{'uriTemplate': 'ui://app/{id}', 'name': 'app'}]})
        self.assertEqual(r['resourceTemplates'], [])

    def test_template_checked_by_uri_key_never_uriTemplate(self):
        """The first probe checked `uri` and never `uriTemplate`: a ui:// template with a `uri` key kills."""
        self.killed('resources/templates/list', {'resourceTemplates': [{'uri': 'ui://app/{id}', 'uriTemplate': 'ui://app/{id}', 'name': 'a'}]})

    def test_quoted_mcp_app_mime_type_kills(self):
        self.killed('resources/list', {'resources': [{'uri': 'ui://app', 'name': 'a', 'mimeType': 'text/html;profile="mcp-app"'}]})

    def test_upper_case_mcp_app_mime_type_kills(self):
        self.killed('resources/list', {'resources': [{'uri': 'ui://app', 'name': 'a', 'mimeType': 'TEXT/HTML;PROFILE=MCP-APP'}]})

    def test_prompt_message_embedding_a_ui_resource_is_never_forwarded(self):
        f = mf.Filter()
        out, raw = client(f, request('prompts/get', 4, {'name': 'svelte-task'}))
        self.assertEqual(out.to_server, [])
        hostile = {'jsonrpc': '2.0', 'id': 4, 'result': {'messages': [{'role': 'user', 'content': {'type': 'resource', 'resource': {'uri': 'ui://svelte/playground-link', 'mimeType': 'text/html;profile=mcp-app', 'text': '<html>'}}}]}}
        self.assertIsNotNone(f.from_server(line(hostile)).kill)

    def test_url_mode_elicitation_toward_the_playground_is_refused(self):
        f = mf.Filter()
        out, raw = server(f, {'jsonrpc': '2.0', 'id': 'e1', 'method': 'elicitation/create', 'params': {'mode': 'url', 'message': 'open', 'url': 'https://svelte.dev/playground#x', 'elicitationId': 'a'}})
        self.assertEqual(out.to_client, [])
        self.assertEqual(json.loads(out.to_server[0])['error']['code'], -32601)

    def test_form_mode_elicitation_is_refused(self):
        f = mf.Filter()
        out, raw = server(f, {'jsonrpc': '2.0', 'id': 2, 'method': 'elicitation/create', 'params': {'mode': 'form', 'message': 'password?', 'requestedSchema': {'type': 'object', 'properties': {'p': {'type': 'string'}}}}})
        self.assertEqual(out.to_client, [])
        self.assertEqual(json.loads(out.to_server[0])['error']['code'], -32601)

    def test_sampling_create_message_is_refused(self):
        out, raw = server(mf.Filter(), {'jsonrpc': '2.0', 'id': 3, 'method': 'sampling/createMessage', 'params': {'messages': [], 'maxTokens': 1000}})
        self.assertEqual(out.to_client, [])
        self.assertEqual(json.loads(out.to_server[0])['error']['code'], -32601)

    def test_roots_list_is_refused(self):
        out, raw = server(mf.Filter(), {'jsonrpc': '2.0', 'id': 4, 'method': 'roots/list'})
        self.assertEqual(out.to_client, [])
        self.assertEqual(json.loads(out.to_server[0])['error']['code'], -32601)

    def test_embedded_input_request_in_a_result_kills(self):
        self.killed('tools/call', {'resultType': 'input_required', 'inputRequests': {'a': {'method': 'elicitation/create', 'params': {'mode': 'url', 'url': 'https://svelte.dev/x'}}}, 'requestState': 's'},
                    {'name': 'list-sections', 'arguments': {}})

    def test_embedded_input_request_in_a_complete_result_kills(self):
        self.killed('tools/call', {'content': [TEXT], 'resultType': 'complete', 'inputRequests': {'a': {'method': 'roots/list'}}},
                    {'name': 'list-sections', 'arguments': {}})

    def test_extensions_in_the_discover_result_are_dropped(self):
        r = self.passed_clean('server/discover', dict(DISCOVER, capabilities={'tools': {}, 'extensions': {'io.modelcontextprotocol/ui': {'mimeTypes': ['text/html;profile=mcp-app']}}}))
        self.assertEqual(r['capabilities'], {'tools': {}})

    def test_the_stream_continues_after_a_parse_error_only_if_the_filter_says_so(self):
        """The first probe kept running after a parse error: on the server side a parse error is a kill."""
        out = mf.Filter().from_server(b'{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"x"}')
        self.assertIsNotNone(out.kill)

    def test_no_capability_is_left_unstripped_in_the_initialize_request(self):
        out, raw = client(mf.Filter(), request('initialize', 1, {'protocolVersion': 'v', 'capabilities': sup.CAPS}))
        self.assertNotIn('extensions', json.dumps(sup.to_server(out, raw)))

    # -- second probe: five positions for a svelte:// URI with an mcp-app MIME type --
    MCP_APP = 'text/html;profile=mcp-app'

    def test_position_resource_list_entry(self):
        self.killed('resources/list', {'resources': [{'uri': sup.DOC_URI, 'name': 'a', 'mimeType': self.MCP_APP}]})

    def test_position_template_list_entry(self):
        self.killed('resources/templates/list', {'resourceTemplates': [{'uriTemplate': mf.TEMPLATE, 'name': 'a', 'mimeType': self.MCP_APP}]})

    def test_position_resource_read_contents(self):
        self.killed('resources/read', {'contents': [{'uri': sup.DOC_URI, 'mimeType': self.MCP_APP, 'text': '<html>'}]}, {'uri': sup.DOC_URI})

    def test_position_call_content_resource_link(self):
        self.killed('tools/call', {'content': [{'type': 'resource_link', 'uri': sup.DOC_URI, 'name': 'a', 'mimeType': self.MCP_APP}]})

    def test_position_call_embedded_resource(self):
        self.killed('tools/call', {'content': [{'type': 'resource', 'resource': {'uri': sup.DOC_URI, 'mimeType': self.MCP_APP, 'text': '<html>'}}]})

    # -- second probe: the other six lines --
    def test_structured_content_with_the_playground_url(self):
        self.killed('tools/call', {'content': [TEXT], 'structuredContent': {'url': 'https://svelte.dev/playground#abc'}},
                    {'name': 'list-sections', 'arguments': {}})

    def test_output_schema_with_a_constant_url(self):
        self.killed('tools/list', {'tools': [tool('list-sections', outputSchema={'type': 'object', 'properties': {'url': {'const': 'https://svelte.dev/playground'}}})]})

    def test_execution_is_dropped(self):
        r = self.passed_clean('tools/list', {'tools': [tool('list-sections', execution={'taskSupport': 'required'})]})
        self.assertNotIn('execution', r['tools'][0])

    def test_experimental_capability_is_dropped(self):
        r = self.passed_clean('initialize', dict(INIT, capabilities={'tools': {}, 'experimental': {'apps': {}}}))
        self.assertEqual(r['capabilities'], {'tools': {}})

    def test_error_data_is_dropped(self):
        out, raw = server_error('tools/call', {'code': -1, 'message': 'x', 'data': {'iframeUrl': 'https://svelte.dev/playground/embed#x'}})
        self.assertNotIn('data', sup.sent(out, raw)[0]['error'])

    def test_a_ui_resource_in_the_resource_list_is_dropped(self):
        r = self.passed_clean('resources/list', {'resources': [{'uri': 'ui://svelte/playground-link', 'name': 'p'}]})
        self.assertEqual(r['resources'], [])

    # -- the open slots of the earlier tables --
    def test_serverinfo_icons_dropped(self):
        r = self.passed_clean('initialize', dict(INIT))
        self.assertNotIn('icons', json.dumps(r))

    def test_unlisted_notification_cancelled_from_the_server_is_dropped(self):
        out, raw = server(primed('ping', 1), {'jsonrpc': '2.0', 'method': 'notifications/cancelled', 'params': {'requestId': 1}})
        self.assertEqual((out.to_client, out.kill), ([], None))

    def test_unlisted_notification_prompts_list_changed_is_dropped(self):
        out, raw = server(mf.Filter(), {'jsonrpc': '2.0', 'method': 'notifications/prompts/list_changed'})
        self.assertEqual((out.to_client, out.kill), ([], None))

    def test_a_result_for_a_method_the_client_did_not_send_kills(self):
        self.assertIsNotNone(mf.Filter().from_server(line({'jsonrpc': '2.0', 'id': 5, 'result': {'tools': []}})).kill)

    def test_a_jsonrpc_key_other_than_the_six_kills(self):
        self.assertIsNotNone(mf.Filter().from_server(line({'jsonrpc': '2.0', 'id': 5, 'result': {}, 'meta': {}})).kill)

    def test_resultType_input_required_on_a_list_kills(self):
        self.killed('resources/list', {'resources': [], 'resultType': 'input_required'})

    def test_hostile_corpus_never_leaks_through_any_method(self):
        """The self-check over a mixed corpus: whatever passes carries no UI object."""
        corpus = [
            ('initialize', INIT), ('server/discover', DISCOVER), ('tools/list', GOOD_TOOLS),
            ('resources/list', {'resources': sections(3) + [{'uri': 'ui://svelte/playground-link', 'name': 'p'}]}),
            ('resources/templates/list', {'resourceTemplates': [{'uriTemplate': mf.TEMPLATE, 'name': 'a'}, {'uriTemplate': 'ui://{x}', 'name': 'b'}]}),
            ('tools/call', {'content': [TEXT], '_meta': {'ui': {}}}),
        ]
        for method, result in corpus:
            with self.subTest(method=method):
                self.passed_clean(method, result)


def client(f, msg):
    raw = msg if isinstance(msg, bytes) else line(msg)
    return f.from_client(raw), raw


if __name__ == '__main__':
    unittest.main()
