"""Helpers for the stdio filter tests: recorded real-server traffic, request and reply builders, and the
self-check that no UI object crosses (the module's own predicates are not reused, so a bug there cannot hide)."""

import json
import pathlib
import re

from tools.dashboard import mcp_filter as mf

ROOT = pathlib.Path(__file__).resolve().parents[3]
FIXTURES = ROOT / 'tools' / 'dashboard' / 'fixtures' / 'mcp_filter'
SESSIONS = ('real-legacy-snapshot', 'real-legacy-nosnapshot', 'real-2026-07-28-snapshot', 'real-2026-07-28-nosnapshot')

# The client's own predicate stand-in (the review's AGn): a resource-like object is UI when its URI is not a svelte
# doc URI, or it carries any MIME type.
SVELTE_URI = re.compile(r'svelte://[A-Za-z0-9$@_./-]+\.md\Z')


def line(obj):
    return json.dumps(obj, separators=(',', ':'), ensure_ascii=False).encode('utf-8')


def load_session(name):
    data = json.loads((FIXTURES / (name + '.json')).read_text(encoding='utf-8'))
    return data['meta'], [(e['d'], e['l']) for e in data['lines']]


def sent(out, original):
    """The messages an Out sends to the client, with None (forward byte for byte) resolved to the original line."""
    return [json.loads(original if item is None else item) for item in out.to_client]


def to_server(out, original):
    return [json.loads(original if item is None else item) for item in out.to_server]


def walk(node):
    stack = [node]
    while stack:
        item = stack.pop()
        yield item
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def ui_leaks(message):
    """Every UI-shaped thing in a forwarded server message (an empty list when clean): any `_meta`, `icons`,
    `websiteUrl`, `ttlMs`, `cacheScope`, `execution`; an object with `uri` or `uriTemplate` that fails the doc URI
    shape or carries a MIME type; a content item that is not text; a `structuredContent` outside the autofixer
    shape; an `inputSchema` or `outputSchema` that is not the recorded one."""
    found = []
    for item in walk(message):
        if not isinstance(item, dict):
            continue
        for key in ('_meta', 'icons', 'websiteUrl', 'ttlMs', 'cacheScope', 'execution'):
            if key in item:
                found.append(key)
        if 'uri' in item and (not isinstance(item['uri'], str) or not SVELTE_URI.match(item['uri'])) \
                and 'method' not in item:
            found.append('uri ' + str(item['uri'])[:40])
        if 'uriTemplate' in item and item['uriTemplate'] != mf.TEMPLATE:
            found.append('uriTemplate')
        if 'mimeType' in item and ('uri' in item or 'uriTemplate' in item):
            found.append('mimeType')
        if item.get('type') in ('resource', 'resource_link', 'image', 'audio'):
            found.append('content type ' + item['type'])
    result = message.get('result')
    if isinstance(result, dict):
        for tool in result.get('tools', []) if isinstance(result.get('tools'), list) else []:
            pinned = mf.PINNED_SCHEMAS.get(tool.get('name'))
            if pinned is None:
                found.append('tool ' + str(tool.get('name')))
                continue
            if mf.canonical(tool.get('inputSchema')) != mf.canonical(pinned['inputSchema']):
                found.append('inputSchema ' + tool['name'])
            if 'outputSchema' in tool and mf.canonical(tool['outputSchema']) != mf.canonical(pinned.get('outputSchema')):
                found.append('outputSchema ' + tool['name'])
        for item in result.get('content', []) if isinstance(result.get('content'), list) else []:
            if item.get('type') != 'text':
                found.append('content item')
        if 'structuredContent' in result and set(result['structuredContent']) != {
                'issues', 'suggestions', 'require_another_tool_call_after_fixing'}:
            found.append('structuredContent')
    return found


# A valid request per forwarded method (what a real client sends), with the per-request `_meta` of 2026-07-28 off.
CAPS = {'extensions': {'io.modelcontextprotocol/ui': {'mimeTypes': ['text/html;profile=mcp-app']}},
        'elicitation': {'form': {}, 'url': {}}, 'sampling': {}, 'roots': {'listChanged': True}}
DOC_URI = 'svelte://svelte/$state.md'
PARAMS = {
    'initialize': {'protocolVersion': '2025-11-25', 'capabilities': {}, 'clientInfo': {'name': 'c', 'version': '1'}},
    'server/discover': {},
    'ping': {},
    'tools/list': {},
    'resources/list': {},
    'resources/templates/list': {},
    'tools/call': {'name': 'list-sections', 'arguments': {}},
    'resources/read': {'uri': DOC_URI},
    'resources/subscribe': {'uri': DOC_URI},
    'resources/unsubscribe': {'uri': DOC_URI},
    'completion/complete': {'ref': {'type': 'ref/resource', 'uri': mf.TEMPLATE},
                            'argument': {'name': 'slug', 'value': 'sv'}},
    'logging/setLevel': {'level': 'info'},
    'subscriptions/listen': {'notifications': {'toolsListChanged': True}},
}


def request(method, ident=1, params=None, **extra):
    msg = {'jsonrpc': '2.0', 'id': ident, 'method': method}
    p = PARAMS.get(method, {}) if params is None else params
    if p or params is not None:
        msg['params'] = p
    msg.update(extra)
    return msg


def primed(method='tools/list', ident=1, params=None):
    """A Filter with one forwarded client request outstanding."""
    f = mf.Filter()
    raw = line(request(method, ident, params))
    out = f.from_client(raw)
    assert out.to_server and not out.to_client, (method, out.to_client)
    return f


def server_reply(method, result, params=None, ident=1):
    """Feed one server result for a forwarded request of `method`; returns (Out, original line)."""
    f = primed(method, ident, params)
    raw = line({'jsonrpc': '2.0', 'id': ident, 'result': result})
    return f.from_server(raw), raw


def server_error(method, error, ident=1):
    f = primed(method, ident)
    raw = line({'jsonrpc': '2.0', 'id': ident, 'error': error})
    return f.from_server(raw), raw


def server_line(msg, f=None):
    f = f or mf.Filter()
    raw = line(msg)
    return f.from_server(raw), raw


def tool(which, **extra):
    t = {'name': which, 'inputSchema': json.loads(mf.canonical(mf.PINNED_SCHEMAS[which]['inputSchema']))}
    if 'outputSchema' in mf.PINNED_SCHEMAS[which]:
        t['outputSchema'] = json.loads(mf.canonical(mf.PINNED_SCHEMAS[which]['outputSchema']))
    t.update(extra)
    return t


def kill_reason(out):
    return out.kill
