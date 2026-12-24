"""The stdio filter of decision 2b (Appendix C.6): a closed allowlist between the harness and the MCP server.

`box.py mcp` keeps Podman as a child and calls `relay()` with the harness's stdin and stdout and the child's
stdout and stdin. Everything below is standard library only.

The filter is a closed allowlist, not a list of known UI shapes. Per method it names a closed set of keys, a type
and a cap for every value; anything the tables do not name kills the child, except the explicit drop rules, and
nothing is repaired or dropped by inference. The tables were written as code and run against the recorded traffic of
the real @sveltejs/mcp 0.1.31 server in both protocol revisions (tools/dashboard/fixtures/mcp_filter/) and against
hostile probe lines (tools/dashboard/tests/test_mcp_filter.py).

Pure parts (no I/O, unit-tested one by one): `parse_line`, `uri_ok`, `Filter`. I/O: `read_line`, `relay`.
"""
import json
import math
import os
import re
import sys
import threading
import time
from collections import OrderedDict, deque

# ---- constants (one place; the caps are sized from the measured replies of 0.1.31, see the module docstring) ----

MAX_LINE = 16 * 1024 * 1024            # one cap for both directions; the 3 MB round trip passes
MAX_SAFE_INT = 2 ** 53 - 1             # the client is JavaScript: integers beyond this change value when parsed
MAX_DEPTH = 100
MAX_PENDING = 1024                     # forwarded client requests that have not been answered
MAX_LATE = 4096                        # ids of cancelled requests whose late response is dropped, not killed
WRITER_JOIN_TIMEOUT = 5.0                # relay() waits this long in all for the writers to drain after a clean end
MAX_QUEUED_BYTES = 96 * 1024 * 1024    # per output queue; over it the relay fails closed instead of blocking
WRITER_FAILED = 'a writer failed'      # the constant a writer records first when it fails, before it tries to format why
ERR_INT_BEYOND = 'integer beyond 2^53-1'

# The method names the filter's tables are keyed by (each is used in more than one table or rule).
M_DISCOVER = 'server/discover'
M_TOOLS_LIST = 'tools/list'
M_TOOLS_CALL = 'tools/call'
M_RESOURCES_READ = 'resources/read'
M_SUBSCRIBE = 'resources/subscribe'
M_UNSUBSCRIBE = 'resources/unsubscribe'
M_COMPLETE = 'completion/complete'
M_LISTEN = 'subscriptions/listen'

CAP_ID = 256
CAP_METHOD = 128
CAP_NAME = 256
CAP_TITLE = 8192
CAP_DESC = 8192
CAP_INSTRUCTIONS = 8192
CAP_TEXT = 4 * 1024 * 1024             # a tools/call text item (the all-sections reply is 1,304,944 bytes)
CAP_READ_TEXT = 1024 * 1024            # a resources/read item (the largest page is 69,663 bytes)
CAP_ERROR = 1024
CAP_LOG_DATA = 4096
CAP_LOG_LOGGER = 128
CAP_PROGRESS_MESSAGE = 1024
CAP_VERSION = 64
MAX_TOOLS = 16
MAX_RESOURCES = 2000
MAX_CONTENT_ITEMS = 64
MAX_READ_CONTENTS = 16
MAX_COMPLETION_VALUES = 100
MAX_STRUCT_LIST = 200
CAP_STRUCT_ENTRY = 16 * 1024
MAX_SUPPORTED_VERSIONS = 8
MAX_LISTEN_URIS = 64

EXIT_OK = 0
EXIT_KILL = 3          # the allowlist refused a message from the server (or a framing rule failed): the child is killed
EXIT_ERROR = 4         # a relay thread crashed or an output could not be written: the child is killed
EXIT_SERVER_EOF = 5    # the server closed its stdout while the client was still connected

SYSLOG_LEVELS = frozenset({'debug', 'info', 'notice', 'warning', 'error', 'critical', 'alert', 'emergency'})
TOOL_NAMES = ('list-sections', 'get-documentation', 'svelte-autofixer')
TEMPLATE = 'svelte://{/slug*}.md'
URI_RE = re.compile(r'svelte://[A-Za-z0-9$@_./-]+\.md')
URI_CAP = 256
COMPLETION_RE = re.compile(r'[A-Za-z0-9$@_./ -]*')
UI_META_KEYS = ('ui', 'ui/resourceUri', 'anthropic/opensMcpApp')

# Client capability keys that may reach the server. Empty: the strip is an allowlist (addendum P3-7), so
# `extensions` (the UI extension), `elicitation`, `sampling`, `roots` and anything a newer client adds are removed.
CLIENT_CAPABILITY_ALLOW = frozenset()
META_CAPS = 'io.modelcontextprotocol/clientCapabilities'
META_PROTOCOL = 'io.modelcontextprotocol/protocolVersion'
META_CLIENT_INFO = 'io.modelcontextprotocol/clientInfo'
META_LOG_LEVEL = 'io.modelcontextprotocol/logLevel'
SUBSCRIPTION_ID_META = 'io.modelcontextprotocol/subscriptionId'

# `_meta` is removed from every object except the keys listed here (name -> validator); recorded at Gate 2, with a
# reason, after the real client shows it needs one. Initially empty.
META_KEEP = {}

# The tool schemas recorded from 0.1.31 (tools/list, both revisions equal). A tool's `inputSchema` (and the
# autofixer's `outputSchema`) must equal these as canonical JSON, so no UI marker, URL or example can hide in one.
_PINNED_JSON = r'''{"get-documentation":{"inputSchema":{"$schema":"http://json-schema.org/draft-07/schema#","properties":{"section":{"anyOf":[{"type":"string"},{"items":{"type":"string"},"type":"array"}],"description":"The section name(s) to retrieve. Can search by title (e.g., \"$state\", \"load functions\") or file path (e.g., \"cli/overview\"). Supports single string and array of strings"}},"required":["section"],"type":"object"}},"list-sections":{"inputSchema":{"properties":{},"type":"object"}},"svelte-autofixer":{"inputSchema":{"$schema":"http://json-schema.org/draft-07/schema#","properties":{"async":{"description":"If true the code is an async component/module and might use await in the markup or top-level awaits in the script tag. If possible check the svelte.config.js/svelte.config.ts to check if the option is enabled otherwise asks the user if they prefer using it or not. You can only use this option if the version is 5.","type":"boolean"},"code":{"description":"The code to be processed by the autofixer. It can also be a path to a file containing the code. If the file doesn't exists the string will be treated as the code","type":"string"},"desired_svelte_version":{"anyOf":[{"type":"string"},{"type":"number"}],"description":"The desired svelte version as a full semver string (e.g. \"5.16.0\", the major MUST be 4 or 5)...you MUST read this from the package.json of the user project (or from the installed node_modules/svelte/package.json) since some suggestions are only enabled for newer versions. If you can't find it use some hint from the wording (if the user asks for runes it wants version 5) and pass only the major. Default to 5 in case of doubt."},"filename":{"description":"The filename of the component if available, it MUST be only the Component name with .svelte or .svelte.ts extension and not the entire path.","type":"string"}},"required":["code","desired_svelte_version"],"type":"object"},"outputSchema":{"$schema":"http://json-schema.org/draft-07/schema#","properties":{"issues":{"items":{"type":"string"},"type":"array"},"require_another_tool_call_after_fixing":{"type":"boolean"},"suggestions":{"items":{"type":"string"},"type":"array"}},"required":["issues","suggestions","require_another_tool_call_after_fixing"],"type":"object"}}}'''
PINNED_SCHEMAS = json.loads(_PINNED_JSON)


class Kill(Exception):
    """A message the allowlist refuses: the caller kills the child (server side) or answers an error (client side)."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class ParseFail(Exception):
    """`parsed` is set only when json.loads succeeded and a later strict step (re-encoding, depth) failed: the
    line is then a JSON object whose id may be known. It is never set for a line json.loads itself refused."""

    def __init__(self, reason, batch=False, parsed=None):
        super().__init__(reason)
        self.reason = reason
        self.batch = batch
        self.parsed = parsed


# ---- strict, bounded parsing (framing and parsing, in the order of C.6) ----

def _bad_constant(name):
    raise ValueError('non-finite constant ' + name)


def _parse_float(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError('non-finite number')
    return value


def _parse_int(text):
    if len(text) > 17:
        raise ValueError(ERR_INT_BEYOND)
    value = int(text)
    if abs(value) > MAX_SAFE_INT:
        raise ValueError(ERR_INT_BEYOND)
    return value


class _TooBig:
    """Stands in for an integer beyond 2^53-1 in a client line (never an `int`, so it can never be taken for an id)."""


def _parse_int_noted(overflow):
    """Client lines: the bound is applied after the parse, so a request whose id is fine and whose params hold a
    larger integer (JSON.stringify prints 2**53 as such an integer) is answered with its own id. The hook records
    the overflow and returns a marker; it never calls int() on a long digit string."""
    def parse(text):
        if len(text) > 17 or abs(int(text)) > MAX_SAFE_INT:
            overflow.append(True)
            return _TooBig()
        return int(text)
    return parse


def _pairs(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError('duplicate key')
    return out


def _check_strings(root):
    """Every string, keys included, must encode strictly to UTF-8 (a lone surrogate escape parses and then fails
    to encode); depth is bounded. Iterative, so a deep value cannot exhaust the interpreter stack."""
    stack = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > MAX_DEPTH:
            raise ValueError('nesting too deep')
        _check_node_strings(node, depth, stack)


def _check_node_strings(node, depth, stack):
    """Encode the strings a node holds strictly and push its children (with their depth) on `stack`."""
    kind = type(node)
    if kind is str:
        if not node.isascii():
            node.encode('utf-8')
    elif kind is dict:
        for key, value in node.items():
            if not key.isascii():
                key.encode('utf-8')
            stack.append((value, depth + 1))
    elif kind is list:
        for value in node:
            stack.append((value, depth + 1))


def parse_line(raw, client=False):
    """One line of bytes -> one JSON object (dict), or ParseFail.

    Order, the same for both directions: (1) strict UTF-8 decode (never json.loads on bytes: it detects UTF-16,
    UTF-32 and a BOM); (2) refuse a leading BOM; (3) json.loads on the string with NaN/Infinity/-Infinity, non-finite
    numbers, integers beyond 2^53-1 and duplicate keys rejected and RecursionError caught; (4) every string and key
    encodes strictly to UTF-8. A batch (array) or any non-object is refused. With `client=True` an integer beyond 2^53-1
    is refused after the parse (ParseFail with `parsed` set) instead of inside json.loads; every server line keeps the
    hard refusal."""
    if type(raw) is not bytes:
        raise ParseFail('not bytes')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        raise ParseFail('invalid UTF-8') from None
    if text.startswith('\ufeff'):
        raise ParseFail('byte order mark')
    try:
        overflow = []
        value = json.loads(text, parse_constant=_bad_constant, parse_float=_parse_float,
                           parse_int=_parse_int_noted(overflow) if client else _parse_int, object_pairs_hook=_pairs)
    except RecursionError:
        raise ParseFail('nesting too deep') from None
    except ValueError as exc:
        raise ParseFail('JSON: ' + str(exc)[:80]) from None
    if type(value) is list:
        raise ParseFail('batch', batch=True)
    if type(value) is not dict:
        raise ParseFail('not an object')
    try:
        _check_strings(value)
    except ValueError as exc:                  # UnicodeEncodeError is a ValueError
        raise ParseFail('string or depth: ' + str(exc)[:60], parsed=value) from None
    if client and overflow:
        raise ParseFail(ERR_INT_BEYOND, parsed=value)
    return value


def dump(obj):
    """Compact JSON, strict UTF-8, no NaN; the only serialiser (a filtered message is re-serialised, never patched)."""
    return json.dumps(obj, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode('utf-8')


def canonical(obj):
    """Canonical JSON text: sorted keys, compact; `true` and `1` stay different (unlike Python equality)."""
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)


# ---- the URI predicate: one function, both directions ----

def uri_ok(uri):
    """`svelte://[A-Za-z0-9$@_./-]+\\.md`, a full match (a trailing newline fails), at most 256 bytes."""
    return type(uri) is str and len(uri) <= URI_CAP and URI_RE.fullmatch(uri) is not None


def ui_meta(meta):
    """True when a tool's `_meta` carries a UI key (`ui`, `ui/resourceUri`, `anthropic/opensMcpApp`, `claude/*`)."""
    if type(meta) is not dict:
        return False
    return any(k in UI_META_KEYS or k.startswith('claude/') for k in meta)


# ---- the closed tables: validators `(value, ctx) -> normalised value`, raising Kill ----

class Ctx:
    """Per-message state for the validators: whether anything was dropped (so unchanged messages are forwarded byte
    for byte) and what the pending request said (the URI asked for, the tool called)."""

    def __init__(self, info=None, meta_keep=None):
        self.changed = False
        self.info = info or {}
        self.meta_keep = META_KEEP if meta_keep is None else meta_keep


def fits(text, cap):
    n = len(text)
    if n > cap:
        return False
    return n * 4 <= cap or len(text.encode('utf-8')) <= cap


def v_str(cap, pattern=None):
    def check(x, c):
        if type(x) is not str:
            raise Kill('expected a string')
        if not fits(x, cap):
            raise Kill('string over %d bytes' % cap)
        if pattern is not None and pattern.fullmatch(x) is None:
            raise Kill('string outside its character set')
        return x
    return check


def v_int(x, c):
    if type(x) is not int or abs(x) > MAX_SAFE_INT:
        raise Kill('expected an integer (exact type, at most 2^53-1)')
    return x


def v_num(x, c):
    if type(x) is int:
        return v_int(x, c)
    if type(x) is not float or not math.isfinite(x):
        raise Kill('expected a finite number')
    return x


def v_bool(x, c):
    if type(x) is not bool:
        raise Kill('expected a boolean')
    return x


def v_const(value):
    def check(x, c):
        if type(x) is not type(value) or x != value:
            raise Kill('expected %r' % (value,))
        return x
    return check


def v_enum(values):
    def check(x, c):
        if type(x) is not str or x not in values:
            raise Kill('value not in its closed list')
        return x
    return check


def v_list(item, cap):
    def check(x, c):
        if type(x) is not list:
            raise Kill('expected a list')
        if len(x) > cap:
            raise Kill('list over %d entries' % cap)
        out = []
        for i, element in enumerate(x):
            try:
                out.append(item(element, c))
            except Kill as exc:
                raise Kill('[%d]: %s' % (i, exc.reason)) from None
        return out
    return check


def v_id(x, c):
    """A JSON-RPC id or progress token: exactly `int` or `str`, never isinstance (bool is a subclass of int)."""
    if type(x) is int:
        return v_int(x, c)
    if type(x) is str and fits(x, CAP_ID):
        return x
    raise Kill('id must be an integer or a string of at most %d bytes' % CAP_ID)


def v_uri(x, c):
    if not uri_ok(x):
        raise Kill('URI does not pass the one predicate')
    return x


def v_meta(value, c):
    """`_meta` is removed from every object except a closed key list (initially empty)."""
    if type(value) is not dict:
        raise Kill('_meta is not an object')
    kept = {}
    for key, item in value.items():
        validator = c.meta_keep.get(key)
        if validator is None:
            c.changed = True
        else:
            kept[key] = validator(item, c)
    if not kept:
        c.changed = True
    return kept


def v_obj(keys, required=(), drop=(), name='object'):
    """A closed set of keys, each with its validator. `drop` keys are removed (an explicit drop rule); `_meta` is
    handled by v_meta; any other key kills."""
    drop = frozenset(drop)
    required = tuple(required)

    def check(x, c):
        return _check_closed_object(x, c, (keys, required, drop, name))
    return check


def _check_closed_object(x, c, shape):
    """The check of v_obj: `shape` is (keys, required, drop, name)."""
    keys, required, drop, name = shape
    if type(x) is not dict:
        raise Kill('%s: expected an object' % name)
    out = {}
    extra = []
    for key, value in x.items():
        if key == '_meta':
            kept = v_meta(value, c)
            if kept:
                out['_meta'] = kept
        elif key in drop:
            c.changed = True
        elif key in keys:
            out[key] = _check_member(keys[key], (name, key), value, c)
        else:
            extra.append(key)
    if extra:
        raise Kill('%s: keys %s' % (name, sorted(extra)))
    _require_keys(out, required, name)
    return out


def _check_member(validator, where, value, c):
    """One member of a closed object through its validator; a refusal names the object and the key (`where` is (name, key))."""
    try:
        return validator(value, c)
    except Kill as exc:
        raise Kill('%s.%s: %s' % (where[0], where[1], exc.reason)) from None


def _require_keys(out, required, name):
    """Every required key is in the checked object."""
    for key in required:
        if key not in out:
            raise Kill('%s: missing %s' % (name, key))


def _pending_info(method, params):
    """What the filter remembers of a forwarded request to judge its answer: the uri, the tool, the listen filter, the progress token."""
    info = {}
    if method in (M_RESOURCES_READ, M_SUBSCRIBE, M_UNSUBSCRIBE):
        info['uri'] = params['uri']
    if method == M_TOOLS_CALL:
        info['tool'] = params['name']
    if method == M_LISTEN:
        info['listen'] = params.get('notifications', {})
        info['acked'] = False
    token = params.get('_meta', {}).get('progressToken', _NO_ID)
    if token is not _NO_ID:
        info['token'] = token
    return info


def v_pinned(tool, field):
    def check(x, c):
        if canonical(x) != canonical(PINNED_SCHEMAS[tool][field]):
            raise Kill('%s differs from the recorded schema of %s' % (field, tool))
        return x
    return check


# `resultType` is allowed on every result and must be `complete`; `ttlMs` and `cacheScope` are dropped (decision 2c).
RESULT_DROP = ('ttlMs', 'cacheScope')
RESULT_BASE = {'resultType': v_const('complete')}


def v_result(keys, required=(), drop=(), name='result'):
    return v_obj(dict(RESULT_BASE, **keys), required=required, drop=tuple(drop) + RESULT_DROP, name=name)


V_CAPABILITIES = v_obj({
    'tools': v_obj({'listChanged': v_bool}, name='capabilities.tools'),
    'resources': v_obj({'subscribe': v_bool, 'listChanged': v_bool}, name='capabilities.resources'),
    'completions': v_obj({}, name='capabilities.completions'),
    'logging': v_obj({}, name='capabilities.logging'),
}, drop=('prompts', 'experimental', 'extensions', 'tasks'), name='capabilities')

V_SERVER_INFO = v_obj({'name': v_str(CAP_NAME), 'version': v_str(CAP_NAME), 'title': v_str(CAP_NAME)},
                      required=('name', 'version'), drop=('description', 'icons', 'websiteUrl'), name='serverInfo')

V_ANNOTATIONS_TOOL = v_obj({
    'title': v_str(CAP_NAME), 'readOnlyHint': v_bool, 'destructiveHint': v_bool, 'idempotentHint': v_bool,
    'openWorldHint': v_bool}, name='annotations')

V_ANNOTATIONS_RESOURCE = v_obj({
    'audience': v_list(v_enum(frozenset({'user', 'assistant'})), 2), 'priority': v_num,
    'lastModified': v_str(64)}, name='annotations')


def _result_initialize(x, c):
    return v_result({'protocolVersion': v_str(CAP_VERSION), 'capabilities': V_CAPABILITIES,
                     'serverInfo': V_SERVER_INFO, 'instructions': v_str(CAP_INSTRUCTIONS)},
                    required=('protocolVersion', 'capabilities'), name='initialize')(x, c)


_result_discover = v_result({'supportedVersions': v_list(v_str(CAP_VERSION), MAX_SUPPORTED_VERSIONS),
                             'capabilities': V_CAPABILITIES, 'serverInfo': V_SERVER_INFO,
                             'instructions': v_str(CAP_INSTRUCTIONS)},
                            required=('supportedVersions', 'capabilities'), name=M_DISCOVER)

_result_empty = v_result({}, name='result')


def _tool_validator(name):
    keys = {'name': v_str(CAP_NAME), 'title': v_str(CAP_TITLE), 'description': v_str(CAP_DESC),
            'inputSchema': v_pinned(name, 'inputSchema'), 'annotations': V_ANNOTATIONS_TOOL}
    if 'outputSchema' in PINNED_SCHEMAS[name]:
        keys['outputSchema'] = v_pinned(name, 'outputSchema')
    return v_obj(keys, required=('name', 'inputSchema'), drop=('icons', 'execution'), name='tool ' + name)


TOOL_VALIDATORS = {name: _tool_validator(name) for name in TOOL_NAMES}


def _result_tools_list(x, c):
    """At most 16 tools, names unique; `playground-link` and any tool that carried a UI `_meta` key are dropped;
    any other name kills (a new tool arrives only through a reviewed tools/dashboard change)."""
    x = v_result({'tools': lambda tools, cc: tools}, required=('tools',), name=M_TOOLS_LIST)(x, c)
    tools = x['tools']
    if type(tools) is not list:
        raise Kill('tools/list: tools is not a list')
    if len(tools) > MAX_TOOLS:
        raise Kill('tools/list: over %d tools' % MAX_TOOLS)
    seen = set()
    kept = []
    for i, tool in enumerate(tools):
        if type(tool) is not dict or type(tool.get('name')) is not str:
            raise Kill('tools/list: tools[%d] has no string name' % i)
        name = tool['name']
        if name in seen:
            raise Kill('tools/list: duplicate tool name')
        seen.add(name)
        if name == 'playground-link' or ui_meta(tool.get('_meta')):
            c.changed = True
            continue
        if name not in TOOL_VALIDATORS:
            raise Kill('tools/list: unknown tool %r' % name[:40])
        try:
            kept.append(TOOL_VALIDATORS[name](tool, c))
        except Kill as exc:
            raise Kill('tools/list: tools[%d]: %s' % (i, exc.reason)) from None
    x['tools'] = kept
    return x


def _entry_validator(uri_key, extra_keys, label):
    keys = {uri_key: v_str(CAP_DESC),
            'name': v_str(CAP_NAME), 'title': v_str(CAP_TITLE), 'description': v_str(CAP_DESC),
            'annotations': V_ANNOTATIONS_RESOURCE}
    keys.update(extra_keys)
    # `mimeType` is deliberately not a key: 0.1.31 sets none, so any MIME type (text/html, any case, with or
    # without parameters, an mcp-app profile) kills in every case, before the URI decides whether the entry drops.
    return v_obj(keys, required=(uri_key, 'name'), drop=('icons',), name=label)


V_RESOURCE_ENTRY = _entry_validator('uri', {'size': v_int}, 'resource')
V_TEMPLATE_ENTRY = _entry_validator('uriTemplate', {}, 'resourceTemplate')


def _list_result(field, entry, keep):
    def check(x, c):
        x = v_result({field: lambda v, cc: v}, required=(field,), name=field)(x, c)
        entries = x[field]
        if type(entries) is not list:
            raise Kill('%s: not a list' % field)
        if len(entries) > MAX_RESOURCES:
            raise Kill('%s: over %d entries' % (field, MAX_RESOURCES))
        out = []
        for i, item in enumerate(entries):
            try:
                norm = entry(item, c)
            except Kill as exc:
                raise Kill('%s[%d]: %s' % (field, i, exc.reason)) from None
            if keep(norm):
                out.append(norm)
            else:
                c.changed = True
        x[field] = out
        return x
    return check


_result_resources_list = _list_result('resources', V_RESOURCE_ENTRY, lambda e: uri_ok(e['uri']))
_result_templates_list = _list_result('resourceTemplates', V_TEMPLATE_ENTRY, lambda e: e['uriTemplate'] == TEMPLATE)


def _result_resources_read(x, c):
    """`contents` of `{uri, text}` only: no `type`, no `blob`, no MIME type; every `uri` passes the predicate and
    equals the URI the client asked for."""
    asked = c.info.get('uri')

    def content(item, cc):
        item = v_obj({'uri': v_uri, 'text': v_str(CAP_READ_TEXT)}, required=('uri', 'text'), name='contents')(item, cc)
        if item['uri'] != asked:
            raise Kill('contents: uri is not the URI that was asked for')
        return item
    return v_result({'contents': v_list(content, MAX_READ_CONTENTS)}, required=('contents',),
                    name=M_RESOURCES_READ)(x, c)


def _result_tools_call(x, c):
    tool = c.info.get('tool')
    structured = {
        'issues': v_list(v_str(CAP_STRUCT_ENTRY), MAX_STRUCT_LIST),
        'suggestions': v_list(v_str(CAP_STRUCT_ENTRY), MAX_STRUCT_LIST),
        'require_another_tool_call_after_fixing': v_bool}
    keys = {'content': v_list(v_obj({'type': v_const('text'), 'text': v_str(CAP_TEXT)}, required=('type', 'text'),
                                    name='content'), MAX_CONTENT_ITEMS),
            'isError': v_bool}
    if tool == 'svelte-autofixer':
        keys['structuredContent'] = v_obj(structured, required=tuple(structured), name='structuredContent')
    return v_result(keys, name=M_TOOLS_CALL)(x, c)


def _result_completion(x, c):
    return v_result({'completion': v_obj({
        'values': v_list(v_str(256, COMPLETION_RE), MAX_COMPLETION_VALUES), 'total': v_int, 'hasMore': v_bool},
        required=('values',), name='completion')}, required=('completion',), name=M_COMPLETE)(x, c)


# result validators by the method of the pending client request
RESULT_TABLE = {
    'initialize': _result_initialize,
    M_DISCOVER: _result_discover,
    M_TOOLS_LIST: _result_tools_list,
    M_TOOLS_CALL: _result_tools_call,
    'resources/list': _result_resources_list,
    'resources/templates/list': _result_templates_list,
    M_RESOURCES_READ: _result_resources_read,
    M_COMPLETE: _result_completion,
    'ping': _result_empty,
    'logging/setLevel': _result_empty,
    M_LISTEN: _result_empty,
    M_SUBSCRIBE: _result_empty,
    M_UNSUBSCRIBE: _result_empty,
}

V_ERROR = v_obj({'code': v_int, 'message': v_str(CAP_ERROR)}, required=('code', 'message'), drop=('data',),
                name='error')

# notifications that may reach the client, each with its closed shape (no params: `params` absent or only `_meta`)
V_NOTE_NONE = v_obj({}, name='params')
NOTIFICATION_TABLE = {
    'notifications/message': v_obj({'level': v_enum(SYSLOG_LEVELS), 'logger': v_str(CAP_LOG_LOGGER),
                                    'data': v_str(CAP_LOG_DATA)}, required=('level', 'data'), name='message'),
    'notifications/progress': v_obj({'progressToken': v_id, 'progress': v_num, 'total': v_num,
                                     'message': v_str(CAP_PROGRESS_MESSAGE)},
                                    required=('progressToken', 'progress'), name='progress'),
    'notifications/resources/updated': v_obj({'uri': v_str(CAP_DESC)},
                                             required=('uri',), name='updated'),
    'notifications/tools/list_changed': V_NOTE_NONE,
    'notifications/resources/list_changed': V_NOTE_NONE,
    # The 2026-07-28 revision answers `subscriptions/listen` with this notification (the addendum's Gate 2 item says
    # it must still work through the filter). Closed shape: the notification types the server enabled.
    'notifications/subscriptions/acknowledged': v_obj({'notifications': v_obj({
        'toolsListChanged': v_bool, 'resourcesListChanged': v_bool,
        'resourceSubscriptions': v_list(v_uri, MAX_LISTEN_URIS)}, name='notifications')},
        required=('notifications',), name='acknowledged'),
}


# ---- client to server: a closed table, in both revisions ----

def _any_object(x, c):
    if type(x) is not dict:
        raise Kill('expected an object')
    return x


def _client_caps(x, c):
    """The capability strip as an allowlist: only CLIENT_CAPABILITY_ALLOW keys cross (none today)."""
    if type(x) is not dict:
        raise Kill('capabilities is not an object')
    out = {}
    for key, value in x.items():
        if key in CLIENT_CAPABILITY_ALLOW:
            out[key] = value
        else:
            c.changed = True
    return out


def _c_obj(keys, required=(), name='params'):
    """Client parameters: the named keys only; a key not named is dropped (the client's own surplus is not an attack
    on the filter, but the server learns nothing the table does not name); a wrong type is an invalid-params error."""
    required = tuple(required)

    def check(x, c):
        if type(x) is not dict:
            raise Kill('%s: expected an object' % name)
        out = {}
        for key, value in x.items():
            if key == '_meta':
                out[key] = _client_meta(value, c)
            elif key in keys:
                out[key] = _check_member(keys[key], (name, key), value, c)
            else:
                c.changed = True
        _require_keys(out, required, name)
        return out
    return check


def _client_info(x, c):
    return _c_obj({'name': v_str(CAP_NAME), 'version': v_str(CAP_NAME), 'title': v_str(CAP_NAME)},
                  name='clientInfo')(x, c)


def _client_meta(x, c):
    """The client's `_meta` is an allowlist too: the 2026-07-28 revision needs the protocol version, the (stripped)
    capabilities and the client info in it on every request, and a progress token when it wants progress."""
    if type(x) is not dict:
        raise Kill('_meta is not an object')
    table = {'progressToken': v_id, META_PROTOCOL: v_str(CAP_VERSION), META_CAPS: _client_caps,
             META_CLIENT_INFO: _client_info, META_LOG_LEVEL: v_enum(SYSLOG_LEVELS)}
    out = {}
    for key, value in x.items():
        if key in table:
            out[key] = table[key](value, c)
        else:
            c.changed = True
    return out


def _tool_name(x, c):
    if type(x) is not str or x not in TOOL_NAMES:
        raise Kill('unknown tool')
    return x


def _template_ref(x, c):
    x = _c_obj({'type': v_const('ref/resource'), 'uri': v_const(TEMPLATE)}, required=('type', 'uri'), name='ref')(x, c)
    return x


def _string_map(x, c):
    if type(x) is not dict or len(x) > 16:
        raise Kill('expected an object of at most 16 entries')
    for key, value in x.items():
        if not fits(key, CAP_NAME) or type(value) is not str or not fits(value, 4096):
            raise Kill('entry outside its caps')
    return x


_LISTEN_FILTER = _c_obj({'toolsListChanged': v_bool, 'resourcesListChanged': v_bool,
                         'resourceSubscriptions': v_list(v_uri, MAX_LISTEN_URIS)}, name='notifications')

_PAGED = _c_obj({'cursor': v_str(CAP_ID)})
CLIENT_PARAMS = {
    'initialize': _c_obj({'protocolVersion': v_str(CAP_VERSION), 'capabilities': _client_caps,
                          'clientInfo': _client_info}),
    M_DISCOVER: _c_obj({}),
    'ping': _c_obj({}),
    M_TOOLS_LIST: _PAGED,
    'resources/list': _PAGED,
    'resources/templates/list': _PAGED,
    M_TOOLS_CALL: _c_obj({'name': _tool_name, 'arguments': _any_object}, required=('name',)),
    M_RESOURCES_READ: _c_obj({'uri': v_uri}, required=('uri',)),
    M_SUBSCRIBE: _c_obj({'uri': v_uri}, required=('uri',)),
    M_UNSUBSCRIBE: _c_obj({'uri': v_uri}, required=('uri',)),
    M_COMPLETE: _c_obj({
        'ref': _template_ref,
        'argument': _c_obj({'name': v_str(CAP_NAME), 'value': v_str(4096)}, required=('name', 'value'), name='argument'),
        'context': _c_obj({'arguments': _string_map}, name='context')}, required=('ref', 'argument')),
    'logging/setLevel': _c_obj({'level': v_enum(SYSLOG_LEVELS)}, required=('level',)),
    M_LISTEN: _c_obj({'notifications': _LISTEN_FILTER}, required=('notifications',)),
}
FORWARDED_REQUESTS = tuple(CLIENT_PARAMS)
FILTER_ANSWERED_REQUESTS = ('prompts/list', 'prompts/get')
FORWARDED_NOTIFICATIONS = ('notifications/initialized', 'notifications/cancelled')


# ---- the filter: a pure state machine; every decision is here, no I/O ----

class Out:
    """What to do with one line: lines for the server, lines for the client, a kill reason (and an event note)."""
    __slots__ = ('to_server', 'to_client', 'kill', 'note')

    def __init__(self, to_server=None, to_client=None, kill=None, note=None):
        self.to_server = to_server or []
        self.to_client = to_client or []
        self.kill = kill
        self.note = note


def _key(ident):
    """The pending-set key: the exact type and the value (never isinstance: True is not 1, "1" is not 1)."""
    return (type(ident) is int, ident)


def _id_ok(ident):
    return (type(ident) is int and abs(ident) <= MAX_SAFE_INT) or (type(ident) is str and fits(ident, CAP_ID))


_NO_ID = object()


def _known_id(msg):
    """The id of a parsed client request (an object with a `method` and an `id`) when the id is exactly an int or a
    str the filter can echo, else _NO_ID. A response-shaped or method-less object is never answered (C.6)."""
    if type(msg) is not dict or 'id' not in msg or 'method' not in msg:
        return _NO_ID
    ident = msg['id']
    try:
        if _id_ok(ident):
            if type(ident) is str:
                ident.encode('utf-8')
            return ident
    except UnicodeEncodeError:
        pass
    return _NO_ID


def _reply(ident, result=None, error=None):
    message = {'jsonrpc': '2.0', 'id': ident}
    if error is not None:
        message['error'] = {'code': error[0], 'message': error[1]}
    else:
        message['result'] = result
    return dump(message)


class Filter:
    """Both directions of the allowlist. `from_client(line)` and `from_server(line)` take one line (bytes, no
    newline) and return an Out. Not thread-safe by itself: relay() calls it under one lock and does all I/O after."""

    def __init__(self, meta_keep=None):
        self.meta_keep = META_KEEP if meta_keep is None else meta_keep
        self.pending = {}                      # key -> (method, info): forwarded client requests awaiting a response
        self.late = OrderedDict()              # key -> None: cancelled by the client; a late response is dropped
        self.client_methods = set()            # distinct client methods seen (Gate 2 recording)
        self.first_client = None               # (method, protocol version or None) of the first client message

    # -- client to server --

    def from_client(self, line):
        if not line.strip():
            return Out()
        try:
            msg = parse_line(line, client=True)
        except ParseFail as exc:
            # C.6: the filter replies only to client messages that carry an id. A line that parsed (so its id may be
            # known) and failed a later strict step is answered with that exact id; a line that does not parse, a
            # batch or an unusable id is dropped silently, because an id that cannot be trusted must not be
            # answered (the client coerces `null` to id 0).
            known = _known_id(exc.parsed)
            if known is not _NO_ID:
                return Out(to_client=[_reply(known, error=(-32700, 'Parse error'))], note='client line refused: ' + exc.reason)
            return Out(note='client line dropped: ' + exc.reason)
        method = msg.get('method')
        if 'method' in msg:
            if type(method) is not str or not fits(method, CAP_METHOD) or msg.get('jsonrpc') != '2.0':
                return self._invalid(msg)
            self.client_methods.add(method)
            if self.first_client is None:
                self.first_client = (method[:CAP_METHOD], self._protocol_of(msg))
            if 'id' in msg:
                return self._request(msg, method)
            return self._notification(msg, method)
        if 'result' in msg or 'error' in msg:
            return Out(note='client response dropped')     # no server request is ever forwarded, so none can be answered
        return self._invalid(msg)

    def _invalid(self, msg):
        known = _known_id(msg)
        if known is not _NO_ID:
            return Out(to_client=[_reply(known, error=(-32600, 'Invalid Request'))])
        return Out(note='invalid client message without a usable id dropped')

    def _request(self, msg, method):
        ident = msg['id']
        if not _id_ok(ident):
            return Out(note='client request with an unusable id dropped')
        local = self._local_reply(msg, ident, method)
        if local is not None:
            return local
        spec = CLIENT_PARAMS.get(method)
        key = _key(ident)
        if key in self.pending or key in self.late:
            return Out(to_client=[_reply(ident, error=(-32600, 'Invalid Request: duplicate id'))])
        if len(self.pending) >= MAX_PENDING:
            return Out(to_client=[_reply(ident, error=(-32600, 'Too many outstanding requests'))])
        ctx = Ctx(meta_keep=self.meta_keep)
        params = msg.get('params', {})
        try:
            params = spec(params, ctx)
        except Kill as exc:
            text = 'Unknown tool' if 'unknown tool' in exc.reason else 'Invalid params: ' + exc.reason[:200]
            return Out(to_client=[_reply(ident, error=(-32602, text))])
        self.pending[key] = (method, _pending_info(method, params))
        out = {'jsonrpc': '2.0', 'id': ident, 'method': method}
        if 'params' in msg:
            out['params'] = params
        if ctx.changed or set(msg) - {'jsonrpc', 'id', 'method', 'params'}:
            return Out(to_server=[dump(out)], note='client request filtered')
        return Out(to_server=[None])      # None: forward the line byte for byte

    def _local_reply(self, msg, ident, method):
        """The reply the filter gives itself to a request it never forwards (the prompts methods, a method it does not know); None otherwise."""
        if method == 'prompts/list':
            result = {'prompts': []}
            if self._per_request(msg):
                result['resultType'] = 'complete'
            return Out(to_client=[_reply(ident, result)])
        if method == 'prompts/get':
            return Out(to_client=[_reply(ident, error=(-32602, 'Unknown prompt'))])
        if CLIENT_PARAMS.get(method) is None:
            return Out(to_client=[_reply(ident, error=(-32601, 'Method not found'))])
        return None

    @staticmethod
    def _protocol_of(msg):
        """The protocol version a client message announces (Gate 2 logs the first line's method and version only)."""
        params = msg.get('params')
        if type(params) is not dict:
            return None
        meta = params.get('_meta')
        version = meta.get(META_PROTOCOL) if type(meta) is dict else params.get('protocolVersion')
        return version[:CAP_VERSION] if type(version) is str else None

    @staticmethod
    def _per_request(msg):
        params = msg.get('params')
        meta = params.get('_meta') if type(params) is dict else None
        return type(meta) is dict and META_PROTOCOL in meta

    def _notification(self, msg, method):
        if method == 'notifications/initialized':
            if set(msg) == {'jsonrpc', 'method'}:
                return Out(to_server=[None])
            return Out(to_server=[dump({'jsonrpc': '2.0', 'method': method})], note='initialized filtered')
        if method == 'notifications/cancelled':
            params = msg.get('params')
            if type(params) is not dict or 'requestId' not in params:
                return Out()
            rid = params['requestId']
            if not _id_ok(rid) or _key(rid) not in self.pending:
                return Out(note='cancel for an id that is not outstanding dropped')
            reason = params.get('reason')
            out_params = {'requestId': rid}
            if type(reason) is str and fits(reason, CAP_ERROR):
                out_params['reason'] = reason
            self.pending.pop(_key(rid))
            self.late[_key(rid)] = None
            while len(self.late) > MAX_LATE:
                self.late.popitem(last=False)
            out = {'jsonrpc': '2.0', 'method': method, 'params': out_params}
            return Out(to_server=[dump(out)], note='cancel forwarded')
        return Out(note='client notification dropped')

    # -- server to client --

    def from_server(self, line):
        try:
            return self._from_server(line)
        except Kill as exc:
            return Out(kill=exc.reason)

    def _from_server(self, line):
        try:
            msg = parse_line(line)
        except ParseFail as exc:
            raise Kill('server line: ' + exc.reason) from None
        extra = set(msg) - {'jsonrpc', 'id', 'method', 'params', 'result', 'error'}
        if extra:
            raise Kill('server message: keys %s' % sorted(extra))
        if msg.get('jsonrpc') != '2.0':
            raise Kill('server message: jsonrpc is not "2.0"')
        if 'method' in msg:
            if 'result' in msg or 'error' in msg:
                raise Kill('server message: method with a result')
            method = msg['method']
            if type(method) is not str or not fits(method, CAP_METHOD):
                raise Kill('server message: bad method')
            if 'id' in msg:
                return self._server_request(msg, method)
            return self._server_notification(msg, method)
        if ('result' in msg) == ('error' in msg) or 'params' in msg:
            raise Kill('server message: not a request, notification or response')
        return self._response(msg)

    def _server_request(self, msg, method):
        ident = msg['id']
        if not _id_ok(ident):
            raise Kill('server request: id must be an integer or a string')
        if method == 'ping':
            return Out(to_server=[_reply(ident, {})], note='server ping answered')
        return Out(to_server=[_reply(ident, error=(-32601, 'Method not found'))], note='server request refused: ' + method[:60])

    def _server_notification(self, msg, method):
        spec = NOTIFICATION_TABLE.get(method)
        if spec is None:
            return Out(note='server notification dropped: ' + method[:60])
        ctx = Ctx(meta_keep=self.meta_keep)
        params = spec(msg.get('params', {}), ctx)
        if method == 'notifications/resources/updated' and not uri_ok(params['uri']):
            return Out(note='resources/updated for a URI that fails the predicate dropped')
        if method == 'notifications/progress' and not self._token_outstanding(params['progressToken']):
            return Out(note='progress for a token no outstanding request carries dropped')
        if method == 'notifications/subscriptions/acknowledged' and not self._claim_ack(params['notifications'], self._ack_subscription(msg)):
            return Out(note='acknowledgement without a matching outstanding subscriptions/listen dropped')
        out = {'jsonrpc': '2.0', 'method': method}
        if 'params' in msg:
            out['params'] = params
        return self._finish(msg, out, ctx)

    def _token_outstanding(self, token):
        """True when an outstanding forwarded request carries this progressToken (exact type and value)."""
        for method, info in self.pending.values():
            if 'token' in info and type(info['token']) is type(token) and info['token'] == token:
                return True
        return False

    @staticmethod
    def _ack_subscription(msg):
        """The subscription id the server sent in the acknowledgement's `_meta` (read before it is stripped): the
        id of the subscriptions/listen it answers. _NO_ID when absent; None when present but not an exact int or str."""
        params = msg.get('params')
        meta = params.get('_meta') if type(params) is dict else None
        if type(meta) is not dict or SUBSCRIPTION_ID_META not in meta:
            return _NO_ID
        ident = meta[SUBSCRIPTION_ID_META]
        return ident if _id_ok(ident) else None

    def _claim_ack(self, granted, subscription):
        """An acknowledgement is forwarded once, and only when it names (by exact type and value) an outstanding,
        not yet acknowledged subscriptions/listen that asked for everything the server says it enabled. Without a
        subscription id it is accepted only while exactly one listen is outstanding (the real server's traffic)."""
        if subscription is None:
            return False
        if subscription is _NO_ID:
            listens = [info for method, info in self.pending.values() if method == M_LISTEN]
            target = listens[0] if len(listens) == 1 else None
        else:
            entry = self.pending.get(_key(subscription))
            target = entry[1] if entry is not None and entry[0] == M_LISTEN else None
        if target is None or target.get('acked'):
            return False
        asked = target.get('listen', {})
        if all(asked.get(k) is True for k in ('toolsListChanged', 'resourcesListChanged') if granted.get(k) is True) \
                and set(granted.get('resourceSubscriptions', ())) <= set(asked.get('resourceSubscriptions', ())):
            target['acked'] = True
            return True
        return False

    def _response(self, msg):
        ident = msg.get('id')
        if not _id_ok(ident):
            raise Kill('response: id must be an integer or a string (exact type)')
        key = _key(ident)
        entry = self.pending.pop(key, None)
        if entry is None:
            if self.late.pop(key, 0) is None:
                return Out(note='late response after cancel dropped')
            raise Kill('response for an unknown, duplicate or filter-answered id')
        method, info = entry
        ctx = Ctx(info=info, meta_keep=self.meta_keep)
        out = {'jsonrpc': '2.0', 'id': ident}
        if 'error' in msg:
            out['error'] = V_ERROR(msg['error'], ctx)
        else:
            validator = RESULT_TABLE.get(method)
            if validator is None:
                raise Kill('response: no result row for ' + method)
            out['result'] = validator(msg['result'], ctx)
        return self._finish(msg, out, ctx)

    @staticmethod
    def _finish(msg, out, ctx):
        post_check(out, ctx.meta_keep)
        if ctx.changed or set(out) != set(msg):
            return Out(to_client=[dump(out)], note='server message filtered')
        return Out(to_client=[None])      # None: forward the line byte for byte


FORBIDDEN_KEYS = frozenset({'icons', 'websiteUrl', 'execution', 'ttlMs', 'cacheScope'})


def post_check(message, meta_keep=None):
    """Defence in depth over every filtered server message: no icon, link, caching hint or `_meta` key (outside the
    keep list), and no object with a `uri` or `uriTemplate` that the one predicate refuses. The validators already
    guarantee this; a failure here is a bug in a table and kills."""
    stack = [message]
    while stack:
        node = stack.pop()
        if type(node) is dict:
            _post_check_object(node, stack, meta_keep)
        elif type(node) is list:
            stack.extend(node)


def _post_check_object(node, stack, meta_keep):
    """The keys, `uri` and `uriTemplate` of one object of a filtered message; its values go on `stack`."""
    for key, value in node.items():
        if key in FORBIDDEN_KEYS or (key == '_meta' and not (META_KEEP if meta_keep is None else meta_keep)):
            raise Kill('post-check: forbidden key ' + key)
        stack.append(value)
    if 'uri' in node and not uri_ok(node['uri']):
        raise Kill('post-check: uri fails the predicate')
    if 'uriTemplate' in node and node['uriTemplate'] != TEMPLATE:
        raise Kill('post-check: uriTemplate is not the one template')


# ---- framing and the relay (the only I/O) ----

def read_line(stream, cap):
    """Read one line from a binary stream, splitting on b"\\n" only (never universal newlines). Returns the line
    without its newline, or None at EOF. Raises Kill when a line is longer than `cap` (a bounded read: at most
    cap+1 bytes are held, so the buffer never grows without bound) or when the stream ends inside a line."""
    data = stream.readline(cap + 1)
    if not data:
        return None
    if data.endswith(b'\n'):
        data = data[:-1]
        if len(data) > cap:
            raise Kill('line over %d bytes' % cap)
        return data
    if len(data) > cap:
        raise Kill('line over %d bytes' % cap)
    raise Kill('stream ended inside a line')


class _Writer:
    """The one writer of an output: whole lines in order from a queue, so no reader thread ever blocks on a full
    pipe (a reader blocked on the output it feeds is the classic relay deadlock). `close_stream` is true for the
    child's stdin (EOF is how the child learns the session ended); the harness's stdout is flushed, never closed."""

    def __init__(self, stream, on_error, close_stream):
        self.stream = stream
        self.on_error = on_error
        self.close_stream = close_stream
        self.cond = threading.Condition()
        self.queue = deque()
        self.queued = 0
        self.closing = False
        self.stopped = False
        self.failed = None      # the reason (a type name, never content) of the first failure, kept even when the relay's status was already set
        self.exited = False     # set under `cond` as the thread's very last act; read with `failed` and `clean` in one step by state()
        self.clean = False      # set under `cond`, together with `exited`, only when the thread ended by its normal return path
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def put(self, line):
        """True when queued, False when the writer is closed, None when the backlog bound is exceeded."""
        with self.cond:
            if self.stopped or self.closing:
                return False
            if self.queued + len(line) > MAX_QUEUED_BYTES:
                return None
            self.queue.append(line)
            self.queued += len(line)
            self.cond.notify()
            return True

    def close(self):
        """Finish after the queued lines."""
        with self.cond:
            self.closing = True
            self.cond.notify()

    def stop(self):
        """Discard what is queued and finish at once."""
        with self.cond:
            self.stopped = True
            self.queue.clear()
            self.queued = 0
            self.cond.notify()

    def _fail(self, describe):
        """Record the failure, then report it; never raises. `describe()` returns the reason (a type name, never content). The
        handler of a failure must not itself fail before the failure is recorded (R5-N1: a MemoryError while formatting the
        reason, or an exception type whose name cannot be read, left no record and the relay returned 0). So a constant marker
        is recorded first, under the lock; only then is the reason formatted, in its own guard, and it replaces the marker when
        this call set it. The record is also what lets relay() see a writer that fails after a clean end was already recorded
        (on_error then finds the status set and does nothing)."""
        mine = False
        reason = WRITER_FAILED
        try:
            mine = self._mark_failed()
            reason = _described(describe)
        finally:                       # an interrupt (SystemExit and the like) in a step does not skip the next ones; it goes on after them
            try:
                self._replace_marker(mine, reason)
            finally:
                _call_quietly(self.on_error, reason)

    def _mark_failed(self):
        """Record the constant marker under the lock; True when this call set it."""
        try:
            with self.cond:
                if self.failed is None:
                    self.failed = WRITER_FAILED
                    return True
        except (Exception, KeyboardInterrupt):
            pass
        return False

    def _replace_marker(self, mine, reason):
        """The reason replaces the marker this call set (never one another call recorded)."""
        try:
            if mine:
                with self.cond:
                    if self.failed is WRITER_FAILED:
                        self.failed = reason
        except (Exception, KeyboardInterrupt):
            pass

    def state(self):
        """(failed, exited, clean) read together under `cond`, so a writer cannot change between the reads. `exited` and `clean`
        are set under `cond` after the last thing the thread does, and `failed` is recorded before that, so `exited` true means
        `failed` is final; `exited` false means the thread is still running (blocked or slow), and the caller treats that as a
        failure. A clean end is a positive fact (`clean`), never the absence of a recorded failure: a writer that exited
        without it failed, whether or not its handler managed to record why."""
        with self.cond:
            return self.failed, self.exited, self.clean

    def _run(self):
        clean = False
        try:
            clean = self._work() is True
        except (Exception, KeyboardInterrupt):
            self._fail(lambda: 'writer crashed')
        except BaseException:                  # SystemExit and the like: recorded (by _work when it saw it), then it ends the thread
            if self.failed is None:
                self._fail(lambda: 'writer crashed')
            raise
        finally:
            with self.cond:
                self.clean = clean
                self.exited = True

    def _work(self):
        """True only when the writer ended by its normal path: the queue drained or stopped, and the stream closed (or flushed)
        without a failure."""
        clean = False
        try:
            while True:
                with self.cond:
                    while not self.queue and not self.closing and not self.stopped:
                        self.cond.wait()
                    if self.stopped or not self.queue:
                        break
                    line = self.queue.popleft()
                    self.queued -= len(line)
                self.stream.write(line + b'\n')
                self.stream.flush()
            clean = True
        except (OSError, ValueError) as exc:
            self._fail(lambda: 'write failed: %s' % type(exc).__name__)
        except (Exception, KeyboardInterrupt) as exc:
            # Any other death of this thread (RuntimeError, MemoryError, a stream wrapper that raises something
            # unexpected, even a KeyboardInterrupt raised by the stream) must fail the session: C.6, "any exception in a
            # relay thread kills the child and exits non-zero". A thread cannot pass an exception to the process, so
            # nothing is re-raised: the failure is recorded, the child is killed and relay() returns non-zero, the same
            # as the two reader loops.
            self._fail(lambda: 'writer crashed: %s' % type(exc).__name__)
        except BaseException as exc:
            # SystemExit (or another exit that is not an Exception): the same record, and then it goes on, which only ends
            # this thread (threading ignores SystemExit).
            self._fail(lambda: 'writer crashed: %s' % type(exc).__name__)
            raise
        finally:
            try:
                if self.close_stream:
                    self.stream.close()
                else:
                    self.stream.flush()
            except (OSError, ValueError):
                pass
            except (Exception, KeyboardInterrupt) as exc:
                clean = False
                self._fail(lambda: 'writer crashed closing its stream: %s' % type(exc).__name__)
            # a SystemExit from close() is not caught here: it ends the thread, and _run records it
        return clean


def _call_quietly(callback, *args):
    """Call a callback of the caller (the log, on_kill, on_error) and drop whatever it raises: an Exception, a KeyboardInterrupt and,
    off the main thread, SystemExit. A relay thread promises never to raise (C.6; the R3-N2 and R4-N2 tests send SystemExit and
    KeyboardInterrupt through every callback and require that nothing escapes a relay thread, that the writers are still stopped and
    that the status stays non-zero), and off the main thread a SystemExit cannot end the process anyway (threading ignores it). On the
    main thread (mcp_filter.main calls relay() there) a SystemExit would end the process, so it is raised again: the callers run the
    steps that must still follow in finally clauses first. Any other exit that is not an Exception (GeneratorExit and the like) is
    not caught."""
    try:
        callback(*args)
    except (Exception, KeyboardInterrupt):
        pass
    except SystemExit:
        if threading.current_thread() is threading.main_thread():
            raise


def _described(describe):
    """The reason `describe()` returns; the constant marker when it cannot (a MemoryError while formatting, a type whose name cannot be read)."""
    try:
        return describe()
    except (Exception, KeyboardInterrupt):
        return WRITER_FAILED


def _guarded(body, record):
    """Run the body of a relay thread. An Exception or a KeyboardInterrupt that leaves it is recorded with `record(exc)` and goes
    no further (a thread cannot pass it on). SystemExit, or any other exit that is not an Exception, is recorded and then raised again,
    which only ends the thread (threading ignores SystemExit): the session fails closed either way."""
    try:
        body()
    except (Exception, KeyboardInterrupt) as exc:
        record(exc)
    except BaseException as exc:
        record(exc)
        raise


def _reader_failure(side, exc):
    """The reason a reader thread records: `<side> reader` for an I/O or value error, `<side> thread crashed` for anything else."""
    label = 'reader' if isinstance(exc, (OSError, ValueError)) else 'thread crashed'
    return _why('%s %s' % (side, label), exc)


def _why(text, exc):
    """`text: TypeName`, and never raises: the type of a failure can fail to be read (a MemoryError, a hostile name), and a
    handler that raises before it reports leaves the relay with no status (R5-N1)."""
    try:
        return '%s: %s' % (text, type(exc).__name__)
    except (Exception, KeyboardInterrupt):
        return text


class _RelaySession:
    """The state, the threads and the end of one relay() call: the locks, the events and the order of what happens are those of the
    relay's closures, held as methods."""

    def __init__(self, streams, on_kill, log, eof_grace, meta_keep, reader_ended=None):
        self.client_in, self.client_out, self.server_in, self.server_out = streams
        self.reader_ended = reader_ended         # an Event set when the server reader will read server_out no more (None: nobody asked)
        self.on_kill = on_kill
        self.log = log
        self.eof_grace = eof_grace
        self.state = {'status': None}
        self.done = threading.Event()
        self.server_done = threading.Event()
        self.client_eof = threading.Event()
        self.lock = threading.Lock()           # one lock over the filter state; no I/O is done under it
        self.filt = Filter(meta_keep=meta_keep)
        self.writers = {}

    def note(self, text):
        if self.log is not None:
            _call_quietly(self.log, text)          # a log callback belongs to the caller: whatever it raises never stops a relay thread

    def finish(self, status, reason=''):
        with self.lock:
            if self.state['status'] is not None:
                return
            self.state['status'] = status
        try:
            if status != EXIT_OK:
                self.kill_and_stop(status, reason)
        finally:
            self.done.set()                    # whatever went wrong above, relay() must return

    def kill_and_stop(self, status, reason):
        """On a non-zero status: log it, call on_kill, and for a kill or an error discard what the writers still hold."""
        try:
            _call_quietly(lambda: self.note('relay: %s (status %d)' % (reason, status)))      # a log callback that raises must not stop the kill
        finally:
            try:
                if self.on_kill is not None:
                    _call_quietly(self.on_kill)        # the status is already recorded and non-zero; a callback that raises must not skip the rest
            finally:
                if status in (EXIT_KILL, EXIT_ERROR):
                    for w in list(self.writers.values()):
                        w.stop()

    def send(self, name, line):
        if self.writers[name].put(line) is None:
            self.finish(EXIT_ERROR, 'output backlog over %d bytes' % MAX_QUEUED_BYTES)

    def handle(self, out, line):
        if out.note:
            self.note('relay: ' + out.note)
        for item in out.to_client:
            self.send('client', line if item is None else item)
        for item in out.to_server:
            self.send('server', line if item is None else item)

    def client_loop(self):
        """The client reader thread: a failure of its body is recorded with the side's name (see _guarded)."""
        _guarded(self._client_pass, lambda exc: self.finish(EXIT_ERROR, _reader_failure('client', exc)))

    def _client_pass(self):
        seen = set()
        first_logged = False
        while not self.done.is_set():
            try:
                line = read_line(self.client_in, MAX_LINE)
            except Kill as exc:
                self.finish(EXIT_KILL, 'client: ' + exc.reason)
                return
            if line is None:
                break
            with self.lock:
                out = self.filt.from_client(line)
                new = self.filt.client_methods - seen
                seen |= new
                first = self.filt.first_client
            if first is not None and not first_logged:
                first_logged = True
                self.note('relay: first client message: method=%s protocolVersion=%s' % first)
            for method in sorted(new):
                self.note('relay: client method ' + method[:60])
            self.handle(out, line)
        self.client_eof.set()
        self.writers['server'].close()                 # the child sees EOF on stdin after the queued lines
        self.server_done.wait(self.eof_grace)
        self.finish(EXIT_OK)

    def server_loop(self):
        """The server reader thread: a failure of its body is recorded with the side's name (see _guarded)."""
        _guarded(self._server_pass, self._server_failed)

    def _server_failed(self, exc):
        self._server_reader_done()
        self.finish(EXIT_ERROR, _reader_failure('server', exc))

    def _server_reader_done(self):
        """Called, before the session is finished, on every way out of the server reader: it is no longer inside a read of server_out,
        so the owner of that stream may close it without waiting for a read."""
        if self.reader_ended is not None:
            self.reader_ended.set()

    def _server_pass(self):
        while not self.done.is_set():
            try:
                line = read_line(self.server_out, MAX_LINE)
            except Kill as exc:
                self._server_reader_done()
                self.finish(EXIT_KILL, 'server: ' + exc.reason)
                return
            if line is None:
                break
            with self.lock:
                out = self.filt.from_server(line)
            if out.kill is not None:
                self._server_reader_done()
                self.finish(EXIT_KILL, 'server message refused: ' + out.kill)
                return
            self.handle(out, line)
        self._server_reader_done()
        self.server_done.set()
        if self.client_eof.is_set():
            self.finish(EXIT_OK)
        else:
            self.finish(EXIT_SERVER_EOF, 'the server closed its stdout')

    def reader_thread(self, target):
        def run():
            # a handler of the loop raised before it could report: still a failure, never a silent end
            _guarded(target, lambda exc: self.finish(EXIT_ERROR, 'a reader thread crashed'))
        return run

    def run(self):
        """Start the writers and the two reader threads, wait for the end, and return the exit status."""
        try:
            self.writers['client'] = _Writer(self.client_out, lambda r: self.finish(EXIT_ERROR, r), False)
            self.writers['server'] = _Writer(self.server_in, lambda r: self.finish(EXIT_ERROR, r), True)
            for target in (self.client_loop, self.server_loop):
                threading.Thread(target=self.reader_thread(target), daemon=True).start()
            self.done.wait()
        except (Exception, KeyboardInterrupt) as exc:
            self.finish(EXIT_ERROR, _why('relay crashed', exc))
        except BaseException as exc:
            # SystemExit in this thread: the failure is recorded and the child killed, and then it goes on to the caller
            # (box.py's worker records it and raises it again; mcp_filter.main kills the child in its finally)
            self.finish(EXIT_ERROR, _why('relay crashed', exc))
            raise
        status =self.state['status'] if self.state['status'] is not None else EXIT_ERROR
        if status in (EXIT_OK, EXIT_SERVER_EOF):
            status = self.close_writers(status)
        return status

    def close_writers(self, status):
        """After a clean end or the server's: close the writers and join them; a clean end is turned into an error when a writer failed."""
        for w in self.writers.values():
            w.close()
        deadline = time.monotonic() + WRITER_JOIN_TIMEOUT
        for w in self.writers.values():
            w.thread.join(timeout=max(0.0, deadline - time.monotonic()))
        if status == EXIT_OK:
            return self.check_writers(status)
        return status

    def check_writers(self, status):
        """A clean end is only clean when the writers also ended cleanly: one that failed after the status was recorded
        (its on_error then did nothing) or that is still blocked after the join lost output. C.6: kill and exit non-zero.
        One atomic read of each writer's (failed, exited): reading the two separately let a writer that failed and
        exited in between be seen as neither (R4-N1)."""
        states = [w.state() for w in self.writers.values()]
        # A writer that exited without a recorded clean end failed, whether or not its handler recorded why (R5-N1).
        failed = [reason if reason is not None else WRITER_FAILED for reason, exited, clean in states
                  if reason is not None or (exited and not clean)]
        stuck = any(not exited for _, exited, _ in states)
        if not (failed or stuck):
            return status
        status = EXIT_ERROR
        with self.lock:
            self.state['status'] = status
        reason = failed[0] if failed else 'a writer is still blocked after %gs' % WRITER_JOIN_TIMEOUT
        self.kill_and_stop(status, reason)
        return status


def relay(client_in, client_out, server_in, server_out, on_kill=None, log=None, eof_grace=5.0, meta_keep=None, reader_ended=None):
    """Relay between the harness (client_in, client_out) and the child (server_out is its stdout, server_in its
    stdin), through the allowlist. Binary file objects; `client_in` and `server_out` must be buffered readers.
    Returns an exit status and never raises: EXIT_OK when the client ended the session and the server drained,
    EXIT_KILL when the allowlist refused a server message or a framing rule failed, EXIT_ERROR when a relay thread
    crashed or an output could not be written, EXIT_SERVER_EOF when the server closed first. On every non-zero
    status `on_kill()` is called (box.py passes the child's kill) and the child's stdin is closed. `log(text)` gets
    one line per kill, refusal and new client method (never message bodies).
    `reader_ended`, when given, is an Event set as soon as the thread that reads `server_out` is done with it: a caller that wants to close
    `server_out` must wait for that and never close it under a blocked read (the close waits for the reader's lock, and a descendant of the
    child may hold the pipe open for ever)."""
    return _RelaySession((client_in, client_out, server_in, server_out), on_kill, log, eof_grace, meta_keep, reader_ended).run()


ENGINE_WORD = re.compile(r'podman|buildah|skopeo|docker|nerdctl|crictl|distrobox|host-spawn|flatpak-spawn|systemd-run|nsenter', re.IGNORECASE)
LAUNCH_PYTHON = '/usr/bin/python3'
HELPERS = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'tests', 'helpers')


_ENGINE_BOUNDED = re.compile(r'(?<![A-Za-z0-9_])(?:%s)(?![A-Za-z0-9_])' % ENGINE_WORD.pattern, re.IGNORECASE)
_TEXT_WORD = re.compile(r'[\s;|&$`()<>\\\'"]')


def names_an_engine(words):
    """True when a word names a container engine or a host wrapper: a program word by its basename (a path is judged by the program it names, not by
    the directories on the way: a checkout under a directory called `podman-work` is no engine), and a word that is text (blanks, quotes, shell
    characters: the code of a script) by the engine words in it."""
    for word in words:
        target = word if (_TEXT_WORD.search(word) or '/' not in word) else word.rsplit('/', 1)[-1]
        if _ENGINE_BOUNDED.search(target) or ENGINE_WORD.fullmatch(target):
            return True
    return False


def launch_form_ok(words):
    """The one form the standalone use runs: `/usr/bin/python3 -I -B <file below tools/dashboard/tests/helpers> [ARGS]`, a probe server of
    this repository, reached with no link; never `-c`, a wrapper, a shell, another program or a word that mentions an engine."""
    if len(words) < 4 or words[0] != LAUNCH_PYTHON or words[1:3] != ['-I', '-B']:
        return False
    path = words[3]
    return (os.path.normpath(path) == path and os.path.realpath(path) == path and path.startswith(HELPERS + os.sep) and path.endswith('.py')
            and os.path.isfile(path) and not names_an_engine(words))


def _box():
    """box.py of this repository (this module stays standard library only): the one executor of processes."""
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
    if root not in sys.path:
        sys.path.append(root)
    from tools.dashboard import box
    return box


def main(argv):
    """`mcp_filter.py -- <command> [args]`: run the command and relay this process's stdin and stdout through the
    filter (a standalone use for probes; box.py calls relay() itself)."""
    if len(argv) < 2 or argv[0] != '--':
        sys.stderr.write('usage: mcp_filter.py -- <command> [args...]\n')
        return 2
    if not launch_form_ok(argv[1:]):
        sys.stderr.write('mcp_filter.py: refused: only `/usr/bin/python3 -I -B -c CODE` or `/usr/bin/python3 -I -B /abs/file.py` (no engine, no wrapper); Podman runs only through box.py\n')
        return 2
    box = _box()
    try:
        child = box.start(argv[1:], stdin=box.PIPE, stdout=box.PIPE)
    except box.BoxError as exc:
        sys.stderr.write('mcp_filter.py: %s\n' % exc)
        return 2
    reader_ended = threading.Event()
    try:
        status = relay(sys.stdin.buffer, sys.stdout.buffer, child.stdin, child.stdout, on_kill=child.kill,
                       log=lambda text: sys.stderr.write(text + '\n'), reader_ended=reader_ended)
    finally:
        try:
            try:
                child.kill()
            except OSError:
                pass
            child.wait()
        finally:
            if reader_ended.is_set():
                try:
                    child.stdout.close()       # only when nothing is inside a read of it: close waits for that read, and a process that kept the pipe open would hold main for ever
                except OSError:
                    pass
    return status


if __name__ == '__main__':
    code = main(sys.argv[1:])
    # The reader threads are daemons and one may still be blocked in a read of stdin; a normal interpreter exit
    # would abort ("could not acquire lock for <_io.BufferedReader name='<stdin>'>") and leave a core dump. End the
    # way box.py does: flush, then leave without finalising.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (OSError, ValueError):
            pass
    os._exit(code)
