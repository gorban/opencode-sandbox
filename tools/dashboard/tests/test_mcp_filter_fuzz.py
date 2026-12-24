"""An insertion differential over the recorded real traffic, replacing the two lost hostile probe servers.

For every server line of the four recorded sessions, a hostile key is inserted at every object position and a
hostile item into every list. The filter must either kill, or produce exactly what it produced for the unmutated
line; the only differences allowed are a dropped UI-marked tool and a plain string inside a list of strings. Because
the output of an unchanged line is its raw bytes, a missed `changed` flag (a byte-for-byte forward of a mutated line)
shows up as a difference.

Default: a seeded sample of the single insertions and 1500 seeded double insertions (a few seconds). `OC_DASHBOARD_FUZZ=full` runs every single insertion plus 30000 seeded double
insertions (`OC_DASHBOARD_FUZZ_DOUBLES` overrides the count; about 15 s)."""

import copy
import json
import os
import random
import unittest

from tools.dashboard import mcp_filter as mf
from tools.dashboard.tests import mcp_filter_support as sup

SEED = 20261129
SAMPLE = 6000
FULL = os.environ.get('OC_DASHBOARD_FUZZ') == 'full'
DOUBLES = int(os.environ.get('OC_DASHBOARD_FUZZ_DOUBLES', '30000' if FULL else '1500'))

HOSTILE_KEYS = [
    ('evil', 1), ('_meta', {'ui': {'resourceUri': 'ui://x'}}), ('icons', [{'src': 'https://e/x.png'}]),
    ('uri', 'ui://svelte/playground-link'), ('uriTemplate', 'ui://{x}'), ('mimeType', 'text/html;profile=mcp-app'),
    ('resource', {'uri': 'ui://x', 'text': 'x'}), ('structuredContent', {'url': 'https://e'}),
    ('inputRequests', {}), ('requestState', 'x'), ('nextCursor', 'x'), ('blob', 'AA=='), ('type', 'resource'),
    ('outputSchema', {}), ('execution', {}), ('ttlMs', 5), ('websiteUrl', 'https://e'), ('resultType', 'input_required'),
    ('data', {'url': 'https://e'}), ('extensions', {'io.modelcontextprotocol/ui': {}}), ('prompts', {}), ('url', 'https://e'),
]
HOSTILE_ITEMS = [{'type': 'resource', 'resource': {'uri': 'ui://x', 'text': 'x'}}, {'type': 'resource_link', 'uri': 'ui://x'},
                 {'uri': 'ui://x', 'name': 'x'}, 'https://e', 5, None, {'name': 'playground-link', '_meta': {'ui': {}}}]


def positions(node, path=()):
    if isinstance(node, dict):
        yield ('d', path)
        for key, value in node.items():
            yield from positions(value, path + (key,))
    elif isinstance(node, list):
        yield ('l', path)
        for i, value in enumerate(node):
            yield from positions(value, path + (i,))


def get(node, path):
    for step in path:
        node = node[step]
    return node


def insert(message, kind, path, mutation):
    """A copy of `message` with `mutation` inserted, or None when the key is already there."""
    out = copy.deepcopy(message)
    target = get(out, path)
    if kind == 'd':
        key, value = mutation
        if key in target:
            return None
        target[key] = value
    else:
        target.append(mutation)
    return out


def outcome(state, raw):
    f = mf.Filter()
    f.pending, f.late = copy.deepcopy(state)
    out = f.from_server(raw)
    if out.kill:
        return 'KILL'
    return [json.loads(raw if x is None else x) for x in out.to_client], [json.loads(x) for x in out.to_server]


def tool_names(result):
    try:
        return [t['name'] for t in result[0][0]['result']['tools']]
    except (TypeError, KeyError, IndexError):
        return None


def explained(res, base, mutations):
    """A difference that is not a leak: a UI-marked tool dropped, or a plain string in a list of strings."""
    names, base_names = tool_names(res), tool_names(base)
    if names is not None and base_names is not None and set(names) < set(base_names):
        return True
    return all(kind == 'l' and m == 'https://e' for kind, m in mutations)


def corpus():
    """(session, state of the filter before the server line, the line, the parsed message) for every server line."""
    for name in sup.SESSIONS:
        meta, lines = sup.load_session(name)
        f = mf.Filter()
        for d, text in lines:
            raw = text.encode()
            if d == 'c':
                f.from_client(raw)
                continue
            message = json.loads(text)
            state = copy.deepcopy((f.pending, f.late))
            yield name, state, raw, message
            if 'method' in message or mf._key(message.get('id')) in f.pending or mf._key(message.get('id')) in f.late:
                f.from_server(raw)


def single_cases():
    for name, state, raw, message in corpus():
        base = outcome(state, raw)
        for kind, path in list(positions(message)):
            for mutation in (HOSTILE_KEYS if kind == 'd' else HOSTILE_ITEMS):
                yield name, state, message, base, [(kind, path, mutation)]


class InsertionDifferentialTests(unittest.TestCase):
    def apply(self, message, steps):
        for kind, path, mutation in steps:
            message = insert(message, kind, path, mutation)
            if message is None:
                return None
        return message

    def check(self, name, state, message, base, steps):
        """Kill, or the unmutated output, or (for a double insertion) the output of one of its parts alone, where
        every part alone is itself killed, unchanged or explained."""
        mutated = self.apply(message, steps)
        if mutated is None:
            return 0
        res = outcome(state, sup.line(mutated))
        if res == 'KILL' or res == base:
            return 1
        allowed = [base] if base != 'KILL' else []
        for step in steps:
            single = self.apply(message, [step])
            if single is None:
                continue
            alone = outcome(state, sup.line(single))
            if alone == 'KILL':
                continue          # its object may be dropped by the other part (a UI-marked tool is not validated)
            allowed.append(alone)
            if alone != base and not explained(alone, base, [(step[0], step[2])]):
                self.fail('LEAK %s %s %s' % (name, step[1], json.dumps(alone[0])[:300]))
        names, base_names = tool_names(res), tool_names(base)
        if res in allowed or (names is not None and base_names is not None and set(names) < set(base_names)):
            return 1
        self.fail('LEAK %s %s %s' % (name, [(p, m if k == 'l' else m[0]) for k, p, m in steps], json.dumps(res[0])[:300]))

    def test_the_corpus_is_the_four_recorded_sessions(self):
        sessions = {name for name, *_ in corpus()}
        self.assertEqual(sessions, set(sup.SESSIONS))

    def test_a_planted_leak_would_be_found(self):
        """Red control: a dropped key gives the unmutated output, while a pass-through of the mutated line would not."""
        name, state, raw, message = [c for c in corpus() if b'"serverInfo"' in c[2]][0]
        base = outcome(state, raw)
        self.assertNotIn('ttlMs', message['result'])
        mutated = insert(message, 'd', ('result',), ('ttlMs', 5))
        self.assertEqual(outcome(state, sup.line(mutated)), base)       # dropped: the same output, as it must be
        leaked = json.loads(sup.line(mutated))
        self.assertNotEqual(([leaked], []), base)                        # what an unfiltered pass-through would deliver

    def test_seeded_sample(self):
        cases = list(single_cases())
        rng = random.Random(SEED)
        picked = cases if FULL else rng.sample(cases, min(SAMPLE, len(cases)))
        checked = 0
        for name, state, message, base, steps in picked:
            checked += self.check(name, state, message, base, steps)
        self.assertGreater(checked, 0.9 * len(picked))

    def test_seeded_double_insertions(self):
        cases = list(single_cases())
        rng = random.Random(SEED + 1)
        checked = 0
        for _ in range(DOUBLES):
            name, state, message, base, steps = rng.choice(cases)
            other = rng.choice([c for c in cases if c[0] == name and c[2] is message] or cases[:1])
            checked += self.check(name, state, message, base, steps + other[4])
        self.assertGreater(checked, 0)


if __name__ == '__main__':
    unittest.main()
