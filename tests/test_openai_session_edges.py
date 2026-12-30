"""Edge cases of the OpenAI session sanitizer, vault, projector and broker that the scenario suites do not reach."""

from contextlib import contextmanager, nullcontext
import fcntl
import json
import os
from pathlib import Path
import select
import socket
import threading
import time
from tempfile import TemporaryDirectory
import types
import sys
import unittest
import unittest.mock
from unittest.mock import patch

from oc_openai import session_broker as sb
from oc_openai import session_protocol as sp
from oc_openai.connection import ConnectionError
from oc_openai.exposure import ExposureError
from oc_openai.managed import relay as relay_mod
from oc_openai.proof_gate import ProofGateError
from oc_openai.session_protocol import RequestRefused, StreamAborted

from oc_providers.launch_limits import LaunchBudgetCoordinator as _L1BudgetCoordinator
from tests.fixtures.seccomp_profile import guard_real_accounts

setUpModule = guard_real_accounts


def _l1_test_budget(scoped_id: str = 'openai--test', display_name: str = 'openai/test'):
    return _L1BudgetCoordinator().budget_for(scoped_id, display_name)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fixtures.seccomp_profile import hardening_spec  # noqa: E402


TOKEN = 't' * 43
MODEL = 'gpt-x'
MODELS = frozenset({MODEL})


def _raw(body=None, *, method=b'POST', target=b'/v1/responses', headers=None, extra=(), length=True):
    data = b'' if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
    lines = [method + b' ' + target + b' HTTP/1.1']
    fields = {b'Host': b'127.0.0.1:8401', b'Authorization': b'Bearer ' + TOKEN.encode(),
              b'Content-Type': b'application/json'}
    if headers is not None:
        fields.update(headers)
    lines += [name + b': ' + value for name, value in fields.items() if value is not None]
    if length and data:
        lines.append(b'Content-Length: %d' % len(data))
    lines += list(extra)
    return b'\r\n'.join(lines) + b'\r\n\r\n' + data


def _body(**fields):
    body = {'model': MODEL, 'input': [{'role': 'user', 'content': 'hi'}], 'stream': True}
    body.update(fields)
    return {key: value for key, value in body.items() if value is not ...}


def _parse(raw, vault=None):
    return sp.parse_worker_request(raw, expected_token=TOKEN, allowed_models=MODELS, vault=vault or sp.ReasoningVault())


class VaultTests(unittest.TestCase):
    def test_handles_resolve_only_for_their_item_and_model(self):
        vault = sp.ReasoningVault(max_entries=2)
        local, handle = vault.store('rs_up', 'cipher', MODEL)
        self.assertEqual(vault.resolve(handle, local, MODEL), ('rs_up', 'cipher'))
        for args in (('nope', local, MODEL), (7, local, MODEL), (sp.HANDLE_PREFIX + 'x', local, MODEL),
                     (handle, 'other', MODEL), (handle, local, 'other')):
            with self.subTest(args=args), self.assertRaisesRegex(RequestRefused, 'reasoning replay handle'):
                vault.resolve(*args)
        vault.store('rs_2', 'c2', MODEL)
        vault.store('rs_3', 'c3', MODEL)
        with self.assertRaises(RequestRefused):
            vault.resolve(handle, local, MODEL)

    def test_only_printable_ascii_ciphertext_under_valid_ids_is_committed(self):
        vault = sp.ReasoningVault()
        handle = vault.make_handle()
        for args in (('l', 'bad id', handle, 'c'), ('bad id', 'u', handle, 'c'), ('l', 'u', 'x' + handle, 'c'),
                     ('l', 'u', handle, ''), ('l', 'u', handle, 'é'), ('l', 'u', handle, 'a b'), ('l', 'u', handle, 7)):
            with self.subTest(args=args), self.assertRaisesRegex(StreamAborted, 'invalid_reasoning_ciphertext'):
                vault.commit(*args, MODEL)


class RequestFramingTests(unittest.TestCase):
    def refused(self, raw, status=400, code='invalid_request'):
        with self.assertRaises(RequestRefused) as caught:
            _parse(raw)
        self.assertEqual((caught.exception.status, caught.exception.code), (status, code))

    def test_a_minimal_request_and_the_model_listing_parse(self):
        parsed = _parse(_raw(_body()))
        self.assertEqual((parsed.route, parsed.model, parsed.allowed_tools), ('responses', MODEL, frozenset()))
        self.assertEqual(parsed.body['input'], [{'type': 'message', 'role': 'user', 'content': 'hi'}])
        self.assertEqual(_parse(_raw(method=b'GET', target=b'/v1/models', headers={b'Content-Type': None})).route,
                         'models')

    def test_framing_headers_and_authentication_are_strict(self):
        cases = (
            (b'POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401', 400, 'invalid_request'),
            (_raw(_body()).replace(b'HTTP/1.1', b'HTTP/1.0', 1), 400, 'invalid_request'),
            (_raw(_body(), extra=[b'Origin: http://evil']), 403, 'forbidden_header'),
            (_raw(_body(), extra=[b'Sec-Fetch-Site: cross-site']), 403, 'forbidden_header'),
            (_raw(_body(), extra=[b'Bad Name: 1']), 400, 'invalid_request'),
            (_raw(_body(), extra=[b'no-colon']), 400, 'invalid_request'),
            (_raw(_body(), extra=[b'X-Unknown: 1']), 400, 'invalid_request'),
            (_raw(_body(), extra=[b'Accept: a', b'Accept: b']), 400, 'invalid_request'),
            (_raw(_body(), extra=[b'Accept: \x01']), 400, 'invalid_request'),
            (_raw(_body(), headers={b'Host': b'127.0.0.1:9999'}), 403, 'invalid_host'),
            (_raw(_body(), headers={b'Authorization': b'Bearer wrong'}), 401, 'unauthorized'),
            (_raw(_body(), length=False), 400, 'invalid_request'),
            (_raw(_body(), extra=[b'Content-Length: 1']), 400, 'invalid_request'),
            (_raw(b'x', method=b'GET', target=b'/v1/models'), 400, 'invalid_request'),
            (_raw(_body(), target=b'/v1/other'), 404, 'not_found'),
            (_raw(method=b'POST'), 400, 'invalid_request'),
            (_raw(_body(), headers={b'Content-Type': b'text/plain'}), 400, 'invalid_request'),
            (_raw(b'{', ), 400, 'invalid_json'),
            (_raw([1]), 400, 'invalid_request'),
            (_raw({'model': MODEL, 'stream': True}), 400, 'invalid_request'),
            (_raw(_body(stream=False)), 400, 'stream_required'),
            (_raw(_body(store=True)), 400, 'store_forbidden'),
            (_raw(_body(model='other')), 400, 'model_unavailable'),
        )
        for raw, status, code in cases:
            with self.subTest(code=code, raw=raw[-60:]):
                self.refused(raw, status, code)


class RequestSanitizerTests(unittest.TestCase):
    def sanitized(self, **fields):
        return _parse(_raw(_body(**fields))).body

    def refused(self, code='invalid_request', vault=None, **fields):
        with self.assertRaises(RequestRefused) as caught:
            _parse(_raw(_body(**fields)), vault)
        self.assertEqual(caught.exception.code, code)

    def test_optional_fields_are_sanitized_and_validated(self):
        tool = {'type': 'function', 'name': 'read', 'parameters': {}, 'description': 'd', 'strict': True}
        body = self.sanitized(
            instructions='be brief', parallel_tool_calls=False, max_output_tokens=10, temperature=1, top_p=0.5,
            truncation='auto', prompt_cache_key='ses_1', tools=[tool], tool_choice={'type': 'function', 'name': 'read'},
            include=['reasoning.encrypted_content'], reasoning={'effort': 'low', 'summary': 'auto'},
            text={'verbosity': 'low', 'format': {'type': 'json_schema', 'name': 's', 'schema': {}, 'description': 'x',
                                                  'strict': False}})
        self.assertNotIn('max_output_tokens', body)
        self.assertEqual(body['tool_choice'], {'type': 'function', 'name': 'read'})
        self.assertEqual(body['text']['format']['strict'], False)
        self.assertEqual(self.sanitized(include=[], reasoning={}, text={}, tool_choice='none',
                                        tools=[{'type': 'function', 'name': 'a', 'parameters': {}}]).get('include'), None)
        self.assertEqual(self.sanitized(text={'format': {'type': 'text'}})['text'], {'format': {'type': 'text'}})
        self.assertEqual(self.sanitized(reasoning={'effort': 'max'})['reasoning'], {'effort': 'max'})
        self.assertEqual(self.sanitized(text={'format': {'type': 'json_schema', 'name': 's', 'schema': {}}})['text'],
                         {'format': {'type': 'json_schema', 'name': 's', 'schema': {}}})
        parsed = _parse(_raw(_body(tools=[{'type': 'function', 'name': 'a', 'parameters': {}}], tool_choice='required')))
        self.assertEqual(parsed.allowed_tools, {'a'})
        parsed = _parse(_raw(_body(tools=[{'type': 'function', 'name': 'a', 'parameters': {}}], tool_choice='none')))
        self.assertEqual(parsed.allowed_tools, frozenset())

    def test_invalid_optional_fields_are_refused(self):
        tool = {'type': 'function', 'name': 'a', 'parameters': {}}
        cases = (
            {'instructions': 7}, {'parallel_tool_calls': 'yes'}, {'max_output_tokens': 0}, {'temperature': 3},
            {'top_p': 0}, {'truncation': 'never'}, {'prompt_cache_key': 'bad key'}, {'include': ['other']},
            {'tools': 'x'}, {'tools': [{'type': 'function', 'name': 'a'}]}, {'tools': [tool, tool]},
            {'tools': [{**tool, 'parameters': []}]}, {'tools': [{**tool, 'description': 1}]},
            {'tools': [{**tool, 'strict': 'yes'}]}, {'tool_choice': 'sometimes'},
            {'tool_choice': {'type': 'function', 'name': 'a'}}, {'tool_choice': 'required'},
            {'reasoning': {'effort': 'ultra'}}, {'reasoning': {'summary': 'long'}}, {'reasoning': {'other': 1}},
            {'text': {'verbosity': 'loud'}}, {'text': {'other': 1}}, {'text': {'format': {'type': 'xml'}}},
            {'text': {'format': {'type': 'text', 'extra': 1}}}, {'text': {'format': {'type': 'json_schema'}}},
            {'text': {'format': {'type': 'json_schema', 'name': 'bad name', 'schema': {}}}},
            {'text': {'format': {'type': 'json_schema', 'name': 's', 'schema': {}, 'description': 1}}},
            {'text': {'format': {'type': 'json_schema', 'name': 's', 'schema': {}, 'strict': 'x'}}},
        )
        for fields in cases:
            with self.subTest(fields=fields):
                self.refused(**fields)

    def test_input_items_are_sanitized_by_type(self):
        vault = sp.ReasoningVault()
        local, handle = vault.store('rs_up', 'cipher', MODEL)
        local_2, handle_2 = vault.store('rs_two', 'cipher2', MODEL)
        items = [
            {'type': 'message', 'role': 'developer', 'status': 'completed', 'phase': 'commentary',
             'content': [{'type': 'input_text', 'text': 'x', 'annotations': []}, {'type': 'refusal', 'refusal': 'no'}]},
            {'role': 'assistant', 'content': 'y', 'phase': None},
            {'type': 'function_call', 'id': 'fc_1', 'call_id': 'call_1', 'name': 'read', 'arguments': '{}',
             'status': 'completed'},
            {'type': 'function_call_output', 'call_id': 'call_1', 'output': [{'type': 'output_text', 'text': 'ok'}]},
            {'type': 'function_call_output', 'call_id': 'call_1', 'output': 'plain'},
            {'type': 'function_call', 'call_id': 'call_2', 'name': 'read', 'arguments': '{}', 'status': None},
            {'type': 'reasoning', 'id': local, 'summary': [{'type': 'summary_text', 'text': 's'}],
             'encrypted_content': handle, 'status': 'completed'},
            {'type': 'reasoning', 'id': local_2, 'encrypted_content': handle_2},
        ]
        body = _parse(_raw(_body(input=items)), vault).body
        self.assertEqual(body['input'][6], {'type': 'reasoning', 'id': 'rs_up', 'summary': [{'type': 'summary_text',
                                            'text': 's'}], 'encrypted_content': 'cipher', 'status': 'completed'})
        self.assertEqual(body['input'][0]['phase'], 'commentary')
        self.assertEqual(body['input'][2]['status'], 'completed')

    def test_invalid_input_items_are_refused(self):
        vault = sp.ReasoningVault()
        local, handle = vault.store('rs_up', 'cipher', MODEL)
        reasoning = {'type': 'reasoning', 'id': local, 'encrypted_content': handle}
        cases = (
            ([], 'invalid_request'), ('x', 'invalid_request'), ([7], 'invalid_request'),
            ([{'type': 'image'}], 'unsupported_input_item'),
            ([{'role': 'user', 'content': 'x', 'extra': 1}], 'invalid_request'),
            ([{'role': 'tool', 'content': 'x'}], 'invalid_request'),
            ([{'role': 'user'}], 'invalid_request'),
            ([{'role': 'user', 'content': 'x', 'status': 'weird'}], 'invalid_request'),
            ([{'role': 'user', 'content': 'x', 'phase': 'other'}], 'invalid_request'),
            ([{'role': 'user', 'content': 7}], 'invalid_request'),
            ([{'role': 'user', 'content': [7]}], 'invalid_request'),
            ([{'role': 'user', 'content': [{'type': 'input_image'}]}], 'invalid_request'),
            ([{'role': 'user', 'content': [{'type': 'refusal', 'refusal': 7}]}], 'invalid_request'),
            ([{'role': 'user', 'content': [{'type': 'input_text', 'text': 7}]}], 'invalid_request'),
            ([{'role': 'user', 'content': [{'type': 'input_text', 'text': 'x', 'annotations': [1]}]}], 'invalid_request'),
            ([{'type': 'function_call', 'call_id': 'c', 'name': 'n', 'arguments': '{}', 'extra': 1}], 'invalid_request'),
            ([{'type': 'function_call', 'call_id': 'bad id', 'name': 'n', 'arguments': '{}'}], 'invalid_request'),
            ([{'type': 'function_call', 'call_id': 'c', 'name': 'n', 'arguments': '{}', 'status': 'x'}],
             'invalid_request'),
            ([{'type': 'function_call_output', 'call_id': 'c', 'output': 'x', 'extra': 1}], 'invalid_request'),
            ([{'type': 'function_call_output', 'call_id': 'c'}], 'invalid_request'),
            ([{**reasoning, 'extra': 1}], 'invalid_request'),
            ([{**reasoning, 'id': 'bad id'}], 'invalid_request'),
            ([{**reasoning, 'summary': 'x'}], 'invalid_request'),
            ([{**reasoning, 'summary': [{'type': 'other', 'text': 'x'}]}], 'invalid_request'),
            ([{**reasoning, 'encrypted_content': 'x'}], 'invalid_reasoning_handle'),
            ([{**reasoning, 'status': 'in_progress'}], 'invalid_request'),
        )
        for items, code in cases:
            with self.subTest(items=items):
                with self.assertRaises(RequestRefused) as caught:
                    _parse(_raw(_body(input=items)), vault)
                self.assertEqual(caught.exception.code, code)


class InterruptedAnswerTests(unittest.TestCase):
    """OpenCode keeps the reasoning of an interrupted answer and sends it back with every later question."""

    def setUp(self):
        self.vault = sp.ReasoningVault()

    def interrupted(self, *, thought_done):
        projector = sp.SessionStreamProjector(model=MODEL, local_response_id='resp_local', vault=self.vault)
        item = {'type': 'reasoning', 'id': 'rs_up', 'summary': []}
        frames = _feed_all(projector, _created(),
                           {'type': 'response.output_item.added', 'output_index': 0, 'item': item})
        if thought_done:
            frames = _feed_all(projector, {'type': 'response.output_item.done', 'output_index': 0,
                                           'item': {**item, 'encrypted_content': 'cipher', 'status': 'completed'}})
        sent = json.loads(frames[-1].split(b'data: ', 1)[1])['item']
        return {'type': 'reasoning', 'id': sent['id'], 'summary': [{'type': 'summary_text', 'text': 'half a thought'}],
                'encrypted_content': sent.get('encrypted_content')}

    def ask(self, reasoning, **fields):
        items = [{'role': 'user', 'content': 'first'}, reasoning, {'role': 'assistant', 'content': 'half an answer'},
                 {'role': 'user', 'content': 'next'}]
        return _parse(_raw(_body(input=items, **fields)), self.vault).body

    def test_later_questions_leave_the_interrupted_reasoning_out(self):
        for thought_done in (True, False):
            with self.subTest(thought_done=thought_done):
                reasoning = self.interrupted(thought_done=thought_done)
                self.assertEqual(reasoning['encrypted_content'] is not None, thought_done)
                for _ in range(2):
                    body = self.ask(reasoning)
                    self.assertEqual([item['content'] for item in body['input']], ['first', 'half an answer', 'next'])
                    self.assertNotIn('half a thought', json.dumps(body))
                    self.assertNotIn('cipher', json.dumps(body))

    def test_a_handle_of_a_wrong_form_is_refused(self):
        done = self.interrupted(thought_done=True)
        for handle in (sp.HANDLE_PREFIX + 'x', 'cipher', '', 7):
            with self.subTest(handle=handle), self.assertRaises(RequestRefused) as caught:
                self.ask({**done, 'encrypted_content': handle})
            self.assertEqual(caught.exception.code, 'invalid_reasoning_handle')
        with self.assertRaises(RequestRefused):
            _parse(_raw(_body(input=[done])), self.vault)

    def test_another_session_leaves_the_interrupted_reasoning_out(self):
        for thought_done in (True, False):
            with self.subTest(thought_done=thought_done):
                reasoning = self.interrupted(thought_done=thought_done)
                self.vault = sp.ReasoningVault()
                self.assertEqual(len(self.ask(reasoning)['input']), 3)

    def test_an_answer_that_the_host_completed_after_the_interruption(self):
        # Esc during the thinking, then a tool call: nothing more is written to OpenCode until the answer is complete,
        # so the host completes it and keeps the key, but OpenCode never saw the handle.
        projector = sp.SessionStreamProjector(model=MODEL, local_response_id='resp_local', vault=self.vault,
                                              allowed_tools=frozenset({'read'}))
        item = {'type': 'reasoning', 'id': 'rs_up', 'summary': []}
        added = _feed_all(projector, _created(),
                          {'type': 'response.output_item.added', 'output_index': 0, 'item': item})[-1]
        done = _feed_all(projector, {'type': 'response.output_item.done', 'output_index': 0,
                                     'item': {**item, 'encrypted_content': 'cipher', 'status': 'completed'}})[-1]
        _feed_all(projector, _call(1), _call(1, done=True), _completed({**item, 'type': 'reasoning'}, _tool()))
        projector.finalize()
        without, complete = (json.loads(frame.split(b'data: ', 1)[1])['item'] for frame in (added, done))
        for reasoning in ({'type': 'reasoning', 'id': without['id'], 'encrypted_content': None},
                          {'type': 'reasoning', 'id': without['id']}):
            body = self.ask(reasoning)
            self.assertEqual([entry['content'] for entry in body['input']], ['first', 'half an answer', 'next'])
        known = {'type': 'reasoning', 'id': complete['id'], 'encrypted_content': complete['encrypted_content']}
        self.assertEqual(self.ask(known)['input'][1]['encrypted_content'], 'cipher')

    def test_an_item_whose_key_was_dropped_is_left_out(self):
        self.vault = sp.ReasoningVault(max_entries=1)
        local, handle = self.vault.store('rs_up', 'cipher', MODEL)
        reasoning = {'type': 'reasoning', 'id': local, 'encrypted_content': handle}
        self.assertEqual(self.ask(reasoning)['input'][1]['encrypted_content'], 'cipher')
        self.vault.store('rs_two', 'cipher2', MODEL)
        self.assertEqual(len(self.ask(reasoning)['input']), 3)


OPENCODE_IMAGE = ('ghcr.io/anomalyco/opencode:2.3.0'
                  '@sha256:998e3e184c650e603d8bacb5cbeaeb090837078262c25521a7136b0375d2b652')
# How the real OpenCode of that image sends a conversation to us, recorded with our own configuration.
# Only kinds and fields.
OPENCODE_ITEMS = {
    'user': {'role': 'user', 'content': [{'type': 'input_text'}]},
    'answer': {'type': 'message', 'role': 'assistant', 'id': 'msg_local_1', 'status': 'completed',
               'content': [{'type': 'output_text'}]},
    'thought': {'type': 'reasoning', 'summary': []},
    'seen thought': {'type': 'reasoning', 'summary': [{'type': 'summary_text', 'text': 'half a thought'}]},
    'call': {'type': 'function_call', 'id': 'fc_local_2', 'call_id': ..., 'name': 'read', 'arguments': '{}'},
    'result': {'type': 'function_call_output', 'call_id': ..., 'output': ...},
}
# The same after a change of model or account, or after Esc: then OpenCode leaves out our name of the item.
OPENCODE_ITEMS |= {f'{kind} without a name': {key: value for key, value in OPENCODE_ITEMS[kind].items() if key != 'id'}
                   for kind in ('answer', 'call')}
TOOL_TURN = 'user, old thought, call, result, old thought, answer'
# What OpenCode sends after a new start of oc-sandbox. "old" is a thought of an earlier start, "new" one of this start.
CONTINUED = {
    'the first question': f'{TOOL_TURN}, user',
    'the next question': f'{TOOL_TURN}, user, new thought, answer, user',
    '/compact': f'{TOOL_TURN}, user, user',
    'after Esc in an answer': 'user, old seen thought, answer without a name, user',
    'after Esc in a thought': f'{TOOL_TURN}, user, user',
    'after another GPT model': 'user, old thought, answer, user, answer without a name, user',
    'another GPT model first, then back':
        'user, old thought, answer, user, answer without a name, user, new thought, answer, user',
    'a long task in the earlier start':
        'user' + ', old thought, call, result' * 100 + ', answer, user, new thought, answer, user',
    'thoughts of two earlier starts':
        'user, old thought, answer, user, older thought, answer, user, new thought, answer, user',
}


class ContinuedConversationTests(unittest.TestCase):
    """OpenCode keeps a conversation when oc-sandbox ends, with our handles in it.

    The host then no longer has what they stand for.
    """

    def setUp(self):
        self.vaults = {'older': sp.ReasoningVault(), 'old': sp.ReasoningVault(), 'new': sp.ReasoningVault()}
        self.calls = 0

    def item(self, words, place):
        """One item in OpenCode's form, with a text of its own, so that a lost or moved one is noticed."""
        start, _, kind = words.partition(' ')
        vault = self.vaults.get(start)
        item = json.loads(json.dumps(OPENCODE_ITEMS[kind if vault else words], default=lambda _: f'text {place}'))
        if vault:
            item['id'], item['encrypted_content'] = vault.store(
                f'rs_up_{start}_{place}', f'cipher_{start}_{place}', MODEL)
        elif 'content' in item:
            item['content'][0]['text'] = f'text {place}'
        elif 'call_id' in item:
            self.calls += item['type'] == 'function_call'
            item['call_id'] = f'call_{self.calls}'
        return item

    def conversation(self, history):
        return [self.item(words, place) for place, words in enumerate(history.split(', '))]

    def sent(self, items, vault=None):
        parsed = _parse(_raw(_body(input=items)), vault or self.vaults['new'])
        self.assertEqual(parsed.reasoning_left_out, len(items) - len(parsed.body['input']))
        return parsed.body['input']

    def expected(self, items):
        """All items in their order without the thoughts of earlier starts, and without our own names."""
        known = {}
        for handle, entry in self.vaults['new']._entries.items():
            known[handle] = {'type': 'reasoning', 'id': entry.upstream_item_id, 'encrypted_content': entry.ciphertext}
        for item in items:
            if item.get('type') != 'reasoning':
                yield {'type': 'message', **{key: value for key, value in item.items() if key != 'id'}}
            elif item['encrypted_content'] in known:
                yield {**known[item['encrypted_content']], 'summary': item['summary']}

    def test_the_forms_are_those_of_the_opencode_that_we_start(self):
        """If this fails, record the forms again with the new OpenCode before you change the name here."""
        templates = Path(__file__).resolve().parents[1] / 'oc_remote' / 'templates.py'
        self.assertIn(OPENCODE_IMAGE, templates.read_text(encoding='utf-8'))

    def test_a_conversation_goes_on_after_a_new_start(self):
        for name, history in CONTINUED.items():
            with self.subTest(name):
                self.setUp()
                items = self.conversation(history)
                sent = self.sent(items)
                self.assertEqual(sent, list(self.expected(items)))
                self.assertEqual(sum(item['type'] == 'reasoning' for item in sent), history.count('new thought'))
                for trace in (sp.HANDLE_PREFIX, 'cipher_old', 'rs_up_old', 'rs_local', 'half a thought'):
                    self.assertNotIn(trace, json.dumps(sent))

    def test_within_one_start_every_kept_thought_is_sent(self):
        for name, history in CONTINUED.items():
            with self.subTest(name):
                self.setUp()
                history = history.replace('older ', 'new ').replace('old ', 'new ')
                items = self.conversation(history)
                sent = self.sent(items)
                self.assertEqual(sent, list(self.expected(items)))
                self.assertEqual(sum(item['type'] == 'reasoning' for item in sent), history.count('thought'))

    def test_an_old_thought_that_never_got_a_handle_is_left_out(self):
        items = self.conversation('user, old thought, answer, user')
        for field in ({'encrypted_content': None}, {}):
            with self.subTest(field=field):
                items[1] = {key: value for key, value in items[1].items() if key != 'encrypted_content'} | field
                self.assertEqual(self.sent(items), list(self.expected([items[0], *items[2:]])))

    def test_a_thought_of_another_account_is_left_out_and_never_looked_up(self):
        """Each account of a start has a store of its own. OpenCode leaves these out itself, so this is invented."""
        items = self.conversation('user, new thought, answer, user')
        for account in ('old', 'older'):
            self.assertEqual(self.sent(items, self.vaults[account]), list(self.expected([items[0], *items[2:]])))

    def test_an_old_and_a_new_thought_may_have_the_same_name(self):
        items = self.conversation('user, old thought, answer, user, new thought, answer, user')
        self.assertEqual(items[1]['id'], items[4]['id'])
        self.assertEqual([item.get('encrypted_content') for item in self.sent(items)],
                         [None, None, None, 'cipher_new_4', None, None])

    def test_only_the_oldest_thought_is_left_out_when_the_store_is_full(self):
        items = self.conversation('user' + ', new thought' * (sp.MAX_VAULT_ENTRIES + 1) + ', answer, user')
        self.assertEqual(self.sent(items), list(self.expected(items)))
        self.assertEqual([item.get('encrypted_content') for item in self.sent(items)][:2], [None, 'cipher_new_2'])
        self.assertEqual(len(self.sent(items)), len(items) - 1)

    def test_a_thought_that_was_cut_off_is_left_out_in_every_state(self):
        items = self.conversation('user, old seen thought, answer, user')
        for fields in ({'status': None}, {'status': 'in_progress'}, {'status': 'incomplete'}, {'status': 'completed'},
                       {'content': [{'type': 'reasoning_text', 'text': 'half a thought'}]}):
            with self.subTest(fields=fields):
                sent = self.sent([items[0], {**items[1], **fields}, *items[2:]])
                self.assertEqual(sent, list(self.expected([items[0], *items[2:]])))

    def test_size_and_number_are_checked_before_anything_is_left_out(self):
        user, thought = {'role': 'user', 'content': 'hi'}, {'type': 'reasoning', 'id': 'rs_local_1'}
        self.assertEqual(len(self.sent([thought] * (sp.MAX_INPUT_ITEMS - 1) + [user])), 1)
        with self.assertRaises(RequestRefused):
            self.sent([thought] * sp.MAX_INPUT_ITEMS + [user])
        part = {'type': 'summary_text', 'text': ''}
        self.assertEqual(len(self.sent([{**thought, 'summary': [part] * sp.MAX_CONTENT_PARTS}, user])), 1)
        with self.assertRaises(RequestRefused):
            self.sent([{**thought, 'summary': [part] * (sp.MAX_CONTENT_PARTS + 1)}, user])

        def padded(size):
            return [{**thought, 'summary': [{**part, 'text': 'x' * size}]}, user]
        room = sp.MAX_INTERACTIVE_BODY - len(json.dumps(_body(input=padded(0))).encode())
        self.assertEqual(len(_parse(_raw(json.dumps(_body(input=padded(room))).encode())).body['input']), 1)
        with self.assertRaises(RequestRefused) as caught:
            _parse(_raw(json.dumps(_body(input=padded(room + 1))).encode()))
        self.assertEqual(caught.exception.code, 'request_too_large')

    def test_an_old_thought_is_checked_like_every_other_before_it_is_left_out(self):
        items = self.conversation('user, old thought, answer, user')
        wrong_fields = ({'extra': 1}, {'id': 'bad id'}, {'id': None}, {'summary': 'x'}, {'status': 'other'},
                        {'status': ['completed']}, {'summary': [{'type': 'other', 'text': 'x'}]})
        wrong_handles = (7, '', 'cipher', *(sp.HANDLE_PREFIX + rest for rest in (
            '', 'x' * 31, 'x' * 33, 'x' * 32 + '\n', 'x' * 31 + '.')))
        cases = [(changes, 'invalid_request') for changes in wrong_fields]
        cases += [({'encrypted_content': handle}, 'invalid_reasoning_handle') for handle in wrong_handles]
        for changes, code in cases:
            with self.subTest(changes=changes), self.assertRaises(RequestRefused) as caught:
                self.sent([items[0], {**items[1], **changes}, *items[2:]])
            self.assertEqual(caught.exception.code, code)

    def test_a_kept_thought_goes_only_with_its_own_name_and_model(self):
        items = self.conversation('user, new thought, answer, user, new thought, answer, user')
        for changes in ({'id': items[4]['id']}, {'id': 'rs_local_9'},
                        {'encrypted_content': items[4]['encrypted_content']}):
            with self.subTest(changes=changes), self.assertRaises(RequestRefused) as caught:
                self.sent([items[0], {**items[1], **changes}, *items[2:]])
            self.assertEqual(caught.exception.code, 'invalid_reasoning_handle')
        with patch(f'{__name__}.MODELS', MODELS | {'gpt-y'}), self.assertRaises(RequestRefused) as caught:
            _parse(_raw(_body(input=items, model='gpt-y')), self.vaults['new'])
        self.assertEqual(caught.exception.code, 'invalid_reasoning_handle')

    def test_a_conversation_with_nothing_else_in_it_is_refused(self):
        with self.assertRaises(RequestRefused):
            self.sent(self.conversation('old thought'))


class SafetyScanTests(unittest.TestCase):
    def aborted(self, code, call, *args, **kwargs):
        with self.assertRaises(StreamAborted) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_signals_anywhere_in_an_event_abort_the_stream(self):
        sp._scan_global_safety({1: True, 'list': [1, [None], {'refusal': None}], 'moderation': None, 'metadata': {}})
        sp._scan_global_safety(5)
        sp._scan_global_safety({'openai_chatgpt_moderation_metadata': {'presentation': 'inline'}})
        for event, code in (({'Guardian': 1}, 'metadata_guardian'), ({'safety_buffering': True}, 'safety_buffering'),
                            ({'type': 'safety_buffering'}, 'safety_buffering'), ({'flagged': None}, 'safety_signal'),
                            ({'openai_verification_recommendation': ['x']}, 'metadata_review'),
                            ({'error': {}}, 'safety_signal'), ({'content_moderation': {}}, 'metadata_moderation'),
                            ({'metadata': {'other': 1}}, 'metadata_fields'), ({'x': [[{'blocked': True}]]}, 'safety_signal')):
            with self.subTest(event=event):
                self.aborted(code, sp._scan_global_safety, event)
        deep = current = {}
        for _ in range(sp.MAX_SCAN_DEPTH + 1):
            current['x'] = current = {}
        self.aborted('safety_scan_limit', sp._scan_global_safety, deep)

    def test_moderation_metadata_has_strict_shapes(self):
        ok_entry = {'is_blocked': False, 'category': 'c', 'score': 0.1, 'category_flags': {'hate': False},
                    'category_scores': {'hate': 0.2}, 'results': [{'label': 'x'}]}
        sp._validate_moderation_root({'presentation': 'inline', 'schema_version': 1,
                                      'prompt': {'outputs': [ok_entry], 'protection_type': 'p'},
                                      'generation': {'classifier-1': {'is_blocked': False}, 'other': None},
                                      'response': {}})
        bad_roots = (
            [], {'other': 1}, {'presentation': 'banner'}, {'schema_version': 2}, {'schema_version': True},
            {'response': {'x': 1}}, {'prompt': []}, {'prompt': {f'k{i}': {} for i in range(17)}},
            {'prompt': {'Bad Name': {}}}, {'prompt': {'c': []}}, {'prompt': {'c': {'other': 1}}},
            {'prompt': {'is_blocked': True}}, {'prompt': {'protection_type': ''}}, {'prompt': {'outputs': 'x'}},
            {'prompt': {'outputs': [{'is_blocked': True}]}}, {'prompt': {'outputs': [{'is_blocked': False, 'bad': 1}]}},
            {'prompt': {'outputs': [{**ok_entry, 'category': 7}]}}, {'prompt': {'outputs': [{**ok_entry, 'score': 2}]}},
            {'prompt': {'outputs': [{**ok_entry, 'category_flags': []}]}},
            {'prompt': {'outputs': [{**ok_entry, 'category_flags': {'hate': True}}]}},
            {'prompt': {'outputs': [{**ok_entry, 'category_scores': []}]}},
            {'prompt': {'outputs': [{**ok_entry, 'category_scores': {'hate': 'x'}}]}},
            {'prompt': {'outputs': [{**ok_entry, 'results': [{'is_blocked': True}]}]}},
            {'prompt': {'outputs': [{**ok_entry, 'results': [{'results': [{'results': [{}]}]}]}]}},
        )
        for root in bad_roots:
            with self.subTest(root=root):
                self.aborted('metadata_moderation', sp._validate_moderation_root, root)

    def test_metadata_events_must_name_the_active_response(self):
        event = {'type': 'response.metadata', 'response_id': 'r', 'sequence_number': 0, 'metadata': {}}
        sp._validate_metadata_event(event, 'r')
        for changed, active in (({}, None), ({'response_id': 'x'}, 'r'), ({'sequence_number': -1}, 'r'),
                                ({'sequence_number': '1'}, 'r'), ({'metadata': []}, 'r'), ({'extra': 1}, 'r')):
            with self.subTest(changed=changed):
                self.aborted('metadata_envelope', sp._validate_metadata_event, {**event, **changed}, active)
        self.aborted('metadata_envelope', sp._validate_metadata_dict, [])
        self.aborted('metadata_review', sp._validate_metadata_dict, {'openai_verification_recommendation': ['x']})


class FormattingTests(unittest.TestCase):
    def test_framing_helpers(self):
        self.assertEqual(sp.encode_chunk(b''), b'')
        self.assertEqual(sp.encode_chunk(b'abc'), b'3\r\nabc\r\n')
        self.assertTrue(sp.format_error_response(418, 'x', 'y').startswith(b'HTTP/1.1 418 Error\r\n'))
        self.assertIn(b'"id":"m"', sp.format_models_response(('m',)))
        self.assertIn(b'Transfer-Encoding: chunked', sp.sse_response_headers())


def _projector(tools=('read',)):
    return sp.SessionStreamProjector(model=MODEL, local_response_id='resp_local', vault=sp.ReasoningVault(),
                                     allowed_tools=frozenset(tools))


def _created(**response):
    return {'type': 'response.created', 'response': {'id': 'resp_up', **response}}


def _call(index=0, *, done=False, **item):
    call = {'type': 'function_call', 'id': 'fc_up', 'call_id': 'call_1', 'name': 'read', 'arguments': '{}', **item}
    kind = 'response.output_item.done' if done else 'response.output_item.added'
    return {'type': kind, 'output_index': index, 'item': call}


def _completed(*output, usage=(3, 1)):
    return {'type': 'response.completed', 'response': {
        'id': 'resp_up', 'status': 'completed', 'output': list(output),
        'usage': {'input_tokens': usage[0], 'output_tokens': usage[1], 'total_tokens': sum(usage)}}}


def _tool(**changes):
    return {'type': 'function_call', 'id': 'fc_up', 'call_id': 'call_1', 'name': 'read', 'arguments': '{}', **changes}


def _feed_all(projector, *events):
    frames = []
    for event in events:
        frames += projector.feed(event)
    return frames


class ProjectorLifecycleTests(unittest.TestCase):
    def aborted(self, code, *events, projector=None, finalize=False):
        projector = projector or _projector()
        with self.assertRaises(StreamAborted) as caught:
            _feed_all(projector, *events)
            if finalize:
                projector.finalize()
        self.assertEqual(caught.exception.code, code)

    def test_a_streamed_answer_and_a_tool_call_are_projected_and_released_on_finalize(self):
        projector = _projector()
        frames = _feed_all(
            projector, _created(), {'type': 'ping'},
            {'type': 'response.metadata', 'response_id': 'resp_up', 'sequence_number': 1, 'metadata': {}},
            {'type': 'response.in_progress', 'response': {'id': 'resp_up', 'usage': {'input_tokens': 1}}},
            {'type': 'response.output_item.added', 'item': {'type': 'message', 'id': 'msg_up', 'phase': 'final_answer',
                                                            'content': []}},
            {'type': 'response.content_part.added', 'item_id': 'msg_up', 'content_index': 0,
             'part': {'type': 'output_text', 'text': ''}},
            {'type': 'response.output_text.delta', 'item_id': 'msg_up', 'delta': 'hi'},
            {'type': 'response.output_text.done', 'item_id': 'msg_up', 'text': 'hi'},
            _call(1), {'type': 'response.function_call_arguments.delta', 'output_index': 1, 'call_id': 'call_1',
                       'name': 'read', 'item_id': 'fc_up', 'delta': '{}'},
            {'type': 'response.function_call_arguments.done', 'output_index': 1, 'arguments': '{}'},
            _call(1, done=True),
            _completed({'type': 'message', 'id': 'msg_up', 'status': 'completed',
                        'content': [{'type': 'output_text', 'text': 'hi'}]}, _tool()))
        self.assertEqual(len(frames), 6)
        released = projector.finalize()
        self.assertEqual(len(released), 5)
        self.assertEqual((projector.usage, projector.tool_calls, projector.metadata_checked), ((3, 1, 4), 1, 1))
        self.assertEqual((projector.streamed_assistant_text, projector.completed_assistant_text), ('hi', 'hi'))
        self.assertNotIn(b'resp_up', b''.join(frames + released))

    def test_events_are_bounded_labelled_and_ordered(self):
        cases = (
            ('invalid_event', ('x',)),
            ('invalid_event_label', ({'type': 'Bad Label'},)),
            ('invalid_event_label', ({'type': 7},)),
            ('provider_response_failed', ({'type': 'response.failed'},)),
            ('provider_error', ({'type': 'error'},)),
            ('unsupported_event', ({'type': 'response.audio.delta'},)),
            ('unsupported_event', ({'type': 'response.other'},)),
            ('missing_response_created', ({'type': 'response.in_progress'},)),
            ('duplicate_response_created', (_created(), _created())),
            ('invalid_response_id', ({'type': 'response.created', 'response': {'id': 'bad id'}},)),
            ('invalid_response_id', ({'type': 'response.created', 'response': 'x'},)),
            ('invalid_response_envelope', (_created(status='failed'),)),
            ('invalid_response_envelope', (_created(output='x'),)),
            ('premature_tool_call', (_created(output=[_tool()]),)),
            ('response_id_mismatch', (_created(), {'type': 'response.queued', 'response': {'id': 'other'}})),
            ('response_id_mismatch', (_created(), {'type': 'response.output_text.delta', 'response_id': 'x',
                                                   'delta': 'a'})),
            ('response_id_mismatch', (_created(), {**_call(), 'response_id': 'x'})),
            ('invalid_completed', (_created(), {'type': 'response.completed', 'response': {'id': 'resp_up'}})),
            ('stream_bounds', (_created(), _completed(), {'type': 'ping'})),
        )
        for code, events in cases:
            with self.subTest(code=code, events=events):
                self.aborted(code, *events)
        projector = _projector()
        with unittest.mock.patch.object(sp, 'MAX_INTERACTIVE_EVENTS', 1):
            self.aborted('stream_bounds', _created(), {'type': 'ping'}, projector=projector)

    def test_items_and_parts_are_projected_strictly(self):
        message = {'type': 'message', 'content': []}
        cases = (
            ('invalid_item', {'item': 'x'}),
            ('unsupported_item_type', {'item': {'type': 'web_search_call'}}),
            ('invalid_item', {'item': {**message, 'role': 'user'}}),
            ('invalid_item', {'item': {**message, 'phase': 'other'}}),
            ('invalid_item_id', {'item': {**message, 'id': 'bad id'}}),
            ('invalid_content_part', {'item': {**message, 'content': [7]}}),
            ('invalid_content_part', {'item': {**message, 'content': [{'type': 'output_text', 'text': 7}]}}),
            ('invalid_content_part', {'item': {**message, 'content': [{'type': 'refusal', 'refusal': 7}]}}),
            ('unsupported_content_part', {'item': {**message, 'content': [{'type': 'image'}]}}),
            ('invalid_index', {'item': message, 'output_index': 99}),
            ('invalid_function_call', {'item': _tool(status='weird'), 'output_index': 0}),
            ('invalid_function_call', {'item': _tool(call_id='bad id'), 'output_index': 0}),
            ('unauthorized_tool_call', {'item': _tool(name='write'), 'output_index': 0}),
            ('invalid_index', {'item': _tool()}),
            ('invalid_reasoning_item', {'item': {'type': 'reasoning', 'id': 'bad id'}}),
            ('invalid_reasoning_item', {'item': {'type': 'reasoning', 'id': 'rs', 'status': 'incomplete'}}),
            ('invalid_reasoning_item', {'item': {'type': 'reasoning', 'id': 'rs', 'summary': 'x'}}),
            ('invalid_reasoning_item', {'item': {'type': 'reasoning', 'id': 'rs', 'summary': [{'type': 'x'}]}}),
        )
        for code, event in cases:
            with self.subTest(code=code, event=event):
                self.aborted(code, _created(), {'type': 'response.output_item.added', **event})
        frames = _feed_all(_projector(), _created(), {'type': 'response.output_item.added', 'item': {
            **message, 'content': [{'type': 'refusal', 'refusal': 'no'}]}})
        self.assertIn(b'"refusal":"no"', frames[1])
        frames = _feed_all(_projector(), _created(), {'type': 'response.output_item.added', 'item': {
            'type': 'reasoning', 'id': 'rs', 'summary': [{'type': 'summary_text', 'text': 's'}]}})
        self.assertIn(b'"summary":[{"type":"summary_text","text":"s"}]', frames[1])

    def test_unreachable_projection_defences_still_refuse(self):
        # Every allowed kind and envelope is routed before these checks; they guard future routing changes.
        projector = _projector()
        projector.feed(_created())
        for call, code in ((lambda: projector._project_response_envelope('x', allow_vault=False),
                            'invalid_response_envelope'),
                           (lambda: projector._project_stream_event('response.other', {}), 'unsupported_event')):
            with self.subTest(code=code), self.assertRaises(StreamAborted) as caught:
                call()
            self.assertEqual(caught.exception.code, code)

    def test_a_repeated_identical_ciphertext_reuses_its_handle(self):
        projector = _projector(())
        reasoning = {'type': 'response.output_item.done', 'item': {'type': 'reasoning', 'id': 'rs_up',
                                                                   'encrypted_content': 'c1'}}
        first, second = (_feed_all(projector, _created(), reasoning), projector.feed(reasoning))
        self.assertEqual(json.loads(first[1].split(b'data: ')[1])['item']['encrypted_content'],
                         json.loads(second[0].split(b'data: ')[1])['item']['encrypted_content'])

    def test_parts_without_an_item_and_completions_without_usage_are_projected(self):
        projector = _projector()
        frames = _feed_all(projector, _created(), {'type': 'response.content_part.done',
                                                   'part': {'type': 'output_text', 'text': 'x'}},
                           _call(0), {'type': 'response.completed', 'response': {
                               'id': 'resp_up', 'status': 'completed', 'output': [_tool()]}})
        self.assertNotIn(b'item_id', frames[1])
        self.assertIsNone(projector.usage)
        self.assertEqual(len(projector.finalize()), 2)

    def test_inconsistent_usage_is_not_reported(self):
        completed = _completed()
        completed['response']['usage']['total_tokens'] = 9
        projector = _projector()
        _feed_all(projector, _created(), completed)
        self.assertIsNone(projector.usage)

    def test_reasoning_ciphertext_is_staged_once_and_committed_on_finalize(self):
        projector = _projector(())
        reasoning = {'type': 'reasoning', 'id': 'rs_up', 'encrypted_content': 'c1', 'status': 'completed',
                     'summary': None}
        _feed_all(projector, _created(), {'type': 'response.output_item.done', 'item': reasoning},
                  {'type': 'response.reasoning_summary_part.added', 'item_id': 'rs_up', 'summary_index': 0,
                   'part': {'type': 'summary_text', 'text': 's'}},
                  {'type': 'response.reasoning_summary_text.delta', 'item_id': 'rs_up', 'delta': 's'},
                  {'type': 'response.reasoning_text.done', 'item_id': 'rs_up', 'text': 't', 'content_index': 0},
                  _completed({'type': 'reasoning', 'id': 'rs_up'}))
        projector.finalize()
        handle = next(iter(projector.vault._entries))
        self.assertEqual(projector.vault.resolve(handle, 'rs_local_1', MODEL), ('rs_up', 'c1'))
        for code, events in (
            ('reasoning_ciphertext_mismatch', ({'type': 'response.output_item.done', 'item': reasoning},
                                               {'type': 'response.output_item.done',
                                                'item': {**reasoning, 'encrypted_content': 'c2'}})),
            ('invalid_reasoning_ciphertext', ({'type': 'response.output_item.done',
                                               'item': {**reasoning, 'encrypted_content': 'a b'}},)),
            ('missing_reasoning_item_id', ({'type': 'response.reasoning_text.delta', 'delta': 'x'},)),
            ('invalid_item_id', ({'type': 'response.reasoning_text.delta', 'item_id': 'bad id', 'delta': 'x'},)),
            ('unknown_reasoning_item_id', ({'type': 'response.reasoning_text.delta', 'item_id': 'rs_x', 'delta': 'x'},)),
            ('invalid_reasoning_item', ({'type': 'response.output_item.done', 'item': reasoning},
                                        {'type': 'response.reasoning_summary_part.done', 'item_id': 'rs_up',
                                         'part': {'type': 'other'}})),
            ('invalid_reasoning_item', ({'type': 'response.output_item.done', 'item': reasoning},
                                        {'type': 'response.reasoning_text.delta', 'item_id': 'rs_up', 'delta': 7})),
        ):
            with self.subTest(code=code):
                self.aborted(code, _created(), *events, projector=_projector(()))
        projector = _projector(())
        _feed_all(projector, _created(), {'type': 'response.output_item.done', 'item': reasoning})
        frames = projector.feed(_completed({'type': 'reasoning', 'id': 'rs_up'}))
        self.assertEqual(frames, [])
        self.assertIn(b'oc_rs_', b''.join(projector.finalize()))

    def test_text_and_part_events_are_validated(self):
        for code, event in (
            ('invalid_delta', {'type': 'response.output_text.delta', 'delta': 7}),
            ('invalid_delta', {'type': 'response.refusal.done', 'refusal': 7}),
            ('invalid_index', {'type': 'response.output_text.delta', 'delta': 'x', 'content_index': -1}),
            ('invalid_index', {'type': 'response.output_text.delta', 'delta': 'x', 'output_index': 'a'}),
            ('invalid_item_id', {'type': 'response.output_text.delta', 'delta': 'x', 'item_id': 'bad id'}),
            ('invalid_content_part', {'type': 'response.content_part.done', 'part': 'x'}),
        ):
            with self.subTest(code=code):
                self.aborted(code, _created(), event)
        frames = _feed_all(_projector(), _created(), {'type': 'response.refusal.delta', 'delta': 'no', 'item_id': 'm'})
        self.assertIn(b'"item_id":"item_local_1"', frames[1])


class ProjectorToolTests(unittest.TestCase):
    def aborted(self, code, *events, tools=('read',), finalize=True):
        projector = _projector(tools)
        with self.assertRaises(StreamAborted) as caught:
            _feed_all(projector, _created(), *events)
            if finalize:
                projector.finalize()
        self.assertEqual(caught.exception.code, code)

    def args(self, kind='delta', index=0, **fields):
        key = 'delta' if kind == 'delta' else 'arguments'
        return {'type': f'response.function_call_arguments.{kind}', 'output_index': index, key: '{}', **fields}

    def test_argument_events_need_an_allowed_tool_and_a_tool_index(self):
        message = {'type': 'response.output_item.added', 'output_index': 0, 'item': {'type': 'message', 'content': []}}
        for code, events, tools in (
            ('unauthorized_tool_call', (self.args(),), ()),
            ('tool_call_mismatch', (message, self.args()), ('read',)),
            ('invalid_function_call', (self.args(delta=7),), ('read',)),
            ('invalid_function_call', (self.args(call_id='bad id'),), ('read',)),
            ('invalid_function_call', (self.args(name='bad name'),), ('read',)),
            ('unauthorized_tool_call', (self.args(name='write'),), ('read',)),
            ('tool_call_mismatch', (self.args('done'), self.args('done')), ('read',)),
            ('tool_call_mismatch', (_call(), _call()), ('read',)),
            ('tool_call_mismatch', (message, _call()), ('read',)),
            ('tool_call_mismatch', (_call(), message), ('read',)),
            ('tool_call_mismatch', (self.args(), message), ('read',)),
        ):
            with self.subTest(code=code, events=events):
                self.aborted(code, *events, tools=tools, finalize=False)

    def test_buffered_tool_frames_must_match_the_completed_call(self):
        refusal = {'type': 'message', 'content': [{'type': 'refusal', 'refusal': 'no'}]}
        cases = (
            ('missing_completed', ()),
            ('invalid_function_call', (_completed(_tool(status='in_progress')),)),
            ('tool_call_with_refusal', (_completed(refusal, _tool()),)),
            ('tool_call_mismatch', ({'type': 'response.output_item.added', 'output_index': 0,
                                     'item': {'type': 'message', 'content': []}}, _completed(_tool()))),
            ('tool_call_mismatch', (_call(1), _completed(_tool()))),
            ('tool_call_mismatch', (_call(0, call_id='call_2'), _completed(_tool()))),
            ('tool_call_mismatch', (_call(0, id='fc_other'), _completed(_tool()))),
            ('tool_call_mismatch', (_call(0, arguments='{"a"'), _completed(_tool()))),
            ('tool_call_mismatch', (_call(0, done=True, arguments='{"a": 1}'), _completed(_tool()))),
            ('tool_call_mismatch', (_call(1, done=True), _completed(_tool()))),
            ('tool_call_mismatch', (self.args(index=1), _completed(_tool()))),
            ('tool_call_mismatch', (self.args(call_id='call_2'), _completed(_tool()))),
            ('tool_call_mismatch', (self.args(item_id='fc_other'), _completed(_tool()))),
            ('tool_call_mismatch', (self.args(name='other'), _completed(_tool())), ),
            ('tool_call_mismatch', (self.args(delta='{'), _completed(_tool()))),
            ('tool_call_mismatch', (self.args('done', 1), _completed(_tool()))),
            ('tool_call_mismatch', (self.args('done', arguments='{"a"'), _completed(_tool()))),
            # Without an id on the completed call, the added item and the argument frame still must agree.
            ('tool_call_mismatch', (_call(0, id='fc_a'), self.args('done', item_id='fc_b'), _completed(_tool(id=None)))),
        )
        for code, events in cases:
            with self.subTest(code=code, events=events):
                tools = ('read', 'other') if any(event.get('name') == 'other' for event in events) else ('read',)
                self.aborted(code, *events, tools=tools)

    def test_buffered_frames_are_bounded(self):
        with unittest.mock.patch.object(sp, 'MAX_BUFFERED_TOOL_BYTES', 10):
            self.aborted('buffered_tool_limit', _call(), finalize=False)

    def test_a_tool_call_without_ids_on_its_argument_frames_is_released(self):
        projector = _projector()
        _feed_all(projector, _created(), _call(0, arguments=''), self.args(), self.args('done'),
                  _completed(_tool(id=None)))
        self.assertEqual(len(projector.finalize()), 4)




# Unix socket paths must fit in 108 bytes, so their scratch directories never follow a long TMPDIR.
SHORT_TMP = '/tmp'  # NOSONAR(S5443): each scratch directory is a private mkdtemp leaf.


def _scratch(test):
    directory = TemporaryDirectory(dir=SHORT_TMP)
    test.addCleanup(directory.cleanup)
    path = Path(directory.name)
    path.chmod(0o700)
    return path


def _lease(test, root):
    """An active grant whose lifetime is exclusively locked, as the host owner holds it."""
    grant = root / 'grant'
    grant.mkdir(mode=0o700)
    (grant / 'lock').touch(mode=0o600)
    (grant / 'lifetime').touch(mode=0o600)
    fd = os.open(grant / 'lifetime', os.O_RDWR | os.O_CLOEXEC)
    test.addCleanup(os.close, fd)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    active = relay_mod.grant_record('inc_' + 'a' * 32, 1, True)
    (grant / 'state').write_bytes(active)
    return relay_mod.Lease(grant, active, time.monotonic_ns() + 60 * 10**9)


class _Conn:
    def __init__(self, events=(), *, active=True, before=True, error=None):
        self.events, self.is_active, self.before, self.error = list(events), active, before, error

    def require_active(self, binding):
        if not self.is_active:
            raise ConnectionError('connection_retired')

    @contextmanager
    def interactive_responses(self, binding, body, before_write, **kwargs):
        if self.error is not None:
            raise self.error
        if self.before:
            before_write()
        yield iter(self.events)


def _pair(test):
    left, right = socket.socketpair()
    test.addCleanup(left.close)
    test.addCleanup(right.close)
    return left, right


class _BrokerCase(unittest.TestCase):
    def setUp(self):
        self.root = _scratch(self)
        self.lease = _lease(self, self.root)
        self.usage = self.root / 'usage'
        self.usage.mkdir(mode=0o700)

    def broker(self, conn=None, *, policy=None, usage=True, **kwargs):
        from dataclasses import replace as _replace
        from oc_providers.ordinary_holds import OrdinaryHoldStore, derive_openai_account_key
        eff_policy = policy if policy is not None else sb.SessionPolicy()
        if eff_policy.request_budget is None and eff_policy.proof_gate is None:
            eff_policy = _replace(eff_policy, request_budget=_l1_test_budget())
        if eff_policy.ordinary_hold_store is None and eff_policy.proof_gate is None and usage:
            eff_policy = _replace(
                eff_policy,
                ordinary_hold_store=OrdinaryHoldStore(self.usage, "openai"),
                account_key=derive_openai_account_key("edge-test-sub"),
            )
        broker = sb.SessionBroker(
            socket_path=self.root / 'provider.sock', relay_proof=b'p' * relay_mod.PROOF_SIZE, worker_token=TOKEN,
            lease=self.lease, connection=conn or _Conn(), binding=object(), models=(MODEL,), profile_label='personal',
            usage_dir=self.usage if usage else None, policy=eff_policy, **kwargs)
        self.addCleanup(broker.close)
        return broker

    @staticmethod
    def listen(broker):
        # Bind the listener and wake pipe the way start() does, but run no accept or watch thread,
        # so the test alone decides which code accepts each queued client. close() releases both.
        broker._listener, broker._socket_id = broker._bind_nonblocking_listener(broker.socket_path)
        broker._wake_r, broker._wake_w = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)


class UsageLogTests(unittest.TestCase):
    def setUp(self):
        self.dir = _scratch(self) / 'state'
        self.dir.mkdir(mode=0o700)
        self.log = self.dir / sb.USAGE_LOG_NAME

    def test_entries_are_appended_and_the_log_is_bounded(self):
        sb.append_session_usage(self.dir, {'a': 1})
        self.assertEqual(self.log.read_bytes(), b'{"a":1}\n')
        with patch.object(sb, 'USAGE_LOG_LIMIT', 12):
            sb.append_session_usage(self.dir, {'b': 2})
        self.assertEqual(self.log.read_bytes(), b'{"b":2}\n')

    def test_an_untrusted_directory_or_log_is_never_written(self):
        sb.append_session_usage(self.dir / 'absent', {'a': 1})
        self.dir.chmod(0o750)
        sb.append_session_usage(self.dir, {'a': 1})
        self.assertFalse(self.log.exists())
        self.dir.chmod(0o700)
        other = self.dir / 'other'
        other.write_bytes(b'x')
        os.link(other, self.log)
        sb.append_session_usage(self.dir, {'a': 1})
        self.assertEqual(self.log.read_bytes(), b'x')
        self.log.unlink()
        self.log.symlink_to(other)
        sb.append_session_usage(self.dir, {'a': 1})
        self.assertEqual(other.read_bytes(), b'x')


class BrokerListenerTests(_BrokerCase):
    def test_closing_waits_for_client_threads_but_not_its_own(self):
        broker = self.broker()
        self.listen(broker)
        release = threading.Event()
        client = threading.Thread(target=release.wait, args=(5,), daemon=True)
        client.start()
        self.addCleanup(client.join, 5)
        threading.Timer(0.05, release.set).start()
        first, _ = _pair(self)
        second, _ = _pair(self)
        with broker._lock:
            broker._clients[first] = client
            broker._clients[second] = threading.current_thread()
        broker.close()
        self.assertFalse(client.is_alive())

    def test_reads_have_a_deadline(self):
        left, _ = _pair(self)
        with self.assertRaisesRegex(TimeoutError, 'timed out'):
            sb._read_exact(left, 1, time.monotonic() - 1)

    def test_a_failed_bind_cleans_up_and_a_failed_start_closes_its_wake_pipe(self):
        broker = self.broker()
        broker._drain_wakeup()
        path = self.root / 'bound.sock'
        with patch.object(Path, 'chmod', side_effect=OSError('chmod')), self.assertRaisesRegex(OSError, 'chmod'):
            broker._bind_nonblocking_listener(path)
        self.assertFalse(path.exists())

        def replaced(target, mode):
            target.unlink()
            target.write_bytes(b'')
            raise OSError('replaced')

        # A path that no longer names the socket it bound is left alone.
        with patch.object(Path, 'chmod', replaced), self.assertRaisesRegex(OSError, 'replaced'):
            broker._bind_nonblocking_listener(path)
        self.assertTrue(path.is_file())
        before = set(os.listdir('/proc/self/fd'))
        broken = sb.SessionBroker(socket_path=self.root / 'absent' / 'p.sock', relay_proof=b'p' * 32,
                                  worker_token=TOKEN, lease=self.lease, connection=_Conn(), binding=object(),
                                  models=(MODEL,), profile_label='x', policy=sb.SessionPolicy(request_budget=_l1_test_budget()))
        with self.assertRaises(OSError):
            broken.start()
        self.assertEqual(set(os.listdir('/proc/self/fd')), before)

    def test_a_proof_gate_with_the_older_drain_signature_is_registered(self):
        registered = []
        gate = types.SimpleNamespace(register_accept_drain=lambda rotate: registered.append(rotate))
        broker = self.broker(policy=sb.SessionPolicy(proof_gate=gate))
        broker.start()
        self.assertEqual(registered, [broker._rotate_listener_locked])

    def test_publication_failure_revokes_even_without_a_listener(self):
        broker = self.broker()
        broker._revoke_listener_on_publication_failure()
        self.assertTrue(broker._revoked.is_set())

    def test_exposure_errors_other_than_a_busy_lock_count_as_mutation(self):
        broker = self.broker()
        for code, mutated in (('exposure_lock_busy', False), ('untrusted_exposure_store', True)):
            with self.subTest(code=code), patch.object(sb.ExposureLedger, 'inspect_hold', side_effect=ExposureError(code)):
                self.assertEqual(broker._exposure_mutated(), mutated)

    def test_a_deselected_profile_revokes_the_session(self):
        broker = self.broker(policy=sb.SessionPolicy(is_selected=lambda: False))
        broker._watch_revocation()
        self.assertTrue(broker._revoked.is_set())

    def test_accept_failures_on_a_replaced_listener_are_not_fatal(self):
        broker = self.broker()
        listener = types.SimpleNamespace(accept=unittest.mock.Mock(side_effect=OSError('gone')), close=lambda: None)
        broker._listener = object()
        self.assertEqual(broker._try_accept_from(listener), (None, False))
        broker._listener = listener
        self.assertEqual(broker._try_accept_from(listener), (None, True))
        broker._listener = None

    def test_late_or_unstartable_peers_are_closed(self):
        broker = self.broker()
        peer, _ = _pair(self)
        broker._stopped.set()
        broker._dispatch_accepted_peer(peer, None)
        self.assertEqual(peer.fileno(), -1)
        broker._stopped.clear()
        peer, _ = _pair(self)
        failing = types.SimpleNamespace(Thread=lambda **kwargs: types.SimpleNamespace(
            start=unittest.mock.Mock(side_effect=RuntimeError)))
        with patch.object(sb, 'threading', failing):
            broker._dispatch_accepted_peer(peer, None)
        self.assertEqual((peer.fileno(), broker._clients), (-1, {}))

    def test_rotation_is_skipped_when_stopped_and_rolled_back_when_the_rename_fails(self):
        broker = self.broker()
        self.listen(broker)
        listener = broker._listener
        broker._stopped.set()
        broker._rotate_listener_locked()
        self.assertIs(broker._listener, listener)
        broker._stopped.clear()
        with patch.object(sb.os, 'replace', side_effect=OSError('rename')), self.assertRaisesRegex(OSError, 'rename'):
            broker._rotate_listener_locked()
        self.assertIs(broker._listener, listener)
        self.assertEqual([path.name for path in self.root.iterdir() if path.name.startswith('s.')], [])

        def swapped(source, target):
            Path(source).unlink()
            Path(source).write_bytes(b'')
            raise OSError('swapped')

        with patch.object(sb.os, 'replace', side_effect=swapped), self.assertRaisesRegex(OSError, 'swapped'):
            broker._rotate_listener_locked()
        self.assertEqual(len([path for path in self.root.iterdir() if path.name.startswith('s.')]), 1)

    def test_rotation_drains_the_old_backlog_with_the_gate_snapshot(self):
        arrivals = []
        broker = self.broker(policy=sb.SessionPolicy(proof_gate=types.SimpleNamespace(
            snapshot_arrival=lambda: 'snapshot')))
        self.listen(broker)
        with patch.object(broker, '_dispatch_accepted_peer', lambda peer, arrival: (arrivals.append(arrival),
                                                                                    peer.close())):
            with socket.socket(socket.AF_UNIX) as waiting:
                waiting.connect(str(broker.socket_path))
                broker._rotate_listener_locked()
        self.assertEqual(arrivals, ['snapshot'])

    def test_rotation_stops_draining_once_stopped(self):
        broker = self.broker(policy=sb.SessionPolicy(proof_gate=types.SimpleNamespace(
            snapshot_arrival=lambda: broker._stopped.set())))
        self.listen(broker)
        old = broker._listener
        broker._rotate_listener_locked()
        self.assertEqual(old.fileno(), -1)

    def test_poll_errors_revoke_unless_stopped_or_rotated(self):
        broker = self.broker()
        self.listen(broker)
        listener = broker._listener
        self.assertTrue(broker._handle_poll_events([(listener.fileno(), select.POLLIN)], listener, None))
        self.assertFalse(broker._handle_poll_events([(listener.fileno(), select.POLLERR)], listener, None))
        self.assertTrue(broker._revoked.is_set())
        broken = types.SimpleNamespace(register=unittest.mock.Mock(side_effect=ValueError), poll=lambda timeout: [])
        with patch.object(sb.select, 'poll', return_value=broken):
            broker._revoked.clear()
            self.assertFalse(broker._poll_listener_once())
            self.assertTrue(broker._revoked.is_set())
            broker._stopped.set()
            self.assertFalse(broker._poll_listener_once())
            broker._stopped.clear()
            with patch.object(broker, '_listener', listener):
                real = broker._listener

                def rotated(fd, mask):
                    broker._listener = object()
                    raise OSError('rotated')

                broken.register.side_effect = rotated
                self.assertTrue(broker._poll_listener_once())
            broker._listener = real

    def test_polling_a_closed_or_wakeless_listener(self):
        broker = self.broker()
        self.listen(broker)
        with patch.object(broker, '_wake_r', None):
            self.assertTrue(broker._poll_listener_once())
        broker._listener.close()
        self.assertFalse(broker._poll_listener_once())

    def test_the_accept_loop_keeps_polling_until_stopped(self):
        broker = self.broker()
        results = iter([False, False])

        def poll():
            value = next(results, None)
            if value is None:
                broker._stopped.set()
                return False
            return value

        with patch.object(broker, '_poll_listener_once', poll):
            broker._accept_loop()


class BrokerTurnTests(_BrokerCase):
    def test_framed_requests_are_bounded_and_need_the_relay_proof(self):
        broker = self.broker()
        left, right = _pair(self)
        right.sendall(relay_mod.PROOF_PREFIX + b'p' * 32 + sb.REQUEST_LENGTH.pack(0))
        self.assertIsNone(broker._read_peer_request(left))
        left, right = _pair(self)
        right.sendall(relay_mod.PROOF_PREFIX + b'q' * 32 + sb.REQUEST_LENGTH.pack(2) + b'ok')
        self.assertIsNone(broker._read_peer_request(left))
        left, right = _pair(self)
        right.sendall(relay_mod.PROOF_PREFIX + b'p' * 32 + sb.REQUEST_LENGTH.pack(2) + b'ok')
        self.assertEqual(broker._read_peer_request(left), b'ok')

    def test_the_exposure_fence_needs_a_store(self):
        broker = self.broker(usage=False)
        with self.assertRaisesRegex(ConnectionError, 'exposure_store_unavailable'), broker._exposure_fence():
            pass

    def test_a_deselected_or_revoked_session_ends_the_turn(self):
        broker = self.broker(policy=sb.SessionPolicy(is_selected=lambda: False))
        with self.assertRaisesRegex(StreamAborted, 'session_revoked'):
            broker._require_turn_active()
        revoked = self.broker()
        revoked._revoked.set()
        with self.assertRaisesRegex(StreamAborted, 'session_revoked'):
            revoked._require_turn_active()
        left, _ = _pair(self)
        with self.assertRaisesRegex(StreamAborted, 'session_revoked'):
            revoked._send_slice_fenced(left, memoryview(b'data'))

    def test_fenced_sends_refuse_revoked_busy_closed_and_retired_peers(self):
        left, right = _pair(self)
        view = memoryview(b'data')
        deselected = self.broker(policy=sb.SessionPolicy(is_selected=lambda: False))
        with self.assertRaisesRegex(StreamAborted, 'session_revoked'):
            deselected._send_slice_fenced(left, view)
        broker = self.broker()
        busy = types.SimpleNamespace(gettimeout=lambda: None, setblocking=lambda flag: None,
                                     settimeout=lambda value: None, send=unittest.mock.Mock(side_effect=BlockingIOError))
        self.assertEqual(broker._send_slice_fenced(busy, view), 0)
        busy.send.side_effect, busy.send.return_value = None, 0
        with self.assertRaisesRegex(OSError, 'peer closed'):
            broker._send_slice_fenced(busy, view)
        retired = self.broker(_Conn(active=False))
        with self.assertRaisesRegex(StreamAborted, 'session_revoked'):
            retired._send_slice_fenced(left, view)
        broker._send_fenced(left, b'')
        with patch.object(sb.select, 'select', return_value=([], [], [])), \
                patch.object(sb.time, 'monotonic', side_effect=[0, 0, 10]), \
                self.assertRaisesRegex(TimeoutError, 'timed out'):
            broker._send_fenced(left, b'data')

    def test_proof_gate_claim_failures_map_to_closed_codes(self):
        for error, code in ((ProofGateError('proof_gate_spent'), 'proof_gate_spent'), (ProofGateError(),
                            'proof_gate_not_armed'), (RuntimeError('detail'), 'proof_gate_not_armed')):
            gate = types.SimpleNamespace(claim_for_write=unittest.mock.Mock(side_effect=error))
            broker = self.broker(policy=sb.SessionPolicy(proof_gate=gate))
            with self.subTest(error=error), self.assertRaisesRegex(ConnectionError, f'^{code}$'):
                broker._claim_proof_write(None, {})

    def test_a_deselected_profile_cannot_claim_the_first_write(self):
        broker = self.broker(_Conn(), policy=sb.SessionPolicy(is_selected=lambda: False))
        parsed = sp.ParsedRequest(route='responses', body={}, model=MODEL)
        left, _ = _pair(self)
        with self.assertRaisesRegex(ConnectionError, 'connection_retired'):
            broker._stream_responses_turn(left, parsed, threading.Event(), {'headers_sent': False})

    def peer_reply(self, broker, request=None, *, arrival_gate=None):
        left, right = _pair(self)
        raw = request if request is not None else _raw(_body())
        right.sendall(relay_mod.PROOF_PREFIX + b'p' * 32 + sb.REQUEST_LENGTH.pack(len(raw)) + raw)
        broker._handle_peer(left)
        right.settimeout(5)
        data = b''
        while chunk := right.recv(65536):
            data += chunk
        return data

    def test_revoked_sessions_and_retired_routes_are_refused_with_401(self):
        broker = self.broker()
        broker._revoked.set()
        self.assertIn(b'401 Unauthorized', self.peer_reply(broker))
        retired = self.broker(_Conn(error=sb.RouteUnavailable()))
        self.assertIn(b'session_revoked', self.peer_reply(retired))
        arrivals = []
        gated = self.broker(policy=sb.SessionPolicy(proof_gate=types.SimpleNamespace(
            snapshot_arrival=lambda: arrivals.append(1))))
        gated._revoked.set()
        self.peer_reply(gated)
        self.assertEqual(arrivals, [1])

    def test_close_skips_joining_the_current_thread_and_keeps_a_replaced_socket(self):
        broker = self.broker()
        broker.start()
        current = threading.current_thread()
        broker._accept_thread_real, broker._watch_thread_real = broker._accept_thread, broker._watch_thread
        broker._stopped.set()
        broker._accept_thread_real.join(5)
        broker._watch_thread_real.join(5)
        broker._accept_thread = broker._watch_thread = current
        broker._clients[_pair(self)[0]] = current
        broker.socket_path.unlink()
        broker.socket_path.write_bytes(b'')
        broker.close()
        self.assertTrue(broker.socket_path.exists())


class SessionJobTests(unittest.TestCase):
    def test_a_grant_that_left_pending_cannot_be_activated_and_revoke_tolerates_a_closed_lifetime(self):
        root = _scratch(self) / 'job'
        root.mkdir()
        job = sb._SessionJob(root, 'inc_' + 'b' * 32)
        job.prepare()
        self.addCleanup(lambda: job._lifetime_fd is not None and os.close(job._lifetime_fd))
        (job.grant / 'state').write_bytes(b'inc terminal\n')
        with self.assertRaisesRegex(RuntimeError, 'no longer pending'):
            job.activate()
        os.close(job._lifetime_fd)
        job._lifetime_fd = None
        job.revoke()
        self.assertEqual((job.grant / 'state').read_bytes(), relay_mod.grant_record(job.incarnation, 1, False))



def _binding(port='8080', host_ip='127.0.0.1'):
    return [{'HostIp': host_ip, 'HostPort': port}]


class PodVerificationTests(unittest.TestCase):
    def test_only_declared_loopback_ports_may_be_published(self):
        sb._verify_pod_ports(None, '', allow_postgres=False)
        sb._verify_pod_ports({'5432/tcp': _binding('5432')}, '5432:5432', allow_postgres=True)
        for bindings, label, message in (
            ([], '', 'malformed'), ({'8080/udp': _binding()}, '8080:8080', 'unsupported port'),
            ({'8080/tcp': 'x'}, '8080:8080', 'unsupported port'), ({'9222/tcp': _binding()}, '8080:9222', 'forbidden'),
            ({'5432/tcp': _binding()}, '8080:5432', 'forbidden'),
            ({'8080/tcp': _binding(host_ip='0.0.0.0')}, '8080:8080', 'non-loopback'),
            ({'8080/tcp': ['x']}, '8080:8080', 'non-loopback'),
            ({'8080/tcp': _binding('0')}, '0:8080', 'invalid host port'),
            ({'8080/tcp': _binding('x')}, '8080:8080', 'invalid host port'),
            ({'8080/tcp': _binding()}, '8081:8080', 'do not match'), ({'8080/tcp': _binding()}, 'bad', 'do not match'),
        ):
            with self.subTest(bindings=bindings, label=label), self.assertRaisesRegex(RuntimeError, message):
                sb._verify_pod_ports(bindings, label, allow_postgres=False)

    def test_the_pod_must_be_owned_labelled_and_well_formed(self):
        spec = {'pod': 'oc-pod', 'instance': 'default', 'pg_secret': ''}
        good = {'Id': 'a' * 64, 'Labels': {'oc.sandbox': '1', 'oc.instance': 'default'},
                'InfraConfig': {'PortBindings': None}, 'Containers': [{'Name': 'agent'}, 'x']}
        with patch.object(sb, 'inspected', return_value=good):
            self.assertEqual(sb._verify_pod(spec), 'a' * 64)
            self.assertEqual(sb._verify_pod_with_containers(spec)[1], [{'Name': 'agent'}])
        for changes, message in (({'Id': 'short'}, 'ownership'), ({'Labels': {'oc.sandbox': '1'}}, 'ownership'),
                                 ({'Labels': {**good['Labels'], 'oc.ports': 7}}, 'port label'),
                                 ({'InfraConfig': 'x'}, 'infra config'), ({'Containers': 'x'}, 'container listing')):
            with self.subTest(changes=changes), patch.object(sb, 'inspected', return_value={**good, **changes}), \
                    self.assertRaisesRegex(RuntimeError, message):
                sb._verify_pod(spec)


def _paths(root):
    for name in ('source', 'provider', 'grant', 'proof'):
        (root / name).mkdir(exist_ok=True)
    return sb.RelayMountPaths(source_dir=root / 'source', provider_socket=root / 'provider' / 'provider.sock',
                              grant_dir=root / 'grant', proof_file=root / 'proof' / 'relay')


def _handle(**changes):
    values = dict(slot_index=0, scoped_id='openai--work', provider_label='openai/work', port=8401, job=None, broker=None,
                  lease=None, build_relay_args=lambda spec: [])
    values.update(changes)
    return sb.SlotHandle(**values)


class SlotHandleTests(unittest.TestCase):
    def setUp(self):
        self.root = _scratch(self)

    def legacy(self, **job):
        broker = types.SimpleNamespace(close=unittest.mock.Mock(), _revoked=threading.Event())
        return _handle(job=types.SimpleNamespace(revoke=unittest.mock.Mock(), activate=unittest.mock.Mock(), **job),
                       broker=broker)

    def test_relay_paths_must_be_typed_and_stay_inside_the_slot_root(self):
        paths = _paths(self.root)
        with self.assertRaises(sb.ProviderIntegrityError):
            sb._validate_relay_paths(sb.RelayMountPaths(source_dir='x', provider_socket=paths.provider_socket,
                                                        grant_dir=paths.grant_dir, proof_file=paths.proof_file), 'p')
        self.assertTrue(sb._path_within_root(paths.proof_file, self.root))
        (self.root / 'outside').symlink_to('/tmp')
        (self.root / 'link').symlink_to(paths.proof_file)
        for path, root in ((Path('relative'), self.root), (self.root / 'x' / '..' / 'y', self.root),
                           (Path('/etc/passwd'), self.root), (self.root / 'absent' / 'f', self.root / 'absent'),
                           (self.root / 'outside' / 'f', self.root), (self.root / 'link', self.root)):
            with self.subTest(path=path, root=root):
                self.assertFalse(sb._path_within_root(path, root))

    def test_optional_hooks_must_be_callable(self):
        with patch.object(sb, '_OPTIONAL_CALLABLE_SLOT_HOOKS', ('route_state',)):
            with self.assertRaisesRegex(sb.ProviderIntegrityError, 'non-callable'):
                sb._validate_slot_handle(_handle(route_state='x'))
            with self.assertRaisesRegex(sb.ProviderIntegrityError, 'must provide RelayMountPaths'):
                sb._validate_slot_handle(_handle(route_state=lambda: 'active'))

    def test_legacy_handles_fall_back_to_their_job_and_broker(self):
        paths = _paths(self.root)
        handle = self.legacy(source_dir=paths.source_dir, provider_socket=paths.provider_socket,
                             grant=paths.grant_dir, proof_file=paths.proof_file, lease=None)
        self.assertEqual(sb._slot_relay_paths(handle, allow_legacy=True), paths)
        self.assertEqual(sb._slot_route_state(handle, allow_legacy=True), 'retired')
        self.assertFalse(sb._slot_has_active_clients(handle, allow_legacy=True))
        sb._slot_revoke_grant(handle, allow_legacy=True)
        sb._slot_close_broker(handle, allow_legacy=True)
        sb._slot_activate_route(handle, allow_legacy=True)
        handle.job.revoke.assert_called_once_with()
        handle.broker.close.assert_called_once_with()
        handle.job.activate.assert_called_once_with()
        broker = sb.SessionBroker.__new__(sb.SessionBroker)
        broker._lock, broker._clients = threading.Lock(), {'peer': None}
        broker._revoked, broker.close = threading.Event(), lambda: None
        self.assertTrue(sb._slot_has_active_clients(_handle(job=handle.job, broker=broker), allow_legacy=True))

    def test_handles_without_hooks_or_legacy_fallbacks_are_refused(self):
        bare = _handle(provider_label='claude/work', scoped_id='claude--work')
        for call in (sb._slot_relay_paths, sb._slot_is_revoked, sb._slot_route_state, sb._slot_has_active_clients,
                     sb._slot_revoke_grant, sb._slot_close_broker, sb._slot_activate_route):
            with self.subTest(call=call.__name__), self.assertRaisesRegex(sb.ProviderIntegrityError, 'missing'):
                call(bare)

    def test_legacy_lease_states(self):
        future, past = time.monotonic_ns() + 10**12, time.monotonic_ns() - 1
        for status, deadline, active, expected in (('pending', future, False, 'pending'), ('pending', past, False, 'retired'),
                                                   ('active', future, True, 'active'), ('active', future, False, 'retired'),
                                                   ('terminal', future, False, 'retired')):
            lease = types.SimpleNamespace(status=lambda value=status: value, deadline_ns=deadline,
                                          active=lambda value=active: value)
            with self.subTest(status=status, active=active):
                self.assertEqual(sb._legacy_lease_route_state(lease), expected)


class RelayVerificationTests(unittest.TestCase):
    def setUp(self):
        self.root = _scratch(self)
        self.paths = _paths(self.root)

    def mounts(self):
        expected = {'/source': self.paths.source_dir, '/provider': self.paths.provider_socket.parent,
                    '/grant': self.paths.grant_dir, '/proof': self.paths.proof_file.parent}
        return [{'Destination': destination, 'Type': 'bind', 'Source': str(source), 'RW': False, 'Mode': 'Z',
                 'Propagation': 'rprivate', 'Options': ['nosuid', 'nodev', 'noexec']}
                for destination, source in expected.items()]

    def test_relay_mounts_and_labels_must_match(self):
        sb._verify_relay_mounts({'Mounts': self.mounts()}, self.paths)
        with self.assertRaisesRegex(RuntimeError, 'mount set'):
            sb._verify_relay_mounts({'Mounts': self.mounts()[:3]}, self.paths)
        details = {'ProcessLabel': 'p', 'MountLabel': 'm'}
        with patch.object(sb, 'podman', return_value=types.SimpleNamespace(stdout=b'other\0')), \
                self.assertRaisesRegex(RuntimeError, 'process label'):
            sb._verify_relay_labels('r', details, self.paths)
        with patch.object(sb, 'host_output', return_value=b'other\0'), \
                self.assertRaisesRegex(RuntimeError, 'mount label'):
            sb._verify_relay_labels('r', details, self.paths, prepared=True)

    def test_sibling_inspection_distinguishes_absent_from_unreadable(self):
        def podman(*args, check=True):
            return results[args[:2]]

        for results, expected in (
            ({('container', 'inspect'): types.SimpleNamespace(returncode=1, stdout=b''),
              ('container', 'exists'): types.SimpleNamespace(returncode=1)}, None),
            ({('container', 'inspect'): types.SimpleNamespace(returncode=1, stdout=b''),
              ('container', 'exists'): types.SimpleNamespace(returncode=125)}, 'Could not inspect'),
            ({('container', 'inspect'): types.SimpleNamespace(returncode=0, stdout=b'{}')}, 'Malformed'),
        ):
            with self.subTest(expected=expected), patch.object(sb, 'podman', podman):
                if expected is None:
                    self.assertIsNone(sb._inspect_sibling_mcs('x'))
                else:
                    with self.assertRaisesRegex(RuntimeError, expected):
                        sb._inspect_sibling_mcs('x')

    def test_a_random_relay_level_avoids_equal_and_forbidden_pairs(self):
        with patch.object(sb.secrets, 'randbelow', side_effect=[5, 5, 1, 2, 9, 3]):
            self.assertEqual(sb._random_relay_mcs_level('s0:c1,c2'), 's0:c3,c9')

    def test_static_config_and_agent_collisions_are_refused(self):
        details = {'Id': 'r' * 64, 'ProcessLabel': 'u:r:container_t:s0:c1,c2',
                   'MountLabel': 'u:r:container_file_t:s0:c1,c2', 'Pod': 'pod', 'Image': 'sha256:img',
                   'HostConfig': {'ReadonlyRootfs': True, 'IpcMode': 'private', 'PidMode': 'private',
                                  'CgroupMode': 'private',
                                  'SecurityOpt': ['no-new-privileges', f'seccomp={_spec()["seccomp"]}'],
                                  'Ulimits': [{'Name': 'RLIMIT_CORE', 'Soft': 0, 'Hard': 0}]},
                   'Config': {'User': '0:0'}}
        seccomp = _spec()['seccomp']
        self.assertEqual(sb._verify_relay_static_config(details, 'img', 'pod', 's0:c3,c4', require_effective_caps=True,
                                                        seccomp=seccomp),
                         {1, 2})
        with self.assertRaisesRegex(RuntimeError, 'isolation verification'):
            sb._verify_relay_static_config({**details, 'Pod': 'other'}, 'img', 'pod', 's0:c3,c4',
                                           require_effective_caps=True, seccomp=seccomp)
        with self.assertRaisesRegex(RuntimeError, 'collided with agent'):
            sb._verify_relay_static_config(details, 'img', 'pod', 's0:c1,c2', require_effective_caps=True,
                                           seccomp=seccomp)

    def test_prepared_isolation_needs_a_readiness_log(self):
        details = {'Id': 'r' * 64}
        with patch.object(sb, 'inspected', return_value=details), \
                patch.object(sb, '_verify_relay_static_config', return_value={1, 2}):
            with self.assertRaisesRegex(RuntimeError, 'readiness path'):
                sb._verify_relay_isolation('r' * 64, 'img', 'pod', 's0:c3,c4', self.paths, [], prepared=True,
                                           seccomp=_spec()['seccomp'])
            with patch.object(sb, '_verify_prepared_relay_log', side_effect=RuntimeError('log checked')), \
                    self.assertRaisesRegex(RuntimeError, 'log checked'):
                sb._verify_relay_isolation('r' * 64, 'img', 'pod', 's0:c3,c4', self.paths, [], prepared=True,
                                           seccomp=_spec()['seccomp'], ready_path=self.root / 'ready')

    def test_container_removal_must_be_confirmed(self):
        with patch.object(sb, 'podman', return_value=types.SimpleNamespace(returncode=0)), \
                self.assertRaisesRegex(RuntimeError, 'confirm container removal'):
            sb._remove_container_verified('c' * 64)



class HardeningCheckTests(unittest.TestCase):
    """The stored profile, the create arguments and the created agent are each checked."""

    def test_the_stored_profile_must_be_the_launchers(self):
        spec = _spec()
        sb._check_seccomp_profile(spec)
        with TemporaryDirectory() as scratch:
            path = Path(scratch) / os.path.basename(spec['seccomp'])
            with self.assertRaisesRegex(RuntimeError, 'profile is missing'):
                sb._check_seccomp_profile({**spec, 'seccomp': str(path)})
            path.mkdir()
            with self.assertRaisesRegex(RuntimeError, 'profile changed'):
                sb._check_seccomp_profile({**spec, 'seccomp': str(path)})
            path.rmdir()
            path.symlink_to(spec['seccomp'])
            with self.assertRaisesRegex(RuntimeError, 'unreadable or unsafe'):
                sb._check_seccomp_profile({**spec, 'seccomp': str(path)})
            path.unlink()
            path.write_bytes(b'{}')
            path.chmod(0o644)
            with self.assertRaisesRegex(RuntimeError, 'profile changed'):
                sb._check_seccomp_profile({**spec, 'seccomp': str(path)})

    def test_create_arguments_must_carry_the_hardening(self):
        spec = _spec()
        sb._require_hardening(['create', *sb._hardening_args(spec), 'img'], spec)
        with self.assertRaisesRegex(RuntimeError, 'lack the sandbox hardening'):
            sb._require_hardening(['create', 'img'], spec)

    def test_the_created_agent_must_report_exactly_the_applied_hardening(self):
        spec = _spec()
        good = {'HostConfig': {'SecurityOpt': ['no-new-privileges', f"label=level:{spec['level']}",
                                               f"seccomp={spec['seccomp']}"],
                               'LogConfig': {'Type': 'none'},
                               'Ulimits': [{'Name': 'RLIMIT_CORE', 'Soft': 0, 'Hard': 0}]},
                'Mounts': [{'Type': 'bind', 'Destination': '/etc/opencode-xdg', 'RW': False}],
                'Config': {
                    'Labels': {'oc.hardening': spec['hardening']},
                    'Env': [
                        'XDG_CONFIG_HOME=/etc/opencode-xdg',
                        'BASH_ENV=/etc/opencode-xdg/restore-xdg.sh',
                        'ENV=/etc/opencode-xdg/restore-xdg.sh',
                    ],
                }}
        with patch.object(sb, 'inspected', return_value=good):
            sb._verify_agent_hardening('c' * 64, spec)
        extra = {**good, 'HostConfig': {**good['HostConfig'],
                                        'SecurityOpt': [*good['HostConfig']['SecurityOpt'], 'seccomp=unconfined']}}
        for details in (extra, {**good, 'Config': {'Labels': {}}}, {}):
            with self.subTest(details=details), patch.object(sb, 'inspected', return_value=details), \
                    self.assertRaisesRegex(RuntimeError, 'hardening verification'):
                sb._verify_agent_hardening('c' * 64, spec)

class LockRootTests(unittest.TestCase):
    def test_lock_roots_are_absolute_normalized_and_resolve_a_root_owned_var_home(self):
        self.assertEqual(sb._normalize_lock_root(Path('/srv/locks')), Path('/srv/locks'))
        for path, message in ((Path('relative'), 'absolute'), (Path('/'), 'normalized'), (Path('/a/../b'), 'normalized')):
            with self.subTest(path=path), self.assertRaisesRegex(RuntimeError, message):
                sb._normalize_lock_root(path)
        real_lstat = os.lstat

        def lstat(path):
            if str(path) == '/home':
                return os.stat_result((0o120777, 0, 0, 0, 0, 0, 0, 0, 0, 0))
            if str(path) == '/var/home':
                return os.stat_result((0o40755, 0, 0, 0, 0, 0, 0, 0, 0, 0))
            return real_lstat(path)

        real_resolve = Path.resolve
        with patch.object(sb.os, 'lstat', lstat), \
                patch.object(Path, 'resolve', lambda self, strict=False: Path('/var/home') if str(self) == '/home'
                             else real_resolve(self, strict=strict)):
            self.assertEqual(sb._normalize_lock_root(Path('/home/u/locks')), Path('/var/home/u/locks'))
            # A /var/home that is not a root-owned directory is not substituted.
            var_home = os.stat_result((0o40755, 0, 0, 0, os.getuid() or 1, 0, 0, 0, 0, 0))
            with patch.object(sb.os, 'lstat', lambda path: var_home if str(path) == '/var/home' else lstat(path)):
                self.assertEqual(sb._normalize_lock_root(Path('/home/u/locks')), Path('/home/u/locks'))
        real_home = os.stat_result((0o40755, 0, 0, 0, 0, 0, 0, 0, 0, 0))
        with patch.object(sb.os, 'lstat', lambda path: real_home if str(path) == '/home' else real_lstat(path)):
            self.assertEqual(sb._normalize_lock_root(Path('/home/u/locks')), Path('/home/u/locks'))
        with patch.object(sb.os, 'lstat', side_effect=OSError), self.assertRaisesRegex(RuntimeError, 'Untrusted'):
            sb._normalize_lock_root(Path('/home/u/locks'))

    def test_config_directory_failures(self):
        with patch.object(sb, 'default_config_dir', side_effect=sb.ProviderConfigError('x')), \
                self.assertRaises(sb.RouteUnavailable):
            sb._default_session_lock_dir()
        with patch.object(sb, '_account_home', side_effect=sb.ProviderConfigError('x')):
            self.assertIsNone(sb._legacy_companion_lock_dir(Path('/srv/locks')))



def _home_scratch(test):
    """A private directory under the account's resolved home, whose ancestors the lock code trusts."""
    import pwd
    home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
    directory = TemporaryDirectory(prefix='oc-session-edges-', dir=home)
    test.addCleanup(directory.cleanup)
    path = Path(directory.name)
    path.chmod(0o700)
    return path


def _done(stdout=b'', returncode=0):
    return types.SimpleNamespace(stdout=stdout, returncode=returncode)


class InstanceLockTests(unittest.TestCase):
    def setUp(self):
        # Only the default root's ancestors are ever created; any other lock root must already exist.
        self.root = _home_scratch(self) / 'locks'
        self.root.mkdir(mode=0o700)

    def test_a_lock_is_taken_once_per_instance(self):
        fd = sb._open_instance_lock(self.root, 'default')
        self.addCleanup(os.close, fd)
        with self.assertRaises(BlockingIOError):
            sb._open_instance_lock(self.root, 'default')
        with self.assertRaisesRegex(RuntimeError, 'Malformed instance'):
            sb._open_instance_lock(self.root, 'Bad Name')

    def test_a_component_created_concurrently_is_still_opened(self):
        parent = os.open(self.root.parent, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, parent)
        real_mkdir = os.mkdir

        def racing(name, mode, *, dir_fd):
            real_mkdir(name, mode, dir_fd=dir_fd)
            raise FileExistsError(name)

        with patch.object(sb.os, 'mkdir', racing):
            fd = sb._open_or_create_lock_component(parent, 'raced', allow_create=True)
        os.close(fd)
        self.assertTrue((self.root.parent / 'raced').is_dir())

    def test_an_untrusted_home_or_ancestor_is_refused(self):
        with patch.object(sb, '_account_home', side_effect=sb.ProviderConfigError('x')), \
                self.assertRaisesRegex(RuntimeError, 'Untrusted account home'):
            sb._open_lock_parent_fd(self.root)
        with patch.object(sb, '_check_dir_stat', side_effect=sb.ProviderConfigError('x')), \
                self.assertRaisesRegex(RuntimeError, 'Untrusted session lock'):
            sb._open_lock_parent_fd(self.root, create_default=True)
        # The lock root itself must be private to the account.
        self.root.chmod(0o750)
        with self.assertRaisesRegex(RuntimeError, 'Untrusted session lock'):
            sb._open_lock_parent_fd(self.root)
        self.root.chmod(0o700)
        (self.root / 'sessions').mkdir(mode=0o750)
        (self.root / 'sessions').chmod(0o750)
        with self.assertRaisesRegex(RuntimeError, 'Untrusted session lock'):
            sb._open_instance_lock(self.root, 'default')

    def test_paths_that_change_during_acquisition_are_refused(self):
        fd = sb._open_instance_lock(self.root, 'default')
        self.addCleanup(os.close, fd)
        parent = sb._open_lock_parent_fd(self.root)
        self.addCleanup(os.close, parent)
        sessions = os.open(self.root / 'sessions', os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, sessions)
        uid = os.geteuid()
        (self.root / 'default.lock').write_bytes(b'')
        os.rename(self.root / 'sessions' / 'default.lock', self.root / 'moved.lock')
        with self.assertRaisesRegex(RuntimeError, 'lock file changed'):
            sb._verify_locked_path_identity(self.root, parent, sessions, fd, 'default.lock', uid)
        (self.root / 'sessions' / 'default.lock').write_bytes(b'')
        with self.assertRaisesRegex(RuntimeError, 'lock file changed'):
            sb._verify_locked_path_identity(self.root, parent, sessions, fd, 'default.lock', uid)
        os.rename(self.root / 'sessions', self.root / 'sessions-moved')
        with self.assertRaisesRegex(RuntimeError, 'changed during acquisition'):
            sb._verify_locked_path_identity(self.root, parent, sessions, fd, 'default.lock', uid)


class ContainerInventoryTests(unittest.TestCase):
    def test_container_identities_and_inventories_are_exact(self):
        with self.assertRaisesRegex(RuntimeError, 'Invalid full container'):
            sb._id_filter('short')
        cid = 'c' * 64
        for stdout, code, message in ((b'[{"Id": "other"}]', 0, 'Could not confirm'), (b'{', 0, 'Malformed'),
                                      (b'', 125, 'Could not confirm')):
            with self.subTest(stdout=stdout), patch.object(sb, 'podman', return_value=_done(stdout, code)), \
                    self.assertRaisesRegex(RuntimeError, message):
                sb._filtered_container_exists(cid)

    def test_relay_binding_and_prepared_readiness_must_be_confirmed(self):
        for port in ('8401', sb.RELAY_PORT_MIN - 1):
            with self.subTest(port=port), self.assertRaisesRegex(RuntimeError, 'Invalid relay port'):
                sb._wait_relay_bound('r', port)
        with patch.object(sb, 'podman', return_value=_done(returncode=1)), patch.object(sb.time, 'sleep'), \
                patch.object(sb.time, 'monotonic', side_effect=[0, 1, 20]), \
                self.assertRaisesRegex(RuntimeError, 'did not bind'):
            sb._wait_relay_bound('r')
        with self.assertRaisesRegex(RuntimeError, 'log or running state'):
            sb._verify_prepared_relay_log({'HostConfig': {}, 'State': {}}, Path('/x'))
        job = types.SimpleNamespace(ready_fd=None)
        with self.assertRaisesRegex(RuntimeError, 'readiness file'):
            sb._require_relay_ready_record(job, b'label', 8401)
        with self.assertRaisesRegex(RuntimeError, 'readiness file'):
            sb._wait_prepared_relay_bound(job, b'label', 8401, threading.Event())
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        self.addCleanup(os.close, write_fd)
        pending = types.SimpleNamespace(ready_fd=read_fd, lease=types.SimpleNamespace(status=lambda: 'pending'))
        with patch.object(sb, 'limited_operation_wait', return_value=0.1), \
                self.assertRaisesRegex(RuntimeError, 'did not confirm readiness'):
            sb._wait_prepared_relay_bound(pending, b'label', 8401, threading.Event())

    def test_launch_spec_options_are_strict(self):
        self.assertFalse(sb._valid_relpath(''))
        for spec, message in (({'provider_filter': 7}, 'launch spec option'),
                              ({'provider_filter': '!!'}, 'provider filter'),
                              ({'cli_ui_mode': 'huge'}, 'cli_ui_mode')):
            with self.subTest(spec=spec), self.assertRaisesRegex(ValueError, message):
                sb._validate_spec_options(spec)


def _stopped(cid='c' * 64, *, name='/agent', role=None, status='exited', pod=None, running=False, instance='default'):
    labels = {'oc.sandbox': '1', 'oc.instance': instance}
    if role is not None:
        labels['oc.role'] = role
    details = {'Id': cid, 'Name': name, 'State': {'Running': running, 'Status': status}, 'Config': {'Labels': labels}}
    if pod is not None:
        details['Pod'] = pod
    return details


class StoppedContainerTests(unittest.TestCase):
    def test_stopped_containers_are_removed_only_when_confirmed(self):
        with patch.object(sb, 'podman', return_value=_done(returncode=1)), \
                self.assertRaisesRegex(RuntimeError, 'Could not remove stopped'):
            sb._remove_stopped_owned_container('c' * 64)
        with patch.object(sb, 'podman', return_value=_done(returncode=0)), \
                self.assertRaisesRegex(RuntimeError, 'confirm stopped container removal'):
            sb._remove_stopped_owned_container('c' * 64)

    def test_existing_containers_are_inspected_strictly(self):
        def podman(*args, check=True, timeout=None):
            return results[args[:2]]

        for results, expected in (
            ({('container', 'inspect'): _done(returncode=1), ('container', 'exists'): _done(returncode=1)}, None),
            ({('container', 'inspect'): _done(returncode=1), ('container', 'exists'): _done(returncode=0)},
             'Could not inspect'),
            ({('container', 'inspect'): _done(b'{')}, 'Malformed inspect data'),
            ({('container', 'inspect'): _done(b'[]')}, 'Malformed inspect data'),
        ):
            with self.subTest(expected=expected), patch.object(sb, 'podman', podman):
                if expected is None:
                    self.assertIsNone(sb._inspect_existing_container('agent'))
                else:
                    with self.assertRaisesRegex(RuntimeError, expected):
                        sb._inspect_existing_container('agent')

    def test_only_owned_stopped_containers_are_accepted(self):
        verify = sb._verify_stopped_container_owner
        self.assertEqual(verify(_stopped(), 'agent', 'default', (None,)), 'c' * 64)
        for details, message in (({**_stopped(), 'State': 'x'}, 'Malformed inspect metadata'),
                                 (_stopped(running=True), 'already running'),
                                 (_stopped(status='paused'), 'already running'),
                                 (_stopped(instance='other'), 'unowned')):
            with self.subTest(details=details), self.assertRaisesRegex(RuntimeError, message):
                verify(details, 'agent', 'default', (None,))
        with self.assertRaisesRegex(RuntimeError, 'name changed'):
            sb._remove_verified_predecessor(_stopped(name='/other'), 'c' * 64, 'default', 'agent', 'pod')

    def test_pod_members_are_idled_except_infra_sidecars_and_absent_ones(self):
        cid, infra, sidecar, gone = 'a' * 64, 'b' * 64, 'd' * 64, 'e' * 64
        inspections = {cid: _stopped(cid, name='/old-relay', role='openai-relay', pod='pod'),
                       infra: {'IsInfra': True}, sidecar: {'Name': '/chromium'}, gone: None}
        removed = []
        with patch.object(sb, '_inspect_existing_container', inspections.get), \
                patch.object(sb, '_remove_verified_predecessor', lambda *args: removed.append(args[1])):
            sb._ensure_pod_attached_idle([{'Id': key} for key in (cid, infra, sidecar, gone)], 'default',
                                         {'chromium'}, expected_pod='pod')
            sb._ensure_containers_idle('agent', 'relay', 'default', pod_containers=[{'Id': cid}], expected_pod='pod')
        self.assertEqual(removed, [cid, cid])
        with self.assertRaisesRegex(RuntimeError, 'Malformed container entry'):
            sb._ensure_pod_attached_idle([{'Id': 'short'}], 'default', set())



def _spec(**changes):
    spec = {'instance': 'default', 'pod': 'oc-pod', 'agent': 'oc-agent', 'relay': 'oc-relay', 'relay_image': 'img',
            'agent_image': 'agent-img', 'agent_mem': '1g', 'level': 's0:c1,c2', 'sandbox': '/sandbox', 'cwd': 'proj',
            'home_vol': 'oc-home', 'chromium': '', 'postgres': '', 'pg_secret': '', 'dind': '', 'dind_run': '',
            **hardening_spec()}
    spec.update(changes)
    return spec


def _job(root):
    paths = _paths(root)
    return types.SimpleNamespace(source_dir=paths.source_dir, provider_socket=paths.provider_socket,
                                 grant=paths.grant_dir, proof_file=paths.proof_file, incarnation='inc', generation=1,
                                 lease=types.SimpleNamespace(deadline_ns=5), ready_path=root / 'ready.log')


class LaunchArgumentTests(unittest.TestCase):
    def setUp(self):
        self.job = _job(_scratch(self))

    def test_relay_arguments_for_the_legacy_slot_and_prepared_readiness(self):
        with self.assertRaisesRegex(ValueError, 'Invalid relay port'):
            sb._build_relay_args(_spec(), self.job, port=1)
        legacy = sb._build_relay_args(_spec(), self.job, defer_bind=True)
        self.assertIn('oc.role=openai-relay', legacy)
        self.assertEqual(legacy[-2:], [str(sb.RELAY_PORT_MIN), '--defer-bind'])
        self.assertEqual(sb._build_relay_args(_spec(), self.job)[-1], str(self.job.lease.deadline_ns))
        prepared = sb._build_relay_args(_spec(_prepared_pod='pod-id'), self.job, slot_index=1)
        self.assertEqual(prepared[-1], '--verify-ready')
        self.assertIn(f'path={self.job.ready_path}', prepared)
        with self.assertRaisesRegex(ValueError, 'listen while pending'):
            sb._build_relay_args(_spec(_prepared_pod='pod-id'), self.job, slot_index=1, defer_bind=True)

    def test_agent_arguments_mount_the_dind_socket_when_configured(self):
        xdg_dir = sb._prepare_session_opencode_xdg(_scratch(self))
        args = sb._build_agent_args(_spec(dind_run='/run/dind', pg_secret='pgpass'), Path('/cfg.json'), xdg_dir)
        self.assertIn('DOCKER_HOST=unix:///run/dind/podman.sock', args)
        self.assertIn('PGPASSFILE=/run/secrets/oc-pgpass', args)
        self.assertIn('XDG_CONFIG_HOME=/etc/opencode-xdg', args)


class _Child:
    def __init__(self, polls=(None,), wait=0):
        self.polls, self.wait_value = list(polls), wait

    def poll(self):
        return self.polls.pop(0) if len(self.polls) > 1 else self.polls[0]

    def terminate(self):
        pass

    def kill(self):
        pass

    def wait(self, timeout=None):
        return self.wait_value


class AgentAttachTests(unittest.TestCase):
    def test_a_cancelled_attach_needs_a_confirmed_stop(self):
        with patch.object(sb, 'podman', return_value=_done(returncode=1)), \
                self.assertRaisesRegex(sb.JobRuntimeError, 'did not confirm worker stop'):
            sb._cancel_agent_attach(_Child(), ('agent',))

    def test_polling_returns_the_exit_status_or_none_when_stopped(self):
        stop = threading.Event()
        self.assertEqual(sb._poll_agent_exit(_Child(polls=(None, 3)), stop), 3)
        stop.set()
        self.assertIsNone(sb._poll_agent_exit(_Child(), stop))

    def launch(self, child, stop, **kwargs):
        with patch.object(sb.subprocess, 'Popen', return_value=child), \
                patch.object(sb, 'account_home', return_value=Path('/home/u')), \
                patch.object(sb, 'podman', return_value=_done()):
            return sb._launch_agent_tty('a' * 64, stop, **kwargs)

    def test_a_stopped_or_interrupted_attach_is_cancelled(self):
        stop = threading.Event()
        stop.set()
        with self.assertRaisesRegex(ConnectionError, 'connection_retired'):
            self.launch(_Child(), stop)
        stop.clear()
        with patch.object(sb, '_poll_agent_exit', side_effect=KeyboardInterrupt), \
                patch.object(sb, '_cancel_agent_attach') as cancel, self.assertRaises(KeyboardInterrupt):
            self.launch(_Child(), stop)
        cancel.assert_called_once()
        with patch.object(sb, '_poll_agent_exit', return_value=None), \
                patch.object(sb, '_cancel_agent_attach', return_value=5):
            self.assertEqual(self.launch(_Child(), stop), 5)


def _full_handle(root, slot_index=0, **changes):
    hooks = {name: unittest.mock.Mock() for name in sb._REQUIRED_CALLABLE_SLOT_HOOKS}
    hooks['is_revoked'] = unittest.mock.Mock(return_value=False)
    hooks['route_state'] = unittest.mock.Mock(return_value='active')
    hooks['has_active_clients'] = unittest.mock.Mock(return_value=False)
    hooks['lease_release_confirmed'] = unittest.mock.Mock(return_value=True)
    hooks.update(changes)
    return _handle(slot_index=slot_index, scoped_id='claude--work', provider_label='claude/work',
                   relay_paths=_paths(root), **hooks)


class SlotCoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.root = _scratch(self)
        self.coordinator = sb._SessionSlotCoordinator(threading.Event())
        self.addCleanup(self.coordinator.release_slot_root_pins)

    def test_registration_needs_a_root_and_survives_a_failing_hook(self):
        with self.assertRaisesRegex(sb.ProviderIntegrityError, 'requires explicit slot_root'):
            self.coordinator.register_slot(nullcontext(), _full_handle(self.root))
        with self.assertRaisesRegex(RuntimeError, 'bind failed'):
            self.coordinator.register_slot(nullcontext(), _full_handle(
                self.root, bind_release_authority=unittest.mock.Mock(side_effect=RuntimeError('bind failed'))),
                self.root)
        self.assertEqual(self.coordinator._slots, {})
        with patch.object(self.coordinator, 'on_revoke') as on_revoke:
            self.coordinator.register_slot(nullcontext(), _full_handle(
                self.root, 1, is_revoked=unittest.mock.Mock(side_effect=RuntimeError('hook'))), self.root)
        on_revoke.assert_called_once_with(1)
        self.assertEqual(str(self.coordinator._cleanup_error), 'hook')

    def test_relay_creation_bookkeeping(self):
        # Only a legacy OpenAI handle may omit the relay-created hook.
        legacy = _handle(job=types.SimpleNamespace(revoke=lambda: None, root=self.root),
                         broker=types.SimpleNamespace(close=lambda: None, _revoked=threading.Event()))
        self.coordinator.register_slot(nullcontext(), legacy)
        self.assertTrue(self.coordinator.begin_relay_create(0))
        self.assertFalse(self.coordinator.finish_relay_create(9, 'r' * 64))
        self.assertTrue(self.coordinator.finish_relay_create(0, 'r' * 64))
        self.assertTrue(self.coordinator.record_container('x' * 64, slot_index=9))
        self.coordinator._close_slot_root_fd(Path('/never-pinned'))

    def test_verified_receipts_are_kept_and_absent_containers_are_not_removed(self):
        receipt = sb._PreparedCreateReceipt('c' * 64, 'default', 'pod', 'relay', 'provider-relay', 'img', 'm')
        with patch.object(sb, '_verify_prepared_create'):
            self.coordinator.verify_create_receipt(receipt)
        self.assertIs(self.coordinator.verified_receipt('c' * 64), receipt)
        with patch.object(sb, '_filtered_container_exists', return_value=False), \
                patch.object(sb, '_remove_filtered_container') as remove:
            self.coordinator.remove_created_container('c' * 64)
        remove.assert_not_called()

    def test_slot_roots_without_a_pin_are_skipped(self):
        self.coordinator._slot_roots.append(self.root)
        self.coordinator.remove_slot_roots()
        self.assertTrue(self.root.exists())

    def test_release_hooks_that_fail_are_recorded(self):
        state = sb._SlotState(nullcontext(), _full_handle(
            self.root, deny_lease_release=unittest.mock.Mock(side_effect=RuntimeError('deny'))), self.root)
        self.coordinator._deny_slot_release(state)
        self.assertEqual(str(self.coordinator._cleanup_error), 'deny')
        self.assertTrue(self.coordinator._invoke_slot_finalize(state, lambda: True))



class SlotReleaseTests(unittest.TestCase):
    def setUp(self):
        self.root = _scratch(self)
        self.stop = threading.Event()
        self.coordinator = sb._SessionSlotCoordinator(self.stop)
        self.addCleanup(self.coordinator.release_slot_root_pins)

    def registered(self, slot_index=0, **hooks):
        return self.coordinator.register_slot(nullcontext(), _full_handle(self.root, slot_index, **hooks), self.root)

    def test_a_slot_is_released_after_its_relay_is_confirmed_removed(self):
        state = self.registered()
        state.relay_id = 'r' * 64
        self.coordinator._removed_containers.add(state.relay_id)
        self.coordinator._try_release_slot_lease(state)
        state.handle.confirm_relay_removed.assert_called_once_with()
        self.assertTrue(state.retired and state.lease_confirmed_released)
        self.assertEqual(self.coordinator._claim_retire_ownership(state), (True, False, None))
        # A released slot is never released again.
        state.handle.revoke_grant.reset_mock()
        self.coordinator._try_release_slot_lease(state)
        state.handle.revoke_grant.assert_not_called()

    def test_a_second_owner_never_releases_a_slot_being_retired(self):
        state = self.registered()
        state.relay_id = 'r' * 64
        self.assertEqual(self.coordinator._claim_retire_ownership(state), (False, True, None))
        self.assertEqual(self.coordinator._claim_retire_ownership(state), (False, False, 'r' * 64))
        self.assertTrue(state.retire_timed_out)
        state.handle.deny_lease_release.assert_called_once_with()

    def test_failing_release_hooks_deny_the_release(self):
        for hook in ('confirm_relay_removed', 'authorize_lease_release'):
            with self.subTest(hook=hook):
                coordinator = sb._SessionSlotCoordinator(threading.Event())
                self.addCleanup(coordinator.release_slot_root_pins)
                state = coordinator.register_slot(nullcontext(), _full_handle(
                    self.root, **{hook: unittest.mock.Mock(side_effect=RuntimeError(hook))}), self.root)
                state.relay_id = 'r' * 64
                coordinator._removed_containers.add(state.relay_id)
                coordinator._try_release_slot_lease(state)
                self.assertFalse(state.retired)
                self.assertTrue(state.revoke_or_close_failed)
                state.handle.deny_lease_release.assert_called()
                self.assertEqual(str(coordinator._cleanup_error), hook)

    def test_a_release_whose_authority_lapses_is_denied(self):
        def lapse():
            state.grant_revoked = False

        state = self.registered(authorize_lease_release=unittest.mock.Mock(side_effect=lapse))
        self.coordinator._try_release_slot_lease(state)
        self.assertIn('lapsed', str(self.coordinator._cleanup_error))
        self.assertFalse(state.retired)

    def test_a_slot_still_creating_its_relay_is_not_released(self):
        state = self.registered()
        state.creating_relay = True
        self.coordinator._try_release_slot_lease(state)
        self.assertFalse(state.exited)
        self.assertFalse(state.retire_owner_active)

    def test_a_timeout_during_confirmation_keeps_the_slot_unretired(self):
        def confirmed():
            state.retire_timed_out = True
            return True

        state = self.registered(lease_release_confirmed=unittest.mock.Mock(side_effect=confirmed))
        state.store_released = True
        self.coordinator._finalize_slot_hold(state)
        self.assertFalse(state.lease_confirmed_released)

    def test_retirement_is_cancelled_while_creation_is_guarded_or_unstartable(self):
        self.registered()
        self.coordinator.guarded_creation = True
        self.coordinator.on_revoke(0)
        self.assertTrue(self.stop.is_set())
        self.coordinator.guarded_creation = False
        self.stop.clear()
        class Unstartable:
            name = 'unstartable'

            def __init__(self, **kwargs):
                pass

            def start(self):
                raise RuntimeError('no threads')

        with patch.object(sb, 'threading', types.SimpleNamespace(Thread=Unstartable)):
            self.coordinator.on_revoke(0)
            self.assertTrue(self.stop.is_set())
            self.assertEqual((self.coordinator._retire_threads, self.coordinator._slots[0].retiring), ([], False))
            self.assertEqual(str(self.coordinator._cleanup_error), 'no threads')
            # The first recorded error is kept.
            self.coordinator.on_revoke(0)
        self.assertEqual(str(self.coordinator._cleanup_error), 'no threads')

    def test_any_active_skips_failing_and_inactive_slots(self):
        self.registered(0, route_state=unittest.mock.Mock(return_value='pending'))
        self.registered(1, is_revoked=unittest.mock.Mock(side_effect=[False, RuntimeError('hook')]))
        self.assertFalse(self.coordinator.any_active())

    def test_teardown_records_failures_and_stops_at_its_deadline(self):
        with patch.object(self.coordinator, 'remove_created_container', side_effect=RuntimeError('rm')):
            self.coordinator._remove_leftover_container('x' * 64, None)
        self.assertEqual(str(self.coordinator._cleanup_error), 'rm')
        coordinator = sb._SessionSlotCoordinator(threading.Event())
        self.addCleanup(coordinator.release_slot_root_pins)
        coordinator.register_slot(nullcontext(), _full_handle(self.root), self.root)
        coordinator._created_containers.append('y' * 64)
        with patch.object(sb, 'limited_operation_wait', return_value=0), \
                patch.object(coordinator, 'remove_created_container', side_effect=RuntimeError('agent')):
            error = coordinator.teardown_all('a' * 64)
        self.assertEqual(str(error), 'agent')
        coordinator._cleanup_error = None
        with patch.object(sb, 'limited_operation_wait', return_value=0):
            coordinator._exit_uncreated_slots()
        self.assertIn('deadline', str(coordinator._cleanup_error))

    def test_teardown_stops_before_leftovers_once_the_deadline_passes(self):
        self.coordinator._created_containers.append('y' * 64)
        with patch.object(sb, 'limited_operation_wait', return_value=0):
            error = self.coordinator.teardown_all(None)
        self.assertIn('deadline', str(error))

    def test_a_finished_retirement_thread_for_an_unknown_slot_is_ignored(self):
        thread = threading.Thread(target=lambda: None)
        self.coordinator._handle_retire_thread_result(thread, timed_out=False)
        self.assertIsNone(self.coordinator._cleanup_error)



class SlotRelayStartTests(unittest.TestCase):
    def setUp(self):
        self.root = _scratch(self)
        self.stop = threading.Event()
        self.coordinator = sb._SessionSlotCoordinator(self.stop)
        self.addCleanup(self.coordinator.release_slot_root_pins)
        self.job = types.SimpleNamespace(ready_path=self.root / 'ready.log', relay_ready_log=nullcontext,
                                         activate=lambda verify: verify(), ready_fd=None)
        self.handle = _full_handle(self.root, job=self.job, route_state=unittest.mock.Mock(return_value='pending'),
                                   build_relay_args=lambda spec: ['create', *sb._hardening_args(spec), '--name=oc-pod-relay-0', 'img'])
        self.coordinator.register_slot(nullcontext(), self.handle, self.root)

    def start(self, spec, create=b'b' * 64 + b'\n'):
        with patch.object(sb, 'podman', return_value=_done(create)), \
                patch.object(sb, '_verify_relay_prestart'), patch.object(sb, '_start_verified_relay'), \
                patch.object(sb, '_verify_relay_isolation', return_value=b'label'), \
                patch.object(sb, '_verify_prepared_create'), \
                patch.object(sb, '_wait_prepared_relay_bound') as wait:
            return sb._start_slot_relay_deferred(spec, 'pod', self.handle, self.coordinator, [], [], self.stop), wait

    def test_relay_names_come_from_either_flag_form(self):
        self.assertEqual(sb._relay_create_name(['create', '--name=a'], 'd'), 'a')
        self.assertEqual(sb._relay_create_name(['create', '--name'], 'd'), 'd')

    def test_a_prepared_relay_waits_for_readiness_and_a_stop_retires_it(self):
        relay_id, wait = self.start(_spec(_prepared_pod='pod-id'))
        self.assertEqual(relay_id, 'b' * 64)
        wait.assert_called_once()
        self.assertEqual(self.coordinator.verified_receipt(relay_id).name, 'oc-pod-relay-0')
        self.stop.set()
        coordinator = sb._SessionSlotCoordinator(self.stop)
        self.addCleanup(coordinator.release_slot_root_pins)
        coordinator.register_slot(nullcontext(), _full_handle(self.root, route_state=unittest.mock.Mock(
            return_value='pending'), build_relay_args=lambda spec: ['create', *sb._hardening_args(spec), 'img']), self.root)
        with self.assertRaisesRegex(ConnectionError, 'connection_retired'):
            self.coordinator, self.handle = coordinator, coordinator._slots[0].handle
            self.start(_spec())

    def test_an_incomplete_create_id_is_refused_and_leaves_the_create_unconfirmed(self):
        with self.assertRaisesRegex(RuntimeError, 'complete relay container ID'):
            self.start(_spec(), create=b'short\n')
        self.assertTrue(self.coordinator._slots[0].create_unconfirmed)

    def test_a_verified_relay_start_must_report_the_same_id(self):
        receipt = sb._PreparedCreateReceipt('b' * 64, 'default', 'pod', 'relay', 'provider-relay', 'img', 'm')
        with patch.object(sb, '_verify_prepared_create'), patch.object(sb, 'podman', return_value=_done(b'x\n')), \
                self.assertRaisesRegex(RuntimeError, 'confirm the verified relay start'):
            sb._start_verified_relay('b' * 64, receipt)
        with patch.object(sb, '_verify_prepared_create'), \
                patch.object(sb, 'podman', return_value=_done(b'b' * 64 + b'\n')) as podman:
            sb._start_verified_relay('b' * 64, receipt)
        self.assertEqual(podman.call_args.args[:1], ('start',))
        self.stop.set()
        with self.assertRaisesRegex(ConnectionError, 'connection_retired'):
            sb._check_relay_activation(self.handle, self.stop)

    def test_prepared_activation_checks_readiness_inside_the_grant_fence(self):
        receipt = sb._PreparedCreateReceipt('b' * 64, 'default', 'pod', 'relay', 'provider-relay', 'img', 'm')
        with patch.object(sb, '_inspect_prepared_identity', return_value={'ProcessLabel': 'label'}), \
                patch.object(sb, '_verify_prepared_relay_log'), patch.object(sb, 'verify_shared_file'), \
                patch.object(sb, '_require_relay_ready_record') as ready:
            sb._activate_prepared_relay(self.handle, receipt, self.stop)
        ready.assert_called_once_with(self.job, b'label', self.handle.port)

    def test_prepared_starts_need_a_readiness_log_and_a_verified_receipt(self):
        bare = _full_handle(self.root, job=types.SimpleNamespace())
        with self.assertRaisesRegex(RuntimeError, 'readiness log'):
            sb._start_and_verify_slot_relay(_spec(_prepared_pod='p'), 'pod', bare, self.coordinator, [], [], self.stop)
        with patch.object(sb, '_start_slot_relay_deferred', return_value='c' * 64), \
                self.assertRaisesRegex(RuntimeError, 'no verified create receipt'):
            sb._start_and_verify_slot_relay(_spec(_prepared_pod='p'), 'pod', self.handle, self.coordinator, [], [],
                                            self.stop)
        receipt = sb._PreparedCreateReceipt('d' * 64, 'default', 'pod', 'relay', 'provider-relay', 'img', 'm')
        self.coordinator._verified_creates['d' * 64] = receipt
        with patch.object(sb, '_start_slot_relay_deferred', return_value='d' * 64), \
                patch.object(sb, '_activate_prepared_relay') as activate:
            sb._start_and_verify_slot_relay(_spec(_prepared_pod='p'), 'pod', self.handle, self.coordinator, [], [],
                                            self.stop)
        activate.assert_called_once()

    def test_slot_notifications_reach_only_configured_hooks(self):
        options = types.SimpleNamespace(on_slot_prepare=unittest.mock.Mock(), on_slot_begin=unittest.mock.Mock(),
                                        on_slot_finish=unittest.mock.Mock(), on_slot_lease_released=None)
        sb._notify_slot_prepare(options, 'k', container_name='c', slot_root='/r')
        sb._notify_slot_begin(options, 'k', container_name='c', grant_dir='/g', slot_root='/r')
        sb._notify_slot_finish(options, 'k', 'cid')
        sb._notify_slot_lease_released(options, 'k')
        options.on_slot_prepare.assert_called_once_with('k', container_name='c', slot_root='/r')
        options.on_slot_begin.assert_called_once_with('k', container_name='c', grant_dir='/g', slot_root='/r')
        options.on_slot_finish.assert_called_once_with('k', 'cid')



class ProofCutoverTests(unittest.TestCase):
    def setUp(self):
        self.root = _scratch(self)
        self.stop = threading.Event()
        self.coordinator = sb._SessionSlotCoordinator(self.stop)
        self.addCleanup(self.coordinator.release_slot_root_pins)
        self.started = []
        self.gate = types.SimpleNamespace(verify_ready_for_arm=lambda: None)
        self.adapter = types.SimpleNamespace(kind='claude', open_slot=unittest.mock.Mock(side_effect=RuntimeError('open')))
        item = types.SimpleNamespace(spec=types.SimpleNamespace(kind='claude', scoped_id='claude--work',
                                                                qualified_name='claude/work'))
        self.cutover = sb._ProofTurnCutover(
            spec=_spec(), pod_id='pod', coordinator=self.coordinator, sidecars=[], started_relay_ids=self.started,
            stop_event=self.stop, proof_options=types.SimpleNamespace(
                proof_gate=self.gate, on_slot_prepare=None, on_slot_begin=None, on_slot_finish=None,
                on_slot_lease_released=None))
        self.cutover.record_discovery_slot(slot_index=0, item=item, adapter=self.adapter, port=8402,
                                           worker_token='w', ack_digest=None)
        shared = patch.object(sb, 'SHARED_TMP', self.root)
        shared.start()
        self.addCleanup(shared.stop)

    def arm(self):
        return self.cutover.arm_turn_route('row', 'digest')

    def refused(self):
        with self.assertRaisesRegex(ProofGateError, 'proof_gate_not_armed'):
            self.arm()

    def discovery(self, **hooks):
        state = self.coordinator.register_slot(nullcontext(), _full_handle(self.root, **hooks), self.root)
        state.relay_id = 'e' * 64
        return state

    def test_arming_needs_a_recorded_live_discovery_slot(self):
        self.refused()
        self.stop.set()
        self.refused()

    def test_arming_refuses_a_discovery_broker_with_clients_or_an_unreadable_one(self):
        for side_effect in ([False, True], [False, RuntimeError('hook')]):
            with self.subTest(side_effect=side_effect):
                self.coordinator = sb._SessionSlotCoordinator(self.stop)
                self.addCleanup(self.coordinator.release_slot_root_pins)
                self.cutover._coordinator = self.coordinator
                self.discovery(has_active_clients=unittest.mock.Mock(side_effect=side_effect))
                with patch.object(self.coordinator, 'remove_created_container'):
                    self.refused()

    def test_a_retired_discovery_relay_is_forgotten_before_the_turn_slot_opens(self):
        self.discovery()
        self.started.append('e' * 64)
        with patch.object(self.coordinator, 'remove_created_container'), self.assertRaisesRegex(RuntimeError, 'open'):
            self.arm()
        self.assertEqual(self.started, [])

    def test_a_turn_slot_that_fails_validation_is_exited(self):
        self.discovery()
        exited = []

        class Slot:
            def __enter__(self):
                return _handle(slot_index=101, scoped_id='claude--work', provider_label='claude/work')

            def __exit__(self, *args):
                exited.append(args)

        self.adapter.open_slot = lambda *args, **kwargs: Slot()
        with patch.object(self.coordinator, 'remove_created_container'), \
                self.assertRaises(sb.ProviderIntegrityError):
            self.arm()
        self.assertEqual(exited, [(None, None, None)])



def _item(scoped_id='claude--work', kind='claude', models=('m',)):
    return types.SimpleNamespace(spec=types.SimpleNamespace(scoped_id=scoped_id, kind=kind, label='work',
                                                            auth_mode='oauth', qualified_name='claude/work'),
                                 models=models, exposure_hold=None)


class _Term:
    def __init__(self, attended=True):
        self.attended_value, self.output = attended, []

    def attended(self):
        return self.attended_value

    def error(self, message):
        self.output.append(message)

    write = error


class SessionSlotOpeningTests(unittest.TestCase):
    def setUp(self):
        self.root = _scratch(self)
        self.stop = threading.Event()
        self.coordinator = sb._SessionSlotCoordinator(self.stop)
        self.addCleanup(self.coordinator.release_slot_root_pins)
        shared = patch.object(sb, 'SHARED_TMP', self.root)
        shared.start()
        self.addCleanup(shared.stop)

    def context(self, adapter, *, cutover=None, approved=None, prepared_route=None):
        item = _item()
        return item, {
            'spec': _spec(), 'pod_id': 'pod', 'adapters': {'claude': adapter}, 'coordinator': self.coordinator,
            'sidecars': [], 'started_relay_ids': [], 'stop_event': self.stop, 'proof_options': None,
            'cutover': cutover, 'approved_scoped': approved, 'slot_ports': {item.spec.scoped_id: 8402},
            'slot_tokens': {item.spec.scoped_id: 'w'}, 'plan': types.SimpleNamespace(acknowledged_digests={}),
            'prepared_route': prepared_route}

    def test_a_prepared_grant_must_match_the_adapter(self):
        adapter = types.SimpleNamespace(requires_prepared_grant=True)
        item, ctx = self.context(adapter)
        with self.assertRaisesRegex(sb.ProviderIntegrityError, 'prepared_slot_authority_mismatch'):
            sb._open_single_admitted_slot(0, item, ctx)

    def test_the_approved_discovery_slot_is_recorded_for_cutover(self):
        class Slot:
            def __init__(self, **kwargs):
                # _full_handle places the relay paths under the slot root the session created.
                self.handle = _full_handle(kwargs['slot_root'], kwargs['slot_index'], port=kwargs['port'])

            def __enter__(self):
                return self.handle

            def __exit__(self, *args):
                return None

        adapter = types.SimpleNamespace(kind='claude', open_discovery_slot=lambda item, **kwargs: Slot(**kwargs))
        cutover = types.SimpleNamespace(tracked_slot_keys=[], tracked_slot_indices={},
                                        record_discovery_slot=unittest.mock.Mock())
        item, ctx = self.context(adapter, cutover=cutover, approved='claude--work')
        with patch.object(sb, '_start_and_verify_slot_relay', return_value='f' * 64):
            sb._open_single_admitted_slot(0, item, ctx)
        self.assertEqual((cutover.tracked_slot_keys, cutover.tracked_slot_indices), (['disc-0'], {'disc-0': 0}))
        cutover.record_discovery_slot.assert_called_once()
        self.assertEqual(ctx['started_relay_ids'], ['f' * 64])


class SessionTeardownTests(unittest.TestCase):
    def setUp(self):
        self.root = _scratch(self)
        self.stop = threading.Event()
        self.coordinator = sb._SessionSlotCoordinator(self.stop)
        self.addCleanup(self.coordinator.release_slot_root_pins)

    def test_an_incomplete_agent_id_is_refused(self):
        plan = types.SimpleNamespace(admitted=[_item(scoped_id='openai--work', kind='openai')], ui_mode='full')
        xdg_dir = sb._prepare_session_opencode_xdg(self.root)
        with patch.object(sb, 'podman', return_value=_done(b'short\n')), \
                self.assertRaisesRegex(RuntimeError, 'complete agent container ID'):
            sb._start_session_agent(_spec(), plan, Path('/cfg'), xdg_dir, self.coordinator, None)

    def test_proof_slots_must_all_be_confirmed_released(self):
        cutover = types.SimpleNamespace(tracked_slot_keys=['disc-0'], tracked_slot_indices={'disc-0': 0})
        self.assertFalse(sb._all_proof_slots_lease_confirmed(self.coordinator, cutover))
        term = _Term()
        self.assertFalse(sb._release_pins_and_fail_teardown(types.SimpleNamespace(), self.root, term))
        self.assertIn('Retained directory', term.output[0])

    def test_teardown_fails_on_a_cleanup_error_and_keeps_pins_for_a_proof_hook(self):
        term = _Term()
        failing = types.SimpleNamespace(teardown_all=lambda agent: RuntimeError('cleanup'),
                                        release_slot_root_pins=lambda: None)
        self.assertFalse(sb._finalize_session_teardown(failing, None, None, None, {}, self.root, term))
        released = []
        options = types.SimpleNamespace(on_slot_lease_released=released.append)
        cutover = types.SimpleNamespace(tracked_slot_keys=[], tracked_slot_indices={})
        state = {}
        with patch.object(self.coordinator, 'release_slot_root_pins') as pins:
            self.assertTrue(sb._finalize_session_teardown(self.coordinator, None, cutover, options, state, self.root,
                                                          term))
        pins.assert_called_once_with()
        self.assertEqual((released, state), (['agent'], {'clean': True}))
        self.assertTrue(self.root.exists())
        failing = types.SimpleNamespace(teardown_all=lambda agent: None, release_slot_root_pins=lambda: None,
                                        _lock=threading.Lock(), _slots={})
        cutover = types.SimpleNamespace(tracked_slot_keys=['disc-0'], tracked_slot_indices={'disc-0': 0})
        self.assertFalse(sb._finalize_session_teardown(failing, None, cutover, options, {}, self.root, term))

    def test_a_prepared_pod_that_changed_is_refused(self):
        self.assertEqual(sb._spec_for_verified_pod({'a': 1}, 'pod', None), {'a': 1})
        with self.assertRaises(sb.LaunchRefusedError) as caught:
            sb._spec_for_verified_pod({}, 'pod', 'other')
        self.assertEqual(caught.exception.code, 'prepared_pod_changed')

    def test_the_creation_guard_and_attach_refusals(self):
        sb._release_session_creation_guard(self.coordinator, self.stop, {})
        self.coordinator.guarded_creation = True
        state = {'created': unittest.mock.Mock(), 'checkpoint': self.stop.set}
        with self.assertRaisesRegex(ConnectionError, 'connection_retired'):
            sb._release_session_creation_guard(self.coordinator, self.stop, state)
        self.assertFalse(self.coordinator.guarded_creation)
        with self.assertRaisesRegex(ConnectionError, 'connection_retired'):
            sb._attach_session_worker('a' * 64, self.coordinator, self.stop, self.root, {}, None)
        self.stop.clear()
        runner = unittest.mock.Mock(return_value=0)
        cutover = types.SimpleNamespace(arm_turn_route='arm')
        with patch.object(self.coordinator, 'any_active', return_value=True):
            state = {'proof_options': types.SimpleNamespace(agent_runner=runner)}
            self.assertEqual(sb._attach_session_worker('a' * 64, self.coordinator, self.stop, self.root, state,
                                                       cutover), 0)
            runner.assert_called_once_with('a' * 64, self.stop, 'arm')
            with self.assertRaisesRegex(RuntimeError, 'no verified launch receipt'):
                sb._attach_session_worker('a' * 64, self.coordinator, self.stop, self.root, {'prepared_pod': 'p'},
                                          None)


def _approval(**changes):
    values = dict(ui_mode='full', scoped_provider_id='claude--work', approved_model='m', auth_mode='oauth',
                  providers_config_digest='d' * 64)
    values.update(changes)
    return types.SimpleNamespace(**values)


def _plan(*items, **changes):
    values = dict(ui_mode='full', initial_provider_id='claude--work', initial_model='m',
                  admitted=list(items or (_item(),)))
    values.update(changes)
    return types.SimpleNamespace(**values)


def _config(**changes):
    entry = dict(scoped_id='claude--work', enabled=True, kind='claude', label='work', auth_mode='oauth')
    entry.update(changes)
    return types.SimpleNamespace(instances=[types.SimpleNamespace(**entry)])


class PreconfirmedPlanTests(unittest.TestCase):
    def refused(self, code, plan=None, gate=None, config=None, digest='d' * 64, **kwargs):
        with self.assertRaises(sb.LaunchRefusedError) as caught:
            sb._validate_preconfirmed_plan(plan or _plan(), gate or types.SimpleNamespace(approval=_approval()),
                                           config if config is not None else _config(), digest, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_the_preconfirmed_plan_must_match_the_approval_and_configuration(self):
        sb._validate_preconfirmed_plan(_plan(), types.SimpleNamespace(approval=_approval()), _config(), 'd' * 64)
        self.refused('proof_plan_mismatch', plan=_plan(ui_mode='mini'))
        self.refused('proof_plan_mismatch', plan=_plan(initial_model='other'))
        self.refused('proof_plan_mismatch', plan=_plan(_item(), _item()))
        # The approved route is unique, but another provider slot is admitted twice.
        other = _item('google--work', 'google')
        both = _config()
        both.instances.append(types.SimpleNamespace(scoped_id='google--work', enabled=True, kind='google',
                                                    label='work', auth_mode='oauth'))
        self.refused('proof_plan_mismatch', plan=_plan(_item(), other, other), config=both)
        self.refused('proof_config_mismatch', gate=types.SimpleNamespace(approval=_approval(auth_mode='api')))
        self.refused('proof_config_digest_drift', digest='e' * 64)

    def test_a_preconfirmed_plan_needs_a_proof_gate(self):
        options = types.SimpleNamespace(preconfirmed_plan=_plan(), proof_gate=None)
        with self.assertRaises(sb.LaunchRefusedError) as caught:
            sb._resolve_session_plan(_spec(), None, {}, _Term(), options)
        self.assertEqual(caught.exception.code, 'proof_gate_required')


class SessionRunTests(unittest.TestCase):
    def setUp(self):
        self.root = _scratch(self)

    def run_session(self, plan, cleanup_state):
        with patch.object(sb, '_verify_pod_with_containers', return_value=('pod', [])), \
                patch.object(sb, '_session_worker_config', return_value={}), \
                patch.object(sb, '_write_session_opencode_config', return_value=self.root / 'cfg'), \
                patch.object(sb, '_ensure_containers_idle'), \
                patch.object(sb, '_finalize_session_teardown', return_value=True) as teardown:
            with self.assertRaises((ConnectionError, sb.ProviderIntegrityError)) as caught:
                sb._run_multi_slot_session(_spec(), plan, {}, self.root, threading.Event(), _Term(), cleanup_state)
        teardown.assert_called_once()
        return caught.exception

    def test_a_prepared_route_cannot_be_combined_with_a_proof_run(self):
        route = types.SimpleNamespace(retire=unittest.mock.Mock())
        error = self.run_session(_plan(), {'prepared_route': route, 'proof_options': types.SimpleNamespace()})
        self.assertEqual(error.args[0], 'conflicting_session_authority')
        route.retire.assert_called_once_with()

    def test_a_proof_session_with_no_active_slot_is_retired_before_the_worker_starts(self):
        options = types.SimpleNamespace(proof_gate=types.SimpleNamespace(approval=_approval()))
        error = self.run_session(_plan(admitted=[]), {'proof_options': options})
        self.assertEqual(error.code, 'connection_retired')

    def test_qualification_requires_an_attended_qualified_host(self):
        term = _Term(attended=False)
        self.assertEqual(sb._qualify_session(term), 2)
        with patch.object(sb, 'check_devbox', side_effect=RuntimeError('not a devbox')):
            self.assertEqual(sb._qualify_session(_Term()), 1)
        with patch.object(sb, '_validate_spec', side_effect=lambda spec: spec):
            self.assertEqual(sb.run_interactive_session(_spec(), _Term(attended=False)), 2)


class BrokerLockRetryAndStreamEndBehaviorTests(_BrokerCase):
    def test_broker_busy_retry_fence_truncation_and_error_handling_edges(self):
        import contextlib
        from oc_openai.profiles import ProfileError
        from oc_openai.session_broker import StreamAborted
        from oc_openai.cli import Reason, RouteUnavailable

        broker = self.broker(usage=False)

        # 1. _check_selected_with_retry recovers from transient profile_storage_busy,
        #    and aborts cleanly on non-busy ProfileError or turn revocation.
        calls = {"n": 0}

        def flaky_selected():
            calls["n"] += 1
            if calls["n"] == 1:
                raise ProfileError("profile_storage_busy")
            return True

        broker._is_selected = flaky_selected
        broker._check_selected_with_retry(fail_exc=lambda: StreamAborted("session_revoked"))
        self.assertEqual(calls["n"], 2)

        broker._is_selected = lambda: (_ for _ in ()).throw(ProfileError("profile_storage_unavailable"))
        with self.assertRaises(StreamAborted):
            broker._check_selected_with_retry(fail_exc=lambda: StreamAborted("session_revoked"))

        broker._is_selected = lambda: (_ for _ in ()).throw(ProfileError("profile_storage_busy"))
        with patch.object(sb, "_TRANSIENT_LOCK_RETRY_SECONDS", 0.01):
            with self.assertRaises(StreamAborted):
                broker._check_selected_with_retry(fail_exc=lambda: StreamAborted("session_revoked"))

        broker._revoked.set()
        with self.assertRaises(StreamAborted):
            broker._check_selected_with_retry(fail_exc=lambda: StreamAborted("session_revoked"))
        broker._revoked.clear()
        broker._is_selected = None

        # 2. _verify_fenced_state_locked translates RouteUnavailable to StreamAborted("session_revoked"),
        #    and _wait_transient_busy handles both turn revocation and busy deadline expiry.
        @contextlib.contextmanager
        def retired_fence():
            raise RouteUnavailable(Reason.CONNECTION_CHANGED)
            yield

        s_peer, s_client = socket.socketpair()
        self.addCleanup(s_peer.close)
        self.addCleanup(s_client.close)
        broker._authorization = retired_fence
        with self.assertRaises(StreamAborted):
            broker._send_fenced(s_peer, b"data: hi\n\n")
        broker._authorization = None

        broker._revoked.set()
        with self.assertRaises(StreamAborted):
            broker._wait_transient_busy(time.monotonic() + 1.0)
        broker._revoked.clear()

        with self.assertRaises(TimeoutError):
            broker._wait_transient_busy(time.monotonic() - 0.1)

        # 3. _pump_upstream_events: trailing OSError on final chunked terminator counts as a failure
        #    when response.completed was NOT delivered, whereas it is absorbed after completed delivery
        #    on an interactive non-proof turn.
        class _IncompleteProjector:
            completed_seen = False
            def finalize(self):
                return []

        def _fail_on_terminator(_peer, payload):
            if payload == b"0\r\n\r\n":
                raise OSError("broken pipe")

        with patch.object(broker, "_send_fenced", side_effect=_fail_on_terminator):
            with self.assertRaises(OSError):
                broker._pump_upstream_events(
                    s_peer, [], _IncompleteProjector(), {"headers_sent": False, "delivered_completed": False}, None,
                )

        class _CompletedProjector:
            completed_seen = True
            def finalize(self):
                return [b'event: response.completed\ndata: {"type":"response.completed"}\n\n']

        st_done = {"headers_sent": False, "delivered_completed": False}
        with patch.object(broker, "_send_fenced", side_effect=_fail_on_terminator):
            broker._pump_upstream_events(s_peer, [], _CompletedProjector(), st_done, None)
        self.assertTrue(st_done["delivered_completed"])

        # Proof-gated turns never absorb a trailing terminator error even after response.completed.
        broker._proof_gate = object()
        with patch.object(broker, "_send_fenced", side_effect=_fail_on_terminator):
            with self.assertRaises(OSError):
                broker._pump_upstream_events(
                    s_peer, [], _CompletedProjector(), {"headers_sent": False, "delivered_completed": False}, None,
                )
        broker._proof_gate = None

        # 4. _record_turn_error_flags skips backoff on profile_storage_busy and leaves non-busy untouched.
        att_busy = {"skip_backoff": False, "clean_prestream_refusal": False}
        broker._record_turn_error_flags(
            ProfileError("profile_storage_busy"), att_busy, {"headers_sent": False}, "high",
        )
        self.assertTrue(att_busy["skip_backoff"])

        att_other = {"skip_backoff": False, "clean_prestream_refusal": False}
        broker._record_turn_error_flags(
            ProfileError("profile_storage_unavailable"), att_other, {"headers_sent": False}, "high",
        )
        self.assertFalse(att_other["skip_backoff"])

        # 5. _reply_peer_error falls back to generic closed-text error when effort/model are absent.
        p_srv, p_cli = socket.socketpair()
        self.addCleanup(p_srv.close)
        self.addCleanup(p_cli.close)
        broker._reply_peer_error(
            p_srv,
            "chatgpt_reasoning_effort_unsupported",
            state={"requested_effort": None, "model": MODEL},
        )
        p_srv.shutdown(socket.SHUT_WR)
        raw_reply = p_cli.recv(4096).decode("utf-8")
        self.assertIn("400 Bad Request", raw_reply)
        self.assertNotIn("Reasoning effort 'None'", raw_reply)

        # 6. _handle_route_or_connection_error replies HTTP 503 storage_busy on profile_storage_busy.
        p2_srv, p2_cli = socket.socketpair()
        self.addCleanup(p2_srv.close)
        self.addCleanup(p2_cli.close)
        st_busy = {"headers_sent": False, "outcome": ""}
        handled = broker._handle_route_or_connection_error(
            p2_srv, threading.Event(), st_busy, ProfileError("profile_storage_busy"),
        )
        p2_srv.shutdown(socket.SHUT_WR)
        busy_reply = p2_cli.recv(4096).decode("utf-8")
        self.assertTrue(handled)
        self.assertEqual(st_busy["outcome"], "profile_storage_busy")
        self.assertIn("503 Service Unavailable", busy_reply)
        self.assertIn("storage_busy", busy_reply)


if __name__ == '__main__':
    unittest.main()
