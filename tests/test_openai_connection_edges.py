"""Edge cases of the OpenAI connection, route and recovery modules that the scenario suites do not reach.

Nothing here reaches Podman, the host bridge or the network. State lives in private scratch directories,
and every host or provider call is replaced by a scripted fake.
"""

from contextlib import ExitStack, contextmanager
import errno
import io
import json
import fcntl
import os
from pathlib import Path
import pwd
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import sys
import termios
import unittest
import unittest.mock
from unittest.mock import patch

from oc_openai import acceptance
from oc_openai import connection_state as state
from oc_openai import cli
from oc_openai import exposure
from oc_openai import historical_catalog as catalog
from oc_openai.cli import MODEL, PROPOSAL_MARKER, ConnectionBinding, WorkerEvidence
from oc_openai.exposure import Diagnostic, ExposureError, ExposureLedger, Phase, RecoveryMode, Slot
from oc_openai.live import StreamRouteUnavailable, WorkerRouteUnavailable
from oc_openai.connection_state import ConnectionError as StateError


def _scratch(test):
    directory = TemporaryDirectory()
    test.addCleanup(directory.cleanup)
    path = Path(directory.name)
    path.chmod(0o700)
    return path


def _directory_fd(test, path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    test.addCleanup(os.close, fd)
    return fd


class HistoricalCatalogTests(unittest.TestCase):
    def test_a_lineage_with_a_missing_or_empty_part_is_refused(self):
        record = {field: 'value' for field in catalog._LINEAGE_FIELDS}
        self.assertRegex(catalog._lineage(record), r'^[a-f0-9]{64}$')
        for field in catalog._LINEAGE_FIELDS:
            for value in (None, '', 7):
                with self.subTest(field=field, value=value), self.assertRaises(StateError):
                    catalog._lineage({**record, field: value})

    def test_an_uncompleted_capture_publishes_nothing(self):
        root = _scratch(self)
        directory = _directory_fd(self, root)
        with catalog.CatalogCapture() as capture:
            capture.publish_observation(directory, None, 'a' * 64)
        self.assertEqual(os.listdir(root), [])

    def test_a_receipt_beyond_the_size_bound_is_never_written(self):
        root = _scratch(self)
        directory = _directory_fd(self, root)
        receipt = catalog.HistoricalCatalog(1.0, (MODEL,))
        with self.assertRaises(StateError):
            catalog._write_receipt(directory, 'a' * catalog._MAX_BYTES, receipt)
        self.assertEqual(os.listdir(root), [])
        catalog._write_receipt(directory, 'b' * 64, receipt)
        saved = json.loads((root / catalog._NAME).read_bytes())
        self.assertEqual(saved['models'], [MODEL])
        self.assertEqual(os.listdir(root), [catalog._NAME])


BINDING = ConnectionBinding('r' * 43, 'g' * 43, MODEL, 'personal', 'e' * 43)
OTHER = ConnectionBinding('r' * 43, 'h' * 43, MODEL, 'personal', 'e' * 43)
GOOD_EVIDENCE = WorkerEvidence(True, True, True, True)
SOURCE = 'a' * 64


class Terminal:
    def __init__(self, *answers, attended=True):
        self.answers = list(answers)
        self.output = []
        self._attended = attended

    def attended(self):
        return self._attended

    def write(self, message):
        self.output.append(message)

    error = write

    def confirm(self, message):
        self.write(message)
        return self.answers.pop(0)


def _stream_error():
    return StreamRouteUnavailable(SimpleNamespace(code='provider_network_error', describe=lambda: 'stream detail'))


def _worker_error():
    return WorkerRouteUnavailable(SimpleNamespace(phase='initial', fault=SimpleNamespace(value='native')))


class Backend:
    """A scripted backend: `bindings` answers each connection() call in turn, then repeats its last value."""

    def __init__(self, *bindings, ticket=None, response=PROPOSAL_MARKER, evidence=GOOD_EVIDENCE, propose_error=None,
                 prove_error=None, fallbacks=()):
        self.bindings = list(bindings) or [BINDING]
        self.ticket = ticket
        self.response = response
        self.evidence = evidence
        self.propose_error = propose_error
        self.prove_error = prove_error
        self.media_fallbacks = dict(fallbacks)
        self.approved = []
        self.ledger = SimpleNamespace(approve=lambda *args: self.approved.append(args))
        self.proved = []

    def connection(self):
        return self.bindings.pop(0) if len(self.bindings) > 1 else self.bindings[0]

    def require_acceptance(self, proposal, recovery=None):
        return self.ticket

    def propose(self, proposal, diagnostic=None):
        if self.propose_error is not None:
            raise self.propose_error
        return self.response

    def prove(self, worker):
        self.proved.append(worker)
        if self.prove_error is not None:
            raise self.prove_error
        return self.evidence

    @contextmanager
    def recovery_proof(self, proposal, source):
        yield self


def _diagnostic(stream):
    slot = Slot('1' * 32, 'b' * 64, Phase.ORCHESTRATOR)
    return Diagnostic(slot, Slot('2' * 32, 'b' * 64, Phase.ORCHESTRATOR), slot if stream else None)


class AcceptanceTests(unittest.TestCase):
    def run_attended(self, terminal, backend, **options):
        return acceptance.run_attended(terminal, backend_factory=lambda: backend, **options)

    def test_an_unattended_terminal_or_an_invalid_mode_is_refused_before_any_backend(self):
        def factory():
            raise AssertionError('backend built')

        self.assertEqual(acceptance.run_attended(Terminal(attended=False), backend_factory=factory), 2)
        for options in ({'recovery': 'first'}, {'recovery_source': 'A' * 64},
                        {'recovery_source': SOURCE, 'recovery': RecoveryMode.FIRST}):
            with self.subTest(options=options):
                self.assertEqual(acceptance.run_attended(Terminal(), backend_factory=factory, **options), 2)

    def test_an_invalid_binding_refuses_the_proof_and_the_recovery(self):
        bad = ConnectionBinding('r' * 43, 'g' * 43, 'other-model', 'personal', 'e' * 43)
        for options in ({}, {'recovery_source': SOURCE}):
            with self.subTest(options=options):
                terminal = Terminal()
                backend = Backend(bad)
                self.assertEqual(self.run_attended(terminal, backend, **options), 1)
                self.assertIn('connected ChatGPT account', terminal.output[-1])
                self.assertEqual(backend.proved, [])

    def test_a_recovery_ticket_of_the_wrong_kind_is_refused(self):
        for mode, ticket in ((RecoveryMode.FIRST, None), (RecoveryMode.FIRST, _diagnostic(True)),
                             (RecoveryMode.STREAM, _diagnostic(False))):
            with self.subTest(mode=mode, ticket=ticket):
                terminal = Terminal()
                self.assertEqual(self.run_attended(terminal, Backend(ticket=ticket), recovery=mode), 1)
                self.assertTrue(terminal.output[-1].startswith('Workstation'))

    def test_a_stream_failure_is_described_only_for_the_stream_diagnostic(self):
        for mode, ticket, detailed in ((None, None, False), (RecoveryMode.FIRST, _diagnostic(False), False),
                                       (RecoveryMode.STREAM, _diagnostic(True), True)):
            with self.subTest(mode=mode):
                terminal = Terminal(True)
                backend = Backend(ticket=ticket, propose_error=_stream_error())
                self.assertEqual(self.run_attended(terminal, backend, recovery=mode), 1)
                self.assertEqual('stream detail' in terminal.output, detailed)

    def test_a_changed_connection_after_the_proposal_starts_no_worker(self):
        # One confirmation only: a second prompt would fail the test.
        terminal = Terminal(True)
        backend = Backend(BINDING, BINDING, OTHER)
        self.assertEqual(self.run_attended(terminal, backend), 1)
        self.assertEqual(backend.proved, [])
        self.assertEqual(terminal.answers, [])
        self.assertIn('changed', terminal.output[-1])

    def test_recovery_refuses_a_change_a_wrong_marker_or_an_unproven_worker(self):
        cases = (
            ('connection changed', Backend(BINDING, OTHER), False),
            ('wrong marker', Backend(response='other'), False),
            ('worker changed', Backend(BINDING, BINDING, OTHER), False),
            ('weak evidence', Backend(evidence=WorkerEvidence(True, True, False, True)), True),
        )
        for label, backend, proved in cases:
            with self.subTest(label):
                self.assertEqual(self.run_attended(Terminal(True), backend, recovery_source=SOURCE), 1)
                self.assertEqual(bool(backend.proved), proved)
        terminal = Terminal(False)
        self.assertEqual(self.run_attended(terminal, Backend(), recovery_source=SOURCE), 1)
        self.assertEqual(terminal.output[-1], 'Cancelled.')

    def test_recovery_failures_are_described_and_media_fallbacks_reported(self):
        fallbacks = {Phase.INITIAL: 'image_url'}
        for error, detail in ((_stream_error(), 'stream detail'), (_worker_error(), 'Managed OpenCode initial')):
            with self.subTest(error=type(error).__name__):
                terminal = Terminal(True)
                backend = Backend(prove_error=error, fallbacks=fallbacks)
                self.assertEqual(self.run_attended(terminal, backend, recovery_source=SOURCE), 1)
                self.assertTrue(any(line.startswith(detail) for line in terminal.output), terminal.output)
                self.assertIn('OpenAI response media compatibility used for initial: image_url.', terminal.output)
                self.assertEqual(len(backend.approved), 1)
        terminal = Terminal(True)
        self.assertEqual(self.run_attended(terminal, Backend(fallbacks=fallbacks), recovery_source=SOURCE), 0)
        self.assertEqual(terminal.output[-1], 'OpenAI response media compatibility used for initial: image_url.')


def _record(run, phase=Phase.ORCHESTRATOR, actual=None, binding='b' * 64):
    return {'run': run, 'binding': binding, 'phase': phase.value, 'max_input': exposure._INPUT_LIMIT,
            'max_output': exposure._OUTPUT_LIMIT, 'actual': actual}


class ExposureRecordTests(unittest.TestCase):
    """The exposure ledger's own record checks, which the higher layers rely on."""

    def setUp(self):
        self.root = _scratch(self)
        self.ledger = ExposureLedger(self.root)

    def put(self, name, data, mode=0o600):
        path = self.root / name
        path.write_bytes(data if type(data) is bytes else json.dumps(data).encode('ascii'))
        path.chmod(mode)
        return path

    def test_a_binding_digest_needs_three_local_ids(self):
        local = 'r' * 43
        self.assertRegex(exposure.binding_digest(local, local), r'^[0-9a-f]{64}$')
        for parts in ((local[:-1], local), (local, 1), (local, local, 'bad id'), (local, local, b'r' * 43)):
            with self.subTest(parts=parts), self.assertRaisesRegex(ExposureError, 'invalid_connection_binding'):
                exposure.binding_digest(*parts)

    def test_diagnostic_and_recovery_records_outside_their_shape_are_refused(self):
        diagnostic = {**_record('1' * 32), 'original_run': '2' * 32}
        exposure._validate_diagnostic_record(exposure._DIAGNOSTIC, diagnostic)
        for record in ({**diagnostic, 'phase': 'final'}, {**diagnostic, 'max_input': 1},
                       {**diagnostic, 'original_run': 'x'}, {**diagnostic, 'actual': [1]}):
            with self.subTest(record=record), self.assertRaisesRegex(ExposureError, 'invalid_exposure_record'):
                exposure._validate_diagnostic_record(exposure._DIAGNOSTIC, record)
        stream = {**diagnostic, 'previous_diagnostic_run': 'x'}
        with self.assertRaisesRegex(ExposureError, 'invalid_exposure_record'):
            exposure._validate_diagnostic_record(exposure._STREAM_DIAGNOSTIC, stream)
        recovery = {'version': 1, 'prior': ['1' * 32], 'source': 'a' * 64, 'phases': [_record('3' * 32)]}
        self.assertEqual(exposure._validate_recovery_record(exposure._RECOVERY_PROOF, recovery), (True, 1))
        for record in ({**recovery, 'phases': []}, {**recovery, 'phases': 'none'},
                       {**recovery, 'phases': [_record('3' * 32, Phase.INITIAL)]}, {**recovery, 'prior': ['x']}):
            with self.subTest(record=record), self.assertRaisesRegex(ExposureError, 'invalid_exposure_record'):
                exposure._validate_recovery_record(exposure._RECOVERY_PROOF, record)

    def test_canary_records_outside_their_shape_are_refused(self):
        canary = {
            'run_id': '1' * 32, 'binding': 'b' * 64, 'model': 'gpt-fixture', 'history_digest': 'c' * 64,
            'max_input': exposure._INPUT_LIMIT, 'max_output': exposure._OUTPUT_LIMIT,
            'outcome': 'unsettled', 'actual': None,
        }
        self.assertEqual(set(canary), set(exposure._CANARY_REQ_KEYS))
        self.assertEqual(exposure._validate_canary_record(exposure._CANARY, canary), (True, 1))
        linked = {**canary, 'prior_canary_run_id': '2' * 32, 'prior_canary_digest': 'd' * 64}
        self.assertEqual(exposure._validate_canary_record(exposure._CANARY_RECOVERY, linked), (True, 1))
        cases = (
            (exposure._CANARY, [canary]),
            (exposure._CANARY, {**canary, 'max_input': exposure._INPUT_LIMIT + 1}),
            (exposure._CANARY, {**canary, 'delivered': 1}),
            (exposure._CANARY, {**canary, 'model': 'bad model'}),
            (exposure._CANARY, {**canary, 'actual': [0, 0]}),
            (exposure._CANARY, {**canary, 'delivered': True}),
            (exposure._CANARY_RECOVERY, canary),
            (exposure._CANARY_RECOVERY, {**linked, 'prior_canary_run_id': canary['run_id']}),
            (exposure._CANARY_RECOVERY, {**linked, 'prior_canary_digest': 'D' * 64}),
        )
        for name, record in cases:
            with self.subTest(name=name, record=record):
                with self.assertRaisesRegex(ExposureError, 'invalid_exposure_record'):
                    exposure._validate_canary_record(name, record)

    def test_a_phase_after_an_unsettled_or_over_budget_phase_is_refused(self):
        settled = _record('1' * 32, actual=[1, 1])
        exposure._validate([settled, _record('1' * 32, Phase.INITIAL)])
        for previous in (_record('1' * 32), _record('1' * 32, actual=[exposure._INPUT_LIMIT + 1, 0])):
            with self.subTest(previous=previous), self.assertRaises(ValueError):
                exposure._validate([previous, _record('1' * 32, Phase.INITIAL)])
        for records in ('[]', None, [settled] * (exposure._MAX_SLOTS + 1)):
            with self.subTest(records=type(records)), self.assertRaises(ValueError):
                exposure._validate(records)
        with self.assertRaises(ValueError):
            exposure._unique([('run', 1), ('run', 2)])

    def test_an_untrusted_store_or_ledger_file_is_refused(self):
        self.root.chmod(0o750)
        with self.assertRaisesRegex(ExposureError, 'untrusted_exposure_store'):
            self.ledger.require_quiescent()
        self.root.chmod(0o700)
        lock = self.put(exposure._LOCK, b'', mode=0o640)
        with self.assertRaisesRegex(ExposureError, 'untrusted_exposure_store'):
            self.ledger.require_quiescent()
        lock.chmod(0o600)
        ledger_file = self.put(exposure._LEDGER, [], mode=0o640)
        with self.assertRaisesRegex(ExposureError, 'untrusted_exposure_store'):
            self.ledger.require_quiescent()
        ledger_file.chmod(0o600)
        self.ledger.require_quiescent()
        os.link(ledger_file, self.root / 'second-name.json')
        with self.assertRaisesRegex(ExposureError, 'untrusted_exposure_store'):
            self.ledger.require_quiescent()
        (self.root / 'second-name.json').unlink()
        self.ledger.require_quiescent()
        missing = ExposureLedger(self.root / 'missing')
        with self.assertRaisesRegex(ExposureError, 'exposure_store_unavailable'):
            missing.require_quiescent()

    def test_a_ledger_file_that_is_not_a_bounded_unique_record_list_is_refused(self):
        oversized = b'[' + b' ' * exposure._MAX_BYTES + b']'
        for data in (oversized, b'{}', b'[{"run": 1, "run": 2}]', b'[NaN]'):
            with self.subTest(data=data[:12]):
                self.put(exposure._LEDGER, data)
                with self.assertRaisesRegex(ExposureError, 'invalid_exposure_record'):
                    self.ledger.require_quiescent()

    def test_a_hold_file_that_cannot_be_trusted_is_refused(self):
        self.put(exposure._LEDGER, [])
        self.assertFalse(self.ledger.inspect_hold().blocked)
        self.ledger.require_dispatch_allowed()
        self.put(exposure._LEDGER, {})
        with self.assertRaisesRegex(ExposureError, 'invalid_exposure_record'):
            self.ledger.inspect_hold()
        self.put(exposure._LEDGER, b'[' + b' ' * exposure._MAX_BYTES + b']')
        with self.assertRaisesRegex(ExposureError, 'invalid_exposure_record'):
            self.ledger.inspect_hold()
        self.put(exposure._LEDGER, [], mode=0o640)
        with self.assertRaisesRegex(ExposureError, 'untrusted_exposure_store'):
            self.ledger.inspect_hold()
        (self.root / exposure._LEDGER).unlink()
        (self.root / exposure._LEDGER).symlink_to(self.root / 'elsewhere.json')
        with self.assertRaisesRegex(ExposureError, 'untrusted_exposure_store'):
            self.ledger.inspect_hold()

    def test_a_stream_diagnostic_that_does_not_follow_its_history_is_refused(self):
        original = _record('1' * 32)
        first = {**_record('2' * 32), 'original_run': '1' * 32}
        stream = {**_record('3' * 32), 'original_run': '1' * 32, 'previous_diagnostic_run': '2' * 32}
        files = {exposure._LEDGER: (b'', [original]), exposure._DIAGNOSTIC: (b'', first)}
        exposure.ExposureLedger._validate_diagnostic_links({**files, exposure._STREAM_DIAGNOSTIC: (b'', stream)})
        for changed in ({**stream, 'original_run': '4' * 32}, {**stream, 'previous_diagnostic_run': '4' * 32},
                        {**stream, 'binding': 'e' * 64}, {**stream, 'run': '2' * 32}):
            with self.subTest(changed=changed), self.assertRaisesRegex(ExposureError, 'invalid_exposure_record'):
                exposure.ExposureLedger._validate_diagnostic_links(
                    {**files, exposure._STREAM_DIAGNOSTIC: (b'', changed)})

    def test_invalid_slots_usage_and_tickets_are_refused_before_the_store(self):
        slot = Slot('1' * 32, 'b' * 64, Phase.ORCHESTRATOR)
        bad = Slot('x', 'b' * 64, Phase.ORCHESTRATOR)
        for operation in (self.ledger.require_next, self.ledger.reserve):
            with self.subTest(operation=operation.__name__):
                with self.assertRaisesRegex(ExposureError, 'invalid_exposure_slot'):
                    operation(bad)
        with self.assertRaisesRegex(ExposureError, 'unmatched_exposure_settlement'):
            self.ledger.settle(slot, 1, 1)
        with self.assertRaisesRegex(ExposureError, 'diagnostic_unavailable'):
            self.ledger.prepare_diagnostic(slot)
        with self.assertRaisesRegex(ExposureError, 'diagnostic_unavailable'):
            self.ledger.reserve_diagnostic(object())
        ticket = Diagnostic(slot, Slot('2' * 32, 'b' * 64, Phase.ORCHESTRATOR))
        for usage in ((-1, 0), (0, True)):
            with self.subTest(usage=usage), self.assertRaisesRegex(ExposureError, 'invalid_terminal_usage'):
                self.ledger.settle_diagnostic(ticket, *usage)
        self.assertEqual(os.listdir(self.root), [exposure._LOCK])


class ScriptedTty:
    """Answer the terminal checks of StreamTerminal for a reader and writer on pipes.

    `ptn` is what TIOCGPTN does on each stream: an errno to raise, or None to succeed as a pty master would.
    """

    def __init__(self, test, *, foreground=True, ptn=errno.ENOTTY, devices=(5, 5, 5), tty_error=None):
        self.test = test
        read_fd, self.feed_fd = os.pipe()
        self.reader = os.fdopen(read_fd, 'r')
        test.addCleanup(self.reader.close)
        test.addCleanup(self.end_input)
        self.output_fd, write_fd = os.pipe()
        self.writer = os.fdopen(write_fd, 'w')
        test.addCleanup(self.writer.close)
        test.addCleanup(os.close, self.output_fd)
        self.terminal = cli.StreamTerminal(self.reader, self.writer, io.StringIO())
        self.foreground = foreground
        self.ptn = ptn
        self.devices = devices
        self.tty_error = tty_error
        self.flushes = []

    def type(self, data):
        os.write(self.feed_fd, data)

    def end_input(self):
        if self.feed_fd is not None:
            os.close(self.feed_fd)
            self.feed_fd = None

    def _open(self, path, *args, **kwargs):
        self.test.assertEqual(path, '/dev/tty')
        if self.tty_error is not None:
            raise self.tty_error
        return open(os.devnull, 'rb', buffering=0)

    def _ioctl(self, fd, request, argument):
        if request == cli._TIOCGPTN:
            if self.ptn is None:
                return b'\0' * 4
            raise OSError(self.ptn, 'scripted')
        order = {self.reader.fileno(): 1, self.writer.fileno(): 2}.get(fd, 0)
        return self.devices[order].to_bytes(4, 'little')

    @contextmanager
    def active(self):
        pgrp = os.getpgrp()
        with ExitStack() as stack:
            stack.enter_context(patch.object(cli, 'open', self._open, create=True))
            stack.enter_context(patch.object(cli, 'ioctl', self._ioctl))
            stack.enter_context(patch.object(cli.os, 'tcgetpgrp',
                                             lambda fd: pgrp if self.foreground else pgrp + 1))
            stack.enter_context(patch.object(cli.termios, 'tcflush', lambda fd, queue: self.flushes.append(fd)))
            yield self.terminal


class StreamTerminalTests(unittest.TestCase):
    def test_only_the_foreground_controlling_terminal_is_attended(self):
        tty = ScriptedTty(self)
        with tty.active() as terminal:
            self.assertTrue(terminal.attended())
        cases = (
            dict(foreground=False), dict(ptn=errno.EIO), dict(ptn=None), dict(devices=(5, 6, 5)),
            dict(devices=(5, 5, 6)), dict(tty_error=OSError(errno.ENXIO, 'no tty')),
        )
        for options in cases:
            with self.subTest(**{key: str(value) for key, value in options.items()}):
                with ScriptedTty(self, **options).active() as terminal:
                    self.assertFalse(terminal.attended())

    def test_confirmation_needs_an_exact_short_yes_from_an_attended_terminal(self):
        for data, expected in ((b'y\n', True), (b'YES\n', True), (b'n\n', False), (b'yes please\n', False),
                               (b'', False)):
            with self.subTest(data=data):
                tty = ScriptedTty(self)
                tty.type(data)
                if not data:
                    tty.end_input()
                with tty.active() as terminal:
                    self.assertIs(terminal.confirm('Continue?'), expected)
                self.assertIn(tty.reader.fileno(), tty.flushes)
        tty = ScriptedTty(self, foreground=False)
        with tty.active() as terminal:
            self.assertFalse(terminal.confirm('Continue?'))
        self.assertEqual(tty.flushes, [])
        tty = ScriptedTty(self)
        with tty.active() as terminal, patch.object(cli.termios, 'tcflush', side_effect=termios.error('gone')):
            self.assertFalse(terminal.confirm('Continue?'))

    def test_a_choice_must_be_an_attended_number_in_range(self):
        options = ('first', 'second')
        for data, expected in ((b'2\n', 1), (b'1\n', 0), (b'3\n', None), (b'0\n', None), (b'two\n', None),
                               (b'\n', None), (b'123456789\n', None)):
            with self.subTest(data=data):
                tty = ScriptedTty(self)
                tty.type(data)
                with tty.active() as terminal:
                    self.assertEqual(terminal.choose('Pick one', options), expected)
        with ScriptedTty(self).active() as terminal:
            self.assertIsNone(terminal.choose('Pick one', ()))
        with ScriptedTty(self, foreground=False).active() as terminal:
            self.assertIsNone(terminal.choose('Pick one', options))
        tty = ScriptedTty(self)
        tty.type(b'1\n')
        with tty.active() as terminal:
            answers = iter((True, False))
            with patch.object(terminal, 'attended', lambda: next(answers)):
                self.assertIsNone(terminal.choose('Pick one', options))
        with ScriptedTty(self).active() as terminal, patch.object(cli.termios, 'tcflush', side_effect=OSError):
            self.assertIsNone(terminal.choose('Pick one', options))


class CommandTests(unittest.TestCase):
    def test_a_cleanup_failure_names_its_receipt_only_when_it_has_one(self):
        for leaf, lines in ((None, 1), ('oc-i4a-abcdefgh', 2)):
            with self.subTest(leaf=leaf):
                terminal = Terminal()
                self.assertEqual(cli.report_failure(terminal, cli.ManagedCleanup(leaf)), 1)
                self.assertEqual(len(terminal.output), lines)
                self.assertEqual(terminal.output[0], 'Managed worker cleanup needs verification.')

    def test_a_missing_live_module_is_unavailable_but_other_import_errors_propagate(self):
        for name, expected in (('oc_openai.live', cli.RouteUnavailable), ('oc_providers', ModuleNotFoundError)):
            with self.subTest(name=name):
                error = ModuleNotFoundError('missing', name=name)
                with patch.dict(sys.modules, {'oc_openai.live': None}), \
                        patch('builtins.__import__', side_effect=error):
                    with self.assertRaises(expected):
                        cli._production_backend()
        sentinel = object()
        with patch('oc_openai.live.make_backend', return_value=sentinel):
            self.assertIs(cli._production_backend(), sentinel)

    def test_status_with_an_inconsistent_shape_is_refused(self):
        saved = (cli.SavedProfile('personal', True),)
        for status in (None, cli.ConnectionStatus(list(saved), None), cli.ConnectionStatus(saved, 'work'),
                       cli.ConnectionStatus(saved, 'Bad Label')):
            with self.subTest(status=status):
                backend = SimpleNamespace(status=lambda status=status: status)
                with self.assertRaises(cli.RouteUnavailable):
                    cli._local_status(backend)
        terminal = Terminal()
        backend = SimpleNamespace(status=lambda: cli.ConnectionStatus(saved, None))
        self.assertEqual(cli.run(['status'], terminal=terminal, backend_factory=lambda: backend), 0)
        self.assertEqual(terminal.output, ['personal (saved, not checked)', 'No saved registration is active.'])

    def test_sign_in_stops_if_the_terminal_leaves_the_foreground(self):
        answers = iter((True, False))
        terminal = Terminal()
        terminal.attended = lambda: next(answers)
        launch = unittest.mock.Mock(return_value=True)
        with self.assertRaises(cli.RouteUnavailable) as caught:
            cli._present_sign_in(terminal, 'http://127.0.0.1/sign-in', launch, manual=False)
        self.assertIs(caught.exception.reason, cli.Reason.FOREGROUND_REQUIRED)
        launch.assert_not_called()

    def test_verify_disconnect_and_connect_report_through_the_command(self):
        from oc_providers.contracts import ReadinessState, VerifyResult

        good = VerifyResult(provider='openai', label='personal', readiness=ReadinessState.READY, models=('a', 'b'))
        backend = SimpleNamespace(verify=lambda: good)
        terminal = Terminal()
        self.assertEqual(cli.run(['verify'], terminal=terminal, backend_factory=lambda: backend), 0)
        self.assertEqual(terminal.output, ['Verified ChatGPT registration personal (ready): a, b'])
        for result in (VerifyResult(provider='openai', label='personal', readiness=ReadinessState.READY, models=()),
                       VerifyResult(provider='openai', label='Bad Label', readiness=ReadinessState.READY,
                                    models=('a',))):
            with self.subTest(result=result):
                terminal = Terminal()
                backend = SimpleNamespace(verify=lambda result=result: result)
                self.assertEqual(cli.run(['verify'], terminal=terminal, backend_factory=lambda: backend), 1)
        disconnected = []
        backend = SimpleNamespace(disconnect=lambda *label: disconnected.append(label) or True)
        terminal = Terminal()
        self.assertEqual(cli.run(['disconnect', 'work'], terminal=terminal, backend_factory=lambda: backend), 0)
        self.assertEqual(disconnected, [('work',)])
        self.assertEqual(terminal.output, ['ChatGPT registration work is disconnected on this workstation.'])
        backend = SimpleNamespace(active_label=lambda: 'Bad Label', connect=unittest.mock.Mock())
        terminal = Terminal()
        self.assertEqual(cli.run(['connect', 'work'], terminal=terminal, backend_factory=lambda: backend), 1)
        backend.connect.assert_not_called()


def _home_scratch(test):
    # The state code trusts only directories whose ancestors are not group or world writable.
    home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
    directory = TemporaryDirectory(prefix='oc-state-edges-', dir=home)
    test.addCleanup(directory.cleanup)
    path = Path(directory.name)
    path.chmod(0o700)
    return path


class ConnectionStateRecordTests(unittest.TestCase):
    def test_a_state_record_outside_its_exact_shape_is_refused(self):
        valid = {'version': 1}
        self.assertTrue(state._valid_record(valid))
        cases = (
            None, {'version': True}, {'version': 3}, {**valid, 'profile': ''}, {**valid, 'client': 1},
            {**valid, 'retiring': 0}, {**valid, 'scope_missing': 1}, {**valid, 'pending': []},
            {**valid, 'pending': {}}, {**valid, 'refresh_pending': {'until': 1.0}},
            {**valid, 'refresh_pending': []}, {**valid, 'pending': {'expires': 1.0, 'may_have_sent': 1}},
            {**valid, 'pending': {'expires': 1.0, 'consumed': 'yes'}}, {**valid, 'worker_retiring': False},
            {**valid, 'worker_lease': []}, {**valid, 'worker_leases': []},
            {**valid, 'worker_leases': {f'root-{index}': {} for index in range(state.MAX_WORKER_LEASES + 1)}},
            {**valid, 'worker_leases': {'': {}}}, {**valid, 'worker_leases': {'root': []}},
            {**valid, 'tokens': {}},
        )
        for index, record in enumerate(cases):
            with self.subTest(case=index):
                self.assertFalse(state._valid_record(record))

    def test_a_hold_marker_payload_outside_its_exact_shape_is_refused(self):
        token = state.LeaseHoldToken('a' * 32, 'oc-i4a-root0000', 'inc_' + 'b' * 32)
        data = state._encode_marker_payload('hold', token)
        self.assertEqual(state._parse_marker_payload(data, 'hold', token.hold_id), token)
        record = json.loads(data)
        cases = (
            (data, 'settled', token.hold_id), (data, 'hold', 'A' * 32), (data, 'hold', 'c' * 32),
            (b'{' * 2000, 'hold', token.hold_id), (b'{', 'hold', token.hold_id), (b'[]', 'hold', token.hold_id),
            (json.dumps({**record, 'version': True}).encode(), 'hold', token.hold_id),
            (json.dumps({**record, 'root': ''}).encode(), 'hold', token.hold_id),
            (json.dumps({**record, 'incarnation': 7}).encode(), 'hold', token.hold_id),
        )
        for index, (payload, expected_state, suffix) in enumerate(cases):
            with self.subTest(case=index):
                self.assertIsNone(state._parse_marker_payload(payload, expected_state, suffix))

    def test_a_short_write_is_an_error(self):
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        self.addCleanup(os.close, write_fd)
        with patch.object(state.os, 'write', return_value=0):
            with self.assertRaisesRegex(OSError, 'short write'):
                state._write_all_fd(write_fd, b'data')


class ConnectionStateStoreTests(unittest.TestCase):
    def setUp(self):
        self.root = _home_scratch(self)
        self.path = self.root / 'store'
        self.store = state.Store(self.path)

    def opened(self):
        fd = state._directory(self.path)
        self.addCleanup(os.close, fd)
        return fd

    def test_directory_components_are_created_once_and_must_stay_private(self):
        real = os.mkdir

        def racing(part, mode, *, dir_fd):
            real(part, mode, dir_fd=dir_fd)
            raise FileExistsError(part)

        with patch.object(state.os, 'mkdir', side_effect=racing):
            os.close(state._directory(self.path, create=True))
        self.path.chmod(0o750)
        with self.assertRaisesRegex(state.ConnectionError, 'untrusted_connection_path'):
            state._directory(self.path)
        self.path.chmod(0o700)
        with self.assertRaises(FileNotFoundError):
            state._directory(self.path / 'missing')

    def test_a_held_lock_is_busy_after_the_bound(self):
        lock = self.root / 'lock'
        lock.touch(mode=0o600)
        holder = os.open(lock, os.O_RDWR | os.O_CLOEXEC)
        self.addCleanup(os.close, holder)
        fcntl.flock(holder, fcntl.LOCK_EX)
        contender = os.open(lock, os.O_RDWR | os.O_CLOEXEC)
        self.addCleanup(os.close, contender)
        with patch.object(state, 'LOCK_SECONDS', 0.05):
            with self.assertRaisesRegex(state.ConnectionError, 'connection_storage_busy'):
                state._lock(contender)

    def test_marker_checks_fail_closed_on_any_unexpected_filesystem_answer(self):
        with self.store.locked(create=True) as directory:
            with self.assertRaisesRegex(state.ConnectionError, 'managed_retirement_incomplete'):
                state._assert_marker_absent(directory, 'x' * 300)
            token = state.LeaseHoldToken('a' * 32, 'root', 'incarnation')
            name = f'{state._HOLD_PREFIX}{token.hold_id}'
            descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
            os.write(descriptor, state._encode_marker_payload('hold', token))
            os.close(descriptor)
            with patch.object(state, '_read_bounded_fd', side_effect=OSError('gone')):
                self.assertIsNone(state._open_validated_marker(directory, name, 'hold', token.hold_id))
            with patch.object(state, '_read_bounded_fd', side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    state._open_validated_marker(directory, name, 'hold', token.hold_id)
            with patch.object(state, '_assert_marker_absent'):
                with self.assertRaisesRegex(state.ConnectionError, 'managed_retirement_incomplete'):
                    state._write_hold_in_dir(directory, token, b'{}')
            # Removing a pair tolerates either marker being gone already.
            state._gc_settled_pair(directory, token.hold_id)
            state._gc_settled_pair(directory, token.hold_id)
            self.assertNotIn(name, os.listdir(self.path))
            settled = f'{state._SETTLED_PREFIX}{token.hold_id}'
            os.close(os.open(settled, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory))
            with self.assertRaisesRegex(state.ConnectionError, 'managed_retirement_incomplete'):
                state._publish_settled_temp(directory, settled, b'{}', None)
            self.assertEqual(sorted(os.listdir(self.path)), sorted(['state.lock', settled]))

    def test_state_without_its_lock_is_never_treated_as_empty(self):
        with self.store.locked(create=True) as directory:
            self.store.write(directory, {'profile': 'p'})
        (self.path / 'state.lock').unlink()
        with self.assertRaisesRegex(state.ConnectionError, 'untrusted_connection_file'):
            with self.store.locked():
                pass
        directory = self.opened()
        for error in (PermissionError('denied'),):
            with self.subTest(error=error), patch.object(state.os, 'stat', side_effect=error):
                self.assertTrue(state._has_lockless_state_or_markers(directory))
        (self.path / 'state.json').unlink()
        self.assertFalse(state._has_lockless_state_or_markers(directory))
        with patch.object(state.os, 'listdir', side_effect=OSError('gone')):
            self.assertTrue(state._has_lockless_state_or_markers(directory))
        with self.assertRaisesRegex(state.ConnectionError, 'managed_retirement_incomplete'):
            with self.store.locked(require_existing=True):
                pass
        with self.store.locked() as nothing:
            self.assertIsNone(nothing)

    def test_unopenable_or_untrusted_store_paths_are_refused(self):
        missing = state.Store(self.root / 'missing')
        with self.assertRaisesRegex(state.ConnectionError, 'connection_storage_unavailable'):
            with missing.browser_redirect('https://example.invalid/'):
                pass
        (self.root / 'file').write_text('')
        under_file = state.Store(self.root / 'file' / 'store')
        with self.assertRaisesRegex(state.ConnectionError, 'untrusted_connection_path'):
            with under_file.locked():
                pass
        with patch.object(state, '_directory', side_effect=FileNotFoundError):
            with self.assertRaisesRegex(state.ConnectionError, 'connection_storage_unavailable'):
                with self.store.locked(create=True):
                    pass
        self.assertFalse(self.path.exists())

    def test_state_reads_and_writes_are_bounded(self):
        with self.assertRaisesRegex(state.ConnectionError, 'managed_retirement_incomplete'):
            self.store.read(None, require_existing=True)
        with self.store.locked(create=True) as directory:
            path = self.path / 'state.json'
            path.write_bytes(b' ' * (state.MAX_STATE + 1))
            path.chmod(0o600)
            with self.assertRaisesRegex(state.ConnectionError, 'invalid_connection_state'):
                self.store.read(directory)
            path.unlink()
            with self.assertRaisesRegex(state.ConnectionError, 'invalid_connection_state'):
                self.store.write(directory, {'profile': 'x' * state.MAX_STATE})
            self.assertEqual(sorted(os.listdir(self.path)), ['state.lock'])

    def test_lease_holds_refuse_invalid_owners_and_unreadable_directories(self):
        legacy = state.Store(self.path, allow_lease_holds=False)
        with self.store.locked(create=True) as directory:
            token = state.LeaseHoldToken('a' * 32, 'root', 'incarnation')
            with self.assertRaisesRegex(state.ConnectionError, 'invalid_connection_state'):
                legacy._publish_hold_in_dir(directory, token, b'{}')
            for root, incarnation in (('', 'incarnation'), ('root', None)):
                with self.subTest(root=root, incarnation=incarnation):
                    with self.assertRaisesRegex(state.ConnectionError, 'managed_retirement_incomplete'):
                        self.store.write_lease_hold(root, incarnation, directory=directory)
            with self.assertRaisesRegex(state.ConnectionError, 'managed_retirement_incomplete'):
                self.store.write_lease_hold('r' * state._HOLD_MAX_BYTES, 'incarnation', directory=directory)
            self.store.write(directory, {'worker_lease': {'root': 'busy'}})
            with self.assertRaisesRegex(state.ConnectionError, 'managed_retirement_incomplete'):
                self.store.write_lease_hold('root', 'incarnation', directory=directory)
            self.store.write(directory, {})
            with patch.object(state.os, 'listdir', side_effect=OSError('gone')):
                self.assertIsNone(self.store.lease_hold_names(directory))
                self.assertTrue(self.store.has_lease_holds(directory))
            bad = os.open(state._HOLD_PREFIX + 'not-a-hold', os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=directory)
            os.close(bad)
            self.assertTrue(self.store.has_lease_holds(directory))
            # With a hold present an idle record keeps its owned version.
            self.store._restore_idle_v1_state(directory)
        with patch.object(self.store, 'locked') as locked:
            locked.return_value.__enter__.return_value = None
            with self.assertRaisesRegex(state.ConnectionError, 'connection_storage_unavailable'):
                self.store.write_lease_hold('root', 'incarnation')

    def test_a_legacy_store_reconciles_settled_holds_without_rewriting_its_state(self):
        with self.store.locked(create=True) as directory:
            self.store.write(directory, {'profile': 'p'})
            token = self.store.write_lease_hold('root', 'inc', directory=directory)
            settled = state._SETTLED_PREFIX + token.hold_id
            self.assertTrue(state._publish_settled_temp(
                directory, settled, state._encode_marker_payload('settled', token), None))
            before = (self.path / 'state.json').read_bytes()
            legacy = state.Store(self.path, allow_lease_holds=False)
            with patch.object(legacy, '_restore_idle_v1_state') as restore:
                self.assertFalse(legacy.has_lease_holds(directory))
            restore.assert_not_called()
            self.assertEqual((self.path / 'state.json').read_bytes(), before)
            self.assertFalse(any(name.startswith(state._HOLD_PREFIX) for name in os.listdir(self.path)))

    def test_discard_unpublished_hold_preserves_unconfirmed_markers(self):
        original = {"incarnation": "original", "generation": 1}
        with self.store.locked(create=True) as directory:
            for case in ("lease-changed", "malformed-hold", "different-hold"):
                with self.subTest(case=case):
                    leases = {case: original}
                    self.store.write(directory, {"worker_leases": leases})
                    token = self.store.write_lease_hold(case, "original", directory=directory)
                    marker = self.path / (state._HOLD_PREFIX + token.hold_id)
                    if case == "lease-changed":
                        self.store.write(directory, {"worker_leases": {case: {**original, "generation": 2}}})
                    elif case == "malformed-hold":
                        marker.write_bytes(b"incomplete\n")
                    else:
                        other = state.LeaseHoldToken(token.hold_id, case, "different")
                        marker.write_bytes(state._encode_marker_payload("hold", other))
                    before = marker.read_bytes()

                    self.store.discard_unpublished_lease_hold(directory, token, original)

                    self.assertEqual(marker.read_bytes(), before)
                    self.assertTrue(self.store.has_lease_holds(directory, {case}))

    def test_settlement_needs_the_exact_hold_and_room_for_its_receipt(self):
        with self.assertRaisesRegex(state.ConnectionError, 'connection_storage_unavailable'):
            self.store.settle_lease_hold(state.LeaseHoldToken('a' * 32, 'root', 'inc'))
        with self.store.locked(create=True) as directory:
            for token in (None, state.LeaseHoldToken('A' * 32, 'root', 'inc')):
                with self.subTest(token=token):
                    with self.assertRaisesRegex(state.ConnectionError, 'managed_retirement_incomplete'):
                        self.store.settle_lease_hold(token, directory=directory)
            token = self.store.write_lease_hold('root', 'inc', directory=directory)
            self.store.write(directory, {'worker_leases': {'root': {}}})
            with self.assertRaisesRegex(state.ConnectionError, 'managed_retirement_incomplete'):
                self.store.settle_lease_hold(token, directory=directory)
            self.store.write(directory, {})
            other = state.LeaseHoldToken(token.hold_id, 'root', 'other')
            with self.assertRaisesRegex(state.ConnectionError, 'managed_retirement_incomplete'):
                self.store.settle_lease_hold(other, directory=directory)
            self.assertTrue(self.store.settle_lease_hold(token, directory=directory))
            # A hold that fits its bound but whose settled receipt would not is never settled.
            base = len(state._encode_marker_payload('hold', state.LeaseHoldToken('c' * 32, '', 'inc')))
            large = state.LeaseHoldToken('c' * 32, 'r' * (state._HOLD_MAX_BYTES - base), 'inc')
            data = state._encode_marker_payload('hold', large)
            self.assertEqual(len(data), state._HOLD_MAX_BYTES)
            state._write_hold_in_dir(directory, large, data)
            with self.assertRaisesRegex(state.ConnectionError, 'managed_retirement_incomplete'):
                self.store.settle_lease_hold(large, directory=directory)
            self.assertNotIn(state._SETTLED_PREFIX + large.hold_id, os.listdir(self.path))


if __name__ == '__main__':
    unittest.main()
