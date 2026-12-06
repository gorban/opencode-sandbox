"""Offline refusal and correspondence checks for the archived Node E1 replay."""

import base64
from contextlib import ExitStack, contextmanager, nullcontext
from copy import deepcopy
import io
import json
import os
import sys
from pathlib import Path
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import prove

FORCE = '--force'
PRIVATE_CWD = 'private_cwd'
PRIVATE_GRAPH = '/private/graph'
PIN_FAILURE = 'synthetic pin failure'
SPOOL_CHECK = 'check_spool'
VERIFY_PHASE = 'verify'
STORE_ROOT = 'store-cli'
MKDTEMP = 'mkdtemp'
FIXTURE_FILE = 'fixture'


def json_bytes(value):
    return json.dumps(value, separators=(',', ':')).encode('ascii')


def b64(data):
    return base64.b64encode(data).decode('ascii')


@contextmanager
def private_directory():
    with tempfile.TemporaryDirectory() as temporary:
        path = Path(temporary)
        fd = os.open(path, prove.DIR_FLAGS)
        try:
            yield prove.Directory(path, fd)
        finally:
            os.close(fd)


def tar_bytes(entries):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w') as archive:
        for name, data in entries:
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    raw.seek(0)
    return raw


def synthetic_oci_fixture():
    entries = {}

    def blob(media, payload):
        digest = 'sha256:' + prove.digest(payload)
        entries['blobs/' + digest.replace(':', '/')] = payload
        return {'mediaType': prove.OCI_TYPE + media, prove.DIGEST_KEY: digest, 'size': len(payload)}

    layers = [blob('layer.v1.tar+gzip', f'layer-{index}'.encode('ascii')) for index in range(4)]
    diff_ids = tuple(layer[prove.DIGEST_KEY] for layer in layers)
    config = blob('config.v1+json', json_bytes({'os': 'linux', 'architecture': 'amd64',
                                             'rootfs': {'type': prove.LAYERS, 'diff_ids': diff_ids}}))
    leaf = blob('manifest.v1+json', json_bytes({'schemaVersion': 2, prove.LAYERS: layers, 'config': config}))
    entries['oci-layout'] = b'{"imageLayoutVersion":"1.0.0"}'
    entries['index.json'] = json_bytes({'schemaVersion': 2, 'manifests': [leaf]})
    return entries, leaf[prove.DIGEST_KEY], config[prove.DIGEST_KEY], diff_ids


class EntrypointTests(unittest.TestCase):
    def test_early_guards_do_not_touch_files_git_engine_or_evidence(self):
        identity_calls = ('getuid', 'geteuid', 'getgid', 'getegid')
        cases = [(True, [], None), (False, ['archive'], None),
                 *((False, [], name) for name in identity_calls)]
        for disabled, args, root_identity in cases:
            with self.subTest(disabled=disabled, args=args, root_identity=root_identity), ExitStack() as scopes:
                scopes.enter_context(patch.dict(os.environ, {prove.NO_PODMAN: '1' if disabled else '0'}))
                for name in identity_calls:
                    scopes.enter_context(patch.object(os, name, return_value=0 if name == root_identity else 1000))
                sentinels = [scopes.enter_context(patch.object(prove, name))
                             for name in ('check_engine', PRIVATE_CWD, 'anonymous_ingress', 'git_capture')]
                with self.assertRaises(prove.Refusal):
                    prove.main(args)
                for sentinel in sentinels:
                    sentinel.assert_not_called()

    def test_missing_engine_stops_before_working_directory(self):
        with (patch.object(prove, 'early_guard'), patch.object(os, 'access', return_value=False),
              patch.object(prove, PRIVATE_CWD) as cwd):
            with self.assertRaisesRegex(prove.Refusal, 'Local Podman is missing'):
                prove.main([])
            cwd.assert_not_called()

    def test_source_drift_refuses_before_runtime_and_staging(self):
        path, pin = next(iter(prove.ARCHIVED.items()))
        oid, _, _ = pin
        here = Path('.')
        with patch.object(prove, 'git_capture', side_effect=[f'100644 blob {oid}\t{path}\n'.encode('ascii'), b'swapped']):
            with self.assertRaisesRegex(prove.Refusal, 'Git source content changed'):
                prove.git_blobs(here, here, 'HEAD', {path: pin})

    def test_preexisting_evidence_child_is_never_replaced(self):
        with private_directory() as directory:
            directory.write(prove.EVIDENCE_NAME, b'keep')
            def create_child():
                with directory.child(prove.EVIDENCE_NAME):
                    raise AssertionError('An existing entry was opened as new evidence')

            with self.assertRaises(FileExistsError):
                create_child()
            self.assertEqual((directory.path / prove.EVIDENCE_NAME).read_bytes(), b'keep')


class ArchiveTests(unittest.TestCase):
    def test_exact_synthetic_oci_descriptor_graph(self):
        entries, manifest, config, diff_ids = synthetic_oci_fixture()
        with tarfile.open(fileobj=tar_bytes(entries.items()), mode='r:') as archive:
            self.assertEqual(prove.checked_oci(archive, manifest, config), diff_ids)

    def test_refuse_extra_member_and_descriptor_drift(self):
        entries, manifest, config, _ = synthetic_oci_fixture()
        first = next(iter(entries))
        changed = {**entries, first: entries[first][::-1]}
        variants = (([*entries.items(), ('unexpected', b'x')], manifest),
                    (changed.items(), manifest), (entries.items(), 'sha256:' + '0' * 64))
        for files, leaf in variants:
            with self.subTest(leaf=leaf), tarfile.open(fileobj=tar_bytes(files), mode='r:') as archive:
                with self.assertRaises(prove.Refusal):
                    prove.checked_oci(archive, leaf, config)

    def test_no_follow_and_single_link_caller_inputs(self):
        with private_directory() as directory, prove.anonymous_ingress() as fd:
            source = directory.path / prove.ARCHIVE_NAME
            target = directory.path / 'decoy'
            target.write_bytes(b'bytes')
            expected_digest = prove.digest(b'bytes')
            source.symlink_to(target)
            with self.assertRaises(OSError):
                prove.sealed_copy(directory, fd, 5, expected_digest)
            source.unlink()
            os.link(target, source)
            with self.assertRaisesRegex(prove.Refusal, 'single-link regular'):
                prove.sealed_copy(directory, fd, 5, expected_digest)
            source.unlink()
            source.mkdir(mode=0o700)
            with self.assertRaises((OSError, prove.Refusal)):
                prove.sealed_copy(directory, fd, 5, expected_digest)

    def test_source_name_substitution_refuses(self):
        with private_directory() as directory:
            directory.write(prove.ARCHIVE_NAME, b'original')
            def replace_open_name():
                with prove.named_input(directory.fd, prove.ARCHIVE_NAME, 16):
                    source = directory.path / prove.ARCHIVE_NAME
                    source.rename(directory.path / 'old')
                    source.write_bytes(b'mutation')

            with self.assertRaisesRegex(prove.Refusal, 'capture|captured inode'):
                replace_open_name()

    def test_archive_digest_and_length_required(self):
        payload = b'fixture'
        with private_directory() as directory:
            directory.write(prove.ARCHIVE_NAME, payload)
            for size, expected in ((6, prove.digest(payload)), (7, prove.digest(b'changed'))):
                with self.subTest(size=size), prove.anonymous_ingress() as fd:
                    with self.assertRaises(prove.Refusal):
                        prove.sealed_copy(directory, fd, size, expected)


class LoaderTests(unittest.TestCase):
    def make_store(self):
        return SimpleNamespace(flags=[prove.ENGINE, '--root', PRIVATE_GRAPH], root=Path('/private'),
                               runtime=Path('/private/runtime'), env={'PATH': prove.PATH_ENV}, check_pins=Mock())

    def test_loader_receives_only_the_sealed_fd_at_offset_zero(self):
        expected = b'sealed OCI fixture'
        with private_directory() as directory, prove.anonymous_ingress() as fd:
            directory.write(prove.ARCHIVE_NAME, expected)
            prove.sealed_copy(directory, fd, len(expected), prove.digest(expected))
            source = directory.path / prove.ARCHIVE_NAME
            source.unlink()
            source.write_bytes(b'decoy')
            for resize in (0, len(expected) + 1):
                with self.assertRaises(PermissionError):
                    os.ftruncate(fd, resize)
            with self.assertRaises(PermissionError):
                os.write(fd, b'x')
            store = self.make_store()
            fake_child = Mock()
            fake_child.__enter__ = Mock(return_value=fake_child)
            fake_child.__exit__ = Mock(return_value=False)
            fake_child.wait.return_value = 0

            def launch(command, **options):
                self.assertEqual(command, [*store.flags, 'load'])
                self.assertNotIn(str(source), command)
                self.assertEqual(options['stdin'], fd)
                self.assertTrue(options['close_fds'])
                self.assertTrue(options['start_new_session'])
                self.assertEqual(os.read(fd, 100), expected)
                return fake_child

            def drain(process, _deadline, _limit, monitor):
                self.assertIs(process, fake_child)
                monitor()
                return b'loaded', b''

            with (patch.object(prove, SPOOL_CHECK), patch.object(prove.subprocess, 'Popen', side_effect=launch) as call):
                expected_result = (0, b'loaded', b'')
                for _ in range(2):
                    self.assertEqual(prove.load_stdin(store, fd, SimpleNamespace(drain_output=drain), len(expected)),
                                     expected_result)
                self.assertEqual(call.call_count, 2)
            self.assertGreaterEqual(store.check_pins.call_count, 6)

    def test_seal_failure_and_wrong_size_stop_before_child(self):
        store = self.make_store()
        with (prove.anonymous_ingress() as fd, patch.object(prove, SPOOL_CHECK),
              patch.object(prove.subprocess, 'Popen') as launch):
            with self.assertRaisesRegex(prove.Refusal, 'seals changed or are incomplete'):
                prove.load_stdin(store, fd, None, 4)
            os.write(fd, b'four')
            prove.fcntl.fcntl(fd, prove.fcntl.F_ADD_SEALS, prove.seal_bits())
            with self.assertRaisesRegex(prove.Refusal, 'length or kind differs'):
                prove.load_stdin(store, fd, None, 5)
            launch.assert_not_called()

    def test_failed_kernel_sealing_prevents_measurement(self):
        payload = b'short local tar fixture'
        with private_directory() as directory:
            directory.write(prove.ARCHIVE_NAME, payload)
            with (patch.object(prove, 'early_guard'), patch.object(prove, 'check_engine'),
                  patch.object(prove, PRIVATE_CWD, return_value=nullcontext(directory)),
                  patch.object(prove, 'checkout', return_value=(directory.path, directory.path)),
                  patch.object(prove, 'preflight'), patch.object(prove, 'qualify') as measure,
                  patch.object(prove, 'ARCHIVE_SIZE', len(payload)), patch.object(prove, 'ARCHIVE_HASH', prove.digest(payload)),
                  patch.object(prove.fcntl, 'fcntl', side_effect=OSError('mocked seal refusal'))):
                with self.assertRaisesRegex(OSError, 'mocked seal refusal'):
                    prove.main([])
                measure.assert_not_called()
                self.assertFalse((directory.path / prove.EVIDENCE_NAME).exists())

    def test_invalid_rewind_stops_before_child(self):
        store = self.make_store()
        with (patch.object(prove, SPOOL_CHECK), patch.object(prove, 'verify_sealed'),
              patch.object(os, 'lseek', return_value=1), patch.object(prove.subprocess, 'Popen') as launch):
            with self.assertRaisesRegex(prove.Refusal, 'reset the sealed OCI input offset'):
                prove.load_stdin(store, -1, None, 4)
            launch.assert_not_called()

    def test_spool_budget_stops_before_child(self):
        store = self.make_store()
        space = SimpleNamespace(f_bavail=1, f_frsize=4096)
        with (patch.object(os, 'statvfs', return_value=space), patch.object(prove.subprocess, 'Popen') as launch):
            with self.assertRaisesRegex(prove.Refusal, 'tmpfs headroom'):
                prove.load_stdin(store, -1, None, 4)
            launch.assert_not_called()

    def test_inspect_requires_exact_image_platform_type_layers_and_no_tags(self):
        expected = tuple(str(value) for value in range(4))
        image = {'Id': prove.CONFIG, 'Os': 'linux', 'Architecture': 'amd64', 'RepoTags': [],
                 prove.ROOTFS: {'Type': prove.LAYERS, prove.INSPECT_LAYERS: list(expected)}}
        prove.loaded_image(json_bytes([image]), expected)
        variants = ({'Id': 'wrong'}, {'Architecture': 'arm64'}, {'RepoTags': ['new:tag']},
                    {prove.ROOTFS: {'Type': 'wrong', prove.INSPECT_LAYERS: list(expected)}},
                    {prove.ROOTFS: {'Type': prove.LAYERS, prove.INSPECT_LAYERS: list(reversed(expected))}})
        for change in variants:
            payload = json_bytes([{**image, **change}])
            with self.subTest(change=change), self.assertRaises(prove.Refusal):
                prove.loaded_image(payload, expected)

    def test_sticky_pin_prevents_named_and_later_cleanup_attempts(self):
        class FakeHistoricalStore:
            good = True

            def check_pins(self):
                if not self.good:
                    raise prove.Refusal('synthetic replaced directory')

            def invoke(self, *args, **_limits):
                destructive.append(args)

        destructive = []
        calls = (('rm', FORCE, '--ignore', 'sonar-publisher'), ('rm', FORCE, '--all'),
                 ('rmi', FORCE, '--all'), ('unshare', '/usr/bin/rm', '-rf', '--', PRIVATE_GRAPH))
        old = FakeHistoricalStore()
        old.good = False
        old.invoke(*calls[0])
        self.assertEqual(destructive, [calls[0]])
        destructive.clear()
        guarded = prove.guarded_store_class(FakeHistoricalStore)()
        guarded.good = False
        with self.assertRaisesRegex(prove.Refusal, 'replaced directory'):
            guarded.invoke(*calls[0])
        guarded.good = True
        for command in calls:
            with self.assertRaisesRegex(prove.Refusal, 'scratch was preserved'):
                guarded.invoke(*command)
        self.assertEqual(destructive, [])

    def test_first_slot_failure_prevents_later_slots(self):
        with patch.object(prove, 'run_slot', side_effect=prove.Refusal(PIN_FAILURE)) as run:
            inputs = object()
            with self.assertRaises(prove.Refusal):
                prove.qualify(inputs, None, None, None)
            run.assert_called_once_with('cli', inputs, None, None, None)


def enter_setup(evidence, modules):
    with prove.verified_store(evidence, 'cli', modules):
        raise AssertionError('Partially initialized store was yielded')


class SetupCleanupTests(unittest.TestCase):
    @contextmanager
    def setup_failure(self, mode):
        real_mkdtemp = tempfile.mkdtemp
        failure = prove.Refusal('synthetic store setup failure')
        calls = []

        class InertHistoricalStore:
            pin_ok = True

            def __init__(self, root, runtime):
                self.root, self.runtime = root, runtime
                # These files and directories represent partly initialized private storage.
                graph = root / 'graph'
                graph.mkdir(mode=0o700)
                (graph / FIXTURE_FILE).write_bytes(b'owned files')
                (runtime / FIXTURE_FILE).write_bytes(b'owned files')
                if mode == 'constructor':
                    raise failure

            def check_pins(self):
                if not self.pin_ok:
                    raise failure

            def invoke(self, *args, **_limits):
                calls.append(args)

            def verify(self):
                if mode == 'pin':
                    self.pin_ok = False
                self.invoke('info')
                if mode == 'replaced':
                    self.runtime.rename(self.runtime.with_name('original-runtime'))
                    self.runtime.mkdir(mode=0o700)
                    (self.runtime / 'unrelated-file').write_bytes(b'preserve')
                raise failure

            def cleanup(self):
                raise AssertionError('Engine cleanup used before store verification')

            def release(self):
                return None

        with private_directory() as evidence:
            session_parent = evidence.path / 'session'
            session = session_parent / str(os.getuid())
            session.mkdir(mode=0o700, parents=True)
            runtime_names = []

            def make_runtime(*, prefix, dir):
                # The frozen previous implementation reads /run/user, but never uses it here.
                self.assertIn(Path(dir), (session, Path('/run/user') / str(os.getuid())))
                path = Path(real_mkdtemp(prefix=prefix, dir=session))
                runtime_names.append(path)
                return str(path)

            sandbox = SimpleNamespace(Store=InertHistoricalStore, owner_directory=Mock())
            modules = SimpleNamespace(sandbox=sandbox)
            with (patch.object(prove, 'SESSION_ROOT', session_parent),
                  patch.object(prove.tempfile, MKDTEMP, side_effect=make_runtime),
                  patch.object(prove.subprocess, 'Popen', side_effect=AssertionError('Real engine call')) as process):
                with self.assertRaises(prove.Refusal) as caught:
                    enter_setup(evidence, modules)
                self.assertIs(caught.exception, failure)
                process.assert_not_called()
            yield evidence.path / STORE_ROOT, runtime_names[0], calls, failure

    def test_constructor_and_verification_failure_remove_only_owned_setup_scratch(self):
        for mode in ('constructor', VERIFY_PHASE):
            with self.subTest(mode=mode), self.setup_failure(mode) as (root, runtime, calls, _failure):
                leaked = [name for name, path in (('store root', root), ('session runtime', runtime)) if path.exists()]
                self.assertEqual(leaked, [], 'private setup directories leaked before yield')
                self.assertEqual(calls, [('info',)] if mode == VERIFY_PHASE else [])
                self.assertTrue(runtime.parent.is_dir())

    def test_latched_pin_failure_preserves_owned_setup_scratch(self):
        with self.setup_failure('pin') as (root, runtime, calls, _failure):
            self.assertTrue((root / 'graph' / FIXTURE_FILE).is_file())
            self.assertTrue((runtime / FIXTURE_FILE).is_file())
            self.assertEqual(calls, [])

    def test_replaced_runtime_preserves_other_setup_scratch(self):
        with self.setup_failure('replaced') as (root, runtime, calls, _failure):
            self.assertTrue((root / 'graph' / FIXTURE_FILE).is_file())
            self.assertEqual((runtime / 'unrelated-file').read_bytes(), b'preserve')
            self.assertTrue((runtime.with_name('original-runtime') / FIXTURE_FILE).is_file())
            self.assertEqual(calls, [('info',)])

    def test_setup_cleanup_error_keeps_original_failure_and_attempts_other_child(self):
        real_remove = prove.remove_setup_child

        def refuse_runtime(parent, child):
            if child.path.name.startswith('oc-e1-runtime-'):
                raise PermissionError('synthetic local removal refusal')
            real_remove(parent, child)

        with patch.object(prove, 'remove_setup_child', side_effect=refuse_runtime):
            with self.setup_failure(VERIFY_PHASE) as (root, runtime, calls, failure):
                self.assertTrue(runtime.is_dir())
                self.assertFalse(root.exists())
                self.assertEqual(calls, [('info',)])
                self.assertTrue(any('synthetic local removal refusal' in note for note in failure.__notes__))

    def test_guard_monitors_engine_calls_except_intentional_graph_removal(self):
        class InertStore:
            root = Path('/private')

            def check_pins(self):
                return None

            def invoke(self, *_args, **limits):
                return limits.get('monitor')

        store = prove.guarded_store_class(InertStore)()
        self.assertEqual(store.invoke('run'), store.check_pins)
        self.assertEqual(store.invoke('rm', FORCE, '--all'), store.check_pins)
        self.assertIsNone(store.invoke('unshare', '/usr/bin/rm', '-rf', '--', PRIVATE_GRAPH))

    def test_preloaded_runtime_module_refuses_before_staging(self):
        with private_directory() as directory, patch.dict(sys.modules, {'sonar_state': SimpleNamespace()}):
            with self.assertRaisesRegex(prove.Refusal, 'already loaded'):
                prove.staged_runtime(directory, {'sonar_state.py': b'not executable'})
            self.assertEqual(list(directory.path.iterdir()), [])

    def test_pin_failure_prevents_private_mount_creation(self):
        with private_directory() as directory:
            store = SimpleNamespace(env={'HOME': str(directory.path), 'XDG_CONFIG_HOME': str(directory.path)},
                                    check_pins=Mock(side_effect=prove.Refusal(PIN_FAILURE)))
            with self.assertRaisesRegex(prove.Refusal, PIN_FAILURE):
                prove.configure_mounts(store)
            self.assertEqual(list(directory.path.iterdir()), [])


class RuntimeAcquisitionTests(unittest.TestCase):
    @contextmanager
    def local_setup(self):
        with private_directory() as evidence:
            session_parent = evidence.path / 'session'
            session = session_parent / str(os.getuid())
            session.mkdir(mode=0o700, parents=True)
            sandbox = SimpleNamespace(owner_directory=Mock(), Store=Mock())
            modules = SimpleNamespace(sandbox=sandbox)
            with (patch.object(prove, 'SESSION_ROOT', session_parent),
                  patch.object(prove.subprocess, 'Popen', side_effect=AssertionError('Real engine call')) as process):
                yield evidence, session, modules
                sandbox.Store.assert_not_called()
                process.assert_not_called()

    def test_session_recheck_failure_cleans_owned_store_root(self):
        original_check = prove.Directory.check
        failure = prove.Refusal('synthetic session recheck failure')
        with self.local_setup() as (evidence, session, modules):
            root = evidence.path / STORE_ROOT

            def check_directory(directory):
                if directory.path == session and root.exists():
                    raise failure
                original_check(directory)

            with (patch.object(prove.Directory, 'check', new=check_directory),
                  patch.object(prove.tempfile, MKDTEMP) as runtime):
                with self.assertRaises(prove.Refusal) as caught:
                    enter_setup(evidence, modules)
                runtime.assert_not_called()
            self.assertIs(caught.exception, failure)
            self.assertFalse(root.exists(), 'owned root leaked after session recheck failure')
            self.assertTrue(session.is_dir())

    def test_unconfirmed_runtime_open_preserves_it_and_cleans_owned_store_root(self):
        original_open = prove.opened_child
        failure = OSError('synthetic runtime open refusal')
        with self.local_setup() as (evidence, session, modules):
            runtime = session / 'oc-e1-runtime-fixture'
            runtime.mkdir(mode=0o700)
            marker = runtime / 'unknown-owner-fixture'
            marker.write_bytes(b'keep')

            def open_child(parent, name):
                if parent.path == session and name == runtime.name:
                    raise failure
                return original_open(parent, name)

            with (patch.object(prove.tempfile, MKDTEMP, return_value=str(runtime)),
                  patch.object(prove, 'opened_child', side_effect=open_child)):
                with self.assertRaises(OSError) as caught:
                    enter_setup(evidence, modules)
            self.assertIs(caught.exception, failure)
            self.assertEqual(marker.read_bytes(), b'keep')
            self.assertFalse((evidence.path / STORE_ROOT).exists(), 'owned root leaked after runtime open failure')
            self.assertTrue(any(str(runtime) in note for note in failure.__notes__))

    def test_runtime_outside_held_session_cleans_only_owned_store_root(self):
        with self.local_setup() as (evidence, _session, modules):
            unconfirmed = evidence.path / 'unconfirmed-runtime'
            unconfirmed.mkdir(mode=0o700)
            marker = unconfirmed / 'unknown-owner-fixture'
            marker.write_bytes(b'keep')
            with patch.object(prove.tempfile, MKDTEMP, return_value=str(unconfirmed)):
                with self.assertRaisesRegex(prove.Refusal, 'below the held session'):
                    enter_setup(evidence, modules)
            self.assertEqual(marker.read_bytes(), b'keep')
            self.assertFalse((evidence.path / STORE_ROOT).exists(), 'owned root leaked after runtime path rejection')

    def test_unconfirmed_runtime_and_replaced_root_are_preserved(self):
        original_open = prove.opened_child
        failure = OSError('synthetic runtime open refusal')
        with self.local_setup() as (evidence, session, modules):
            root = evidence.path / STORE_ROOT
            displaced = evidence.path / 'original-store-root'
            runtime = session / 'oc-e1-runtime-fixture'
            runtime.mkdir(mode=0o700)

            def open_child(parent, name):
                if parent.path == session and name == runtime.name:
                    root.rename(displaced)
                    root.mkdir(mode=0o700)
                    raise failure
                return original_open(parent, name)

            with (patch.object(prove.tempfile, MKDTEMP, return_value=str(runtime)),
                  patch.object(prove, 'opened_child', side_effect=open_child)):
                with self.assertRaises(OSError) as caught:
                    enter_setup(evidence, modules)
            self.assertIs(caught.exception, failure)
            self.assertTrue(all(path.is_dir() for path in (root, displaced, runtime)))


class ReportsTests(unittest.TestCase):
    lcov = (f'TN:\nSF:{prove.CLI}\nFNF:0\nFNH:0\nBRDA:1,0,0,1\nBRF:1\nBRH:1\n'
            'DA:1,1\nLH:1\nLF:1\nend_of_record\n').encode('ascii')

    def test_refuse_malformed_frames(self):
        precise = prove.FRAME + b'{"lcov":"YQ==","coverage":[]}\n'
        self.assertEqual(prove.parse_frame(precise), {'lcov': 'YQ==', 'coverage': []})
        for data in (b'', precise + b'\n', precise.replace(b'"lcov":', b'"lcov":0,"lcov":'),
                     prove.FRAME + b'{"lcov":NaN,"coverage":[]}\n', prove.FRAME + b' ' * prove.OUTPUT_LIMIT):
            with self.subTest(length=len(data)), self.assertRaises(prove.Refusal):
                prove.parse_frame(data)

    def test_denominator_and_duplicate_or_missing_native_row_refusal(self):
        sources = {prove.CLI: b'\n'}
        self.assertEqual(prove.parse_lcov(self.lcov, sources), {prove.CLI: ((1, 1, 0), (1, 1, 0))})
        invalid = ((b'BRF:1', b'BRF:2'), (b'DA:1,1', b'DA:1,1\nDA:1,1'), (b'BRDA:1,0,0,1\n', b''),
                   (b'BRDA:1,0,0,1', b'BRDA:1,0,0,1\nBRDA:1,0,0,1'), (b'LH:1', b'LH:0'))
        for before, after in invalid:
            mutated = self.lcov.replace(before, after)
            with self.subTest(before=before), self.assertRaises(prove.Refusal):
                prove.parse_lcov(mutated, sources)

    def test_exact_one_native_branch_change(self):
        full = b'BRDA:9,2,0,4\nBRF:21\nBRH:21\nDA:9,5\n'
        decline = b'BRDA:9,2,0,0\nBRF:21\nBRH:20\nDA:9,5\n'
        prove.verify_pair(full, decline)
        for altered in (decline.replace(b'BRF:21', b'BRF:20'), decline.split(b'\n', 1)[1],
                        decline.replace(b'DA:9,5', b'DA:9,4')):
            with self.assertRaises(prove.Refusal):
                prove.verify_pair(full, altered)

    def test_explicit_raw_zero_and_worker_identities(self):
        sources = {path: b'x' * 1500 for path in (prove.CLI, prove.HELPER, prove.MATRIX_SPEC, prove.SUPPLEMENT)}
        coords = (358, 385, 366, (172, 1294))

        def script(path, number, functions):
            return {'url': prove.FILE_URL + path, 'scriptId': str(number), 'functions': functions}

        def worker(role, count):
            scripts = [script(role, 1, [])]
            if role == prove.SUPPLEMENT:
                scripts.append(script(prove.CLI, 3, []))
            function = {'functionName': 'probe', 'isBlockCoverage': True, 'ranges': [
                {'startOffset': 172, 'endOffset': 1294, 'count': count},
                {'startOffset': 358, 'endOffset': 385, 'count': 0},
            ]}
            scripts.append(script(prove.HELPER, 2, [function]))
            return {'result': scripts, 'timestamp': 1}

        matrix = worker(prove.MATRIX_SPEC, 5)
        supplement = worker(prove.SUPPLEMENT, 1)
        rows = [{'name': f'coverage-{number}-1000000000000-0.json', 'data': b64(json_bytes(profile))}
                for number, profile in enumerate((matrix, supplement), 1)]
        with patch.object(prove, 'source_coordinates', return_value=coords):
            self.assertEqual(prove.validate_profiles(rows, sources, 0), {prove.MATRIX_SPEC: (5, 0), prove.SUPPLEMENT: (1, 0)})
            for invalid in (rows[:1], rows + rows[:1], [rows[0], rows[0]]):
                with self.assertRaises(prove.Refusal):
                    prove.validate_profiles(invalid, sources, 0)
        changed = deepcopy(matrix)
        changed['result'][-1]['functions'][0]['ranges'].pop()
        with self.assertRaisesRegex(prove.Refusal, 'Missing or duplicate explicit DNS raw span'):
            prove.raw_role(changed, sources, coords)


if __name__ == '__main__':
    unittest.main()
