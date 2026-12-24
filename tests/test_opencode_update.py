"""Measure updater validation and state transitions using inert, local fixtures."""

from contextlib import nullcontext, redirect_stderr
from hashlib import sha256
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import runpy
import signal
import stat
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch


SCRIPT = Path(__file__).resolve().parents[1] / 'oc-opencode-update.py'
PAYLOAD = b'inert candidate bytes'
DIGEST = sha256(PAYLOAD).hexdigest()


def member(name, kind=tarfile.REGTYPE, data=b''):
    info = tarfile.TarInfo(name)
    info.type = kind
    info.size = len(data)
    return info, data


def archive(path, *members):
    with tarfile.open(path, 'w:gz') as stream:
        for info, data in members:
            stream.addfile(info, BytesIO(data))


class UpdateTest(unittest.TestCase):
    def setUp(self):
        self.namespace = runpy.run_path(str(SCRIPT))['stage'].__globals__
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.stderr = StringIO()
        self.namespace['sys'] = SimpleNamespace(stderr=self.stderr)
        self.spawn = Mock(side_effect=AssertionError('unexpected subprocess'))
        self.namespace['subprocess'] = SimpleNamespace(
            Popen=self.spawn, PIPE=subprocess.PIPE, DEVNULL=subprocess.DEVNULL,
            TimeoutExpired=subprocess.TimeoutExpired)

    def test_version_result_and_release_url_use_pinned_inputs(self):
        version = self.namespace['reported_version']
        self.assertEqual(version('opencode 2.3.0\n'), '2.3.0')
        self.assertEqual(version('v2.3.0-beta.1'), 'v2.3.0-beta.1')
        with self.assertRaisesRegex(ValueError, 'invalid OpenCode version output'):
            version('2.3.0\nextra')
        url = self.namespace['release_url']
        self.assertEqual(url('v2.3.0', 'AMD64'),
                         'https://github.com/anomalyco/opencode/releases/download/v2.3.0/opencode-linux-x64-musl.tar.gz')
        self.assertTrue(url('2.3.0', 'aarch64').endswith('opencode-linux-arm64-musl.tar.gz'))
        with self.assertRaisesRegex(ValueError, 'unsupported architecture'):
            url('2.3.0', 'unknown')
        with self.assertRaisesRegex(ValueError, 'version 2.x or newer'):
            url('1.5.0', 'x86_64')
        self.namespace['platform'] = SimpleNamespace(machine=lambda: 'x86_64')
        self.assertEqual(self.namespace['release_arch'](), 'x64')

    def test_process_adapter_decodes_success_and_reaps_only_the_fake_group_on_failure(self):
        command = ['fixture-candidate', '--version']
        environment = {'PATH': '/fixture'}
        run = self.namespace['run']
        for result, returned, missed in ((0, b'\xffv2.3.0', False), (8, b'', False),
                                         (None, b'', False), (None, b'', True)):
            with self.subTest(result=result, missed=missed):
                child = Mock(returncode=result, pid=71)
                child.communicate.side_effect = ([(returned, b'')] if result is not None
                    else [subprocess.TimeoutExpired(command, 1), (b'', b'')])
                kill = Mock(side_effect=ProcessLookupError if missed else None)
                self.namespace['os'] = SimpleNamespace(killpg=kill)
                self.spawn.side_effect = None
                self.spawn.return_value = child
                self.spawn.reset_mock()
                if result == 0:
                    self.assertEqual(run(command, environment, 1), '\ufffdv2.3.0')
                elif result:
                    with self.assertRaisesRegex(RuntimeError, 'failed'):
                        run(command, environment, 1)
                else:
                    with self.assertRaises(subprocess.TimeoutExpired):
                        run(command, environment, 1)
                self.spawn.assert_called_once_with(command, stdin=subprocess.DEVNULL,
                                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                                   env=environment, start_new_session=True)
                if result is None:
                    kill.assert_called_once_with(71, signal.SIGKILL)
                    self.assertEqual(child.communicate.call_args_list, [call(timeout=1), call(timeout=5)])
                else:
                    kill.assert_not_called()
                    child.communicate.assert_called_once_with(timeout=1)

    def test_group_cleanup_requires_no_real_signal_and_ignores_an_already_exited_child(self):
        cleanup = self.namespace['_kill_process_group']
        for gone in (False, True):
            mock_kill = Mock(side_effect=ProcessLookupError if gone else None)
            proc = Mock(pid=77)
            if gone:
                proc.wait.side_effect = subprocess.TimeoutExpired('fixture', 5)
            self.namespace['os'] = SimpleNamespace(killpg=mock_kill)
            cleanup(proc)
            mock_kill.assert_called_once_with(77, signal.SIGKILL)
            proc.wait.assert_called_once_with(timeout=5)

    def test_stream_download_handles_incomplete_reads_and_bounds_the_clock_and_bytes(self):
        proc = Mock()
        proc.stdout.fileno.return_value = 80
        stream = self.namespace['_stream_download']
        for clock, queues, chunks, limit, error in (
            ([0, 1, 2, 3], [[], [80], [80], [80]], [BlockingIOError(), b'abc', b''], 3, None),
            ([4], [], [], 3, subprocess.TimeoutExpired),
            ([0], [[80]], [b'abcd'], 3, ValueError),
        ):
            with self.subTest(error=error):
                set_block, read = Mock(), Mock(side_effect=chunks)
                self.namespace['os'] = SimpleNamespace(set_blocking=set_block, read=read)
                self.namespace['time'] = SimpleNamespace(monotonic=Mock(side_effect=clock))
                select = Mock(side_effect=[(fds, [], []) for fds in queues])
                self.namespace['select'] = SimpleNamespace(select=select)
                out = BytesIO()
                if error:
                    with self.assertRaises(error):
                        stream(proc, out, 4, limit)
                    self.assertEqual(out.getvalue(), b'')
                else:
                    self.assertEqual(stream(proc, out, 4, limit), 3)
                    self.assertEqual(out.getvalue(), b'abc')
                    self.assertEqual(read.call_args_list, [call(80, 65536)] * 3)
                    self.assertEqual(select.call_args_list, [call([80], [], [], .25)] * 4)
                set_block.assert_called_once_with(80, False)

    def test_download_only_keeps_complete_scratch_outputs_after_success(self):
        url = 'https://example.invalid/release'
        path = self.root / 'release'
        for body, elapsed, child_status, problem in (
            (b'archive', 1, 0, None),
            (b'', 1, 0, ValueError),
            (b'archive', 1, 8, RuntimeError),
            (b'archive', 7, None, subprocess.TimeoutExpired),
        ):
            with self.subTest(problem=problem):
                fake_output = BytesIO()
                proc = Mock(stdout=fake_output)
                proc.wait.return_value = child_status
                proc.poll.return_value = child_status
                self.spawn.side_effect = None
                self.spawn.return_value = proc
                self.spawn.reset_mock()
                clock = Mock(side_effect=[0, elapsed])
                cleanup = Mock()
                self.namespace.update(time=SimpleNamespace(monotonic=clock), _kill_process_group=cleanup)

                def transfer(child, output, deadline, limit):
                    self.assertIs(child, proc)
                    self.assertEqual((deadline, limit), (7, 16))
                    output.write(body)
                    return len(body)

                self.namespace['_stream_download'] = transfer
                if problem:
                    with self.assertRaises(problem):
                        self.namespace['download_release'](url, path, {}, 7, 16)
                    self.assertFalse(path.exists())
                else:
                    self.assertEqual(self.namespace['download_release'](url, path, {}, 7, 16), len(body))
                    self.assertEqual(path.read_bytes(), body)
                    path.unlink()
                self.assertTrue(fake_output.closed)
                if child_status is None:
                    cleanup.assert_called_once_with(proc)
                    proc.wait.assert_not_called()
                else:
                    cleanup.assert_not_called()
                    proc.wait.assert_called_once_with(timeout=6)
                self.spawn.assert_called_once_with(
                    ['curl', '-fsSL', '--proto', '=https', '--tlsv1.2', '--connect-timeout', '5',
                     '--max-time', '7', '--max-filesize', '16', url],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    env={}, start_new_session=True)

    def test_download_closes_failed_outputs_if_launch_or_stream_setup_fails(self):
        path = self.root / 'failed'
        clock = Mock(return_value=0)
        self.namespace['time'] = SimpleNamespace(monotonic=clock)
        self.spawn.side_effect = OSError('spawn denied')
        with self.assertRaisesRegex(OSError, 'spawn denied'):
            self.namespace['download_release']('https://example.invalid/release', path, {})
        self.assertFalse(path.exists())

        def stream_without_pipe(*_args):
            path.unlink()
            raise OSError('pipe unavailable')

        self.namespace['_stream_download'] = stream_without_pipe
        self.spawn.side_effect = None
        proc = Mock(stdout=None)
        proc.poll.return_value = None
        self.spawn.return_value = proc
        close = Mock()
        self.namespace['_kill_process_group'] = close
        with self.assertRaisesRegex(OSError, 'pipe unavailable'):
            self.namespace['download_release']('https://example.invalid/release', path, {})
        close.assert_called_once_with(proc)
        self.assertFalse(path.exists())

    def test_member_validation_rejects_invalid_names_and_unsupported_kinds_without_extracting(self):
        validate = self.namespace['_validate_tar_member']
        self.assertEqual(validate(member('.', tarfile.DIRTYPE)[0]), '.')
        self.assertEqual(validate(member('./opencode')[0]), 'opencode')
        for name, kind, message in (
            ('invalid\0name', tarfile.REGTYPE, 'unsafe member path'),
            ('/absolute', tarfile.REGTYPE, 'unsafe member path'),
            ('dir/..', tarfile.REGTYPE, 'path traversal'),
            ('alias', tarfile.SYMTYPE, 'unsafe special'),
            ('alias', tarfile.LNKTYPE, 'unsafe special'),
            ('fifo', tarfile.FIFOTYPE, 'unsafe special'),
            ('unsupported', tarfile.XHDTYPE, 'unsupported member'),
        ):
            with self.subTest(name=name, kind=kind), self.assertRaisesRegex(ValueError, message):
                validate(member(name, kind)[0])

    def test_extraction_copies_one_binary_and_checks_whole_archive_limits(self):
        bundle, output = self.root / 'bundle', self.root / 'candidate'
        extract = self.namespace['extract_opencode_binary']
        archive(bundle, member('dir', tarfile.DIRTYPE), member('readme', data=b'notes'),
                member('opencode', data=PAYLOAD))
        extract(bundle, output)
        self.assertEqual(output.read_bytes(), PAYLOAD)
        self.assertTrue(output.stat().st_mode & stat.S_IXUSR)
        output.unlink()
        for limits, message in (({'max_members': 2}, 'too many members'),
                                ({'max_decompressed': 1}, 'decompressed release archive exceeds'),
                                ({'max_binary': 1}, 'invalid size')):
            with self.subTest(limits=limits), self.assertRaisesRegex(ValueError, message):
                extract(bundle, output, **limits)
        archive(bundle, member('opencode', data=PAYLOAD), member('./opencode', data=PAYLOAD))
        with self.assertRaisesRegex(ValueError, 'duplicate opencode'):
            extract(bundle, output)
        output.unlink()
        archive(bundle, member('other', data=b'notes'))
        with self.assertRaisesRegex(ValueError, 'did not contain an opencode binary'):
            extract(bundle, output)
        bundle.write_bytes(b'invalid archive')
        with self.assertRaisesRegex(ValueError, 'invalid or truncated release archive'):
            extract(bundle, output)

    def test_extract_refuses_unreadable_members_and_bounded_copy_rejects_inconsistent_bytes(self):
        entry = member('opencode', data=PAYLOAD)[0]
        class Archive:
            def extractfile(self, selected):
                return None

            def __iter__(self):
                return iter([entry])

        self.namespace['gzip'] = SimpleNamespace(GzipFile=Mock(return_value=nullcontext(BytesIO())))
        self.namespace['tarfile'] = SimpleNamespace(open=Mock(return_value=nullcontext(Archive())),
                                                    TarError=tarfile.TarError)
        output = self.root / 'candidate'
        with self.assertRaisesRegex(ValueError, 'unreadable member'):
            self.namespace['extract_opencode_binary'](self.root / 'not-used', output)
        self.assertFalse(output.exists())
        copy = self.namespace['_copy_member_bounded']
        for size, contents, limit, error in (
            (0, b'x', 2, 'invalid size'),
            (1, b'xx', 1, 'exceeds size limit'),
            (2, b'x', 2, 'truncated'),
        ):
            with self.subTest(size=size, contents=contents), self.assertRaisesRegex(ValueError, error):
                copy(BytesIO(contents), output, size, limit)
            output.unlink(missing_ok=True)

    def source_frame(self, digest):
        return (self.namespace['SOURCE_MAGIC'] + json.dumps(digest).encode('ascii')
                + b'\n' + self.namespace['END'])

    def candidate_frame(self, *, contents=PAYLOAD, old=None, new=DIGEST, size=None, trailer=None):
        fields = {'old': old, 'new': new, 'size': len(contents) if size is None else size, 'version': '2.3.0'}
        tail = self.namespace['END'] if trailer is None else trailer
        return self.namespace['MAGIC'] + json.dumps(fields).encode('ascii') + b'\n' + contents + tail

    def test_install_directory_walk_and_snapshot_stay_inside_an_owned_scratch_home(self):
        home = self.root / 'home'
        home.mkdir(mode=0o700)
        read = self.namespace['read_old']
        snapshot = self.namespace['snapshot']
        out = BytesIO()
        snapshot(home, out)
        self.assertEqual(out.getvalue(), self.source_frame(None))
        opened = self.namespace['open_install_dir'](home, True)
        self.assertEqual(len(opened), 3)
        for fd in reversed(opened):
            os.close(fd)
        self.assertIsNone(read(home))
        install = home / '.opencode/bin/opencode'
        install.write_bytes(PAYLOAD)
        with self.assertRaisesRegex(ValueError, 'not an executable'):
            read(home)
        install.chmod(0o700)
        out = BytesIO()
        snapshot(home, out)
        self.assertEqual(out.getvalue(), self.source_frame(DIGEST))
        self.namespace['MAX_BINARY'] = 2
        with self.assertRaisesRegex(ValueError, 'too large'):
            read(home)
        install.unlink()
        install.parent.rmdir()
        (home / 'other').mkdir()
        install.parent.symlink_to(home / 'other', target_is_directory=True)
        with self.assertRaises(OSError):
            read(home)

    def test_source_frame_checks_magic_digest_and_complete_trailer_before_return(self):
        read = self.namespace['read_snapshot']
        for digest in (None, DIGEST):
            self.assertEqual(read(BytesIO(self.source_frame(digest))), digest)
        prefix = self.namespace['SOURCE_MAGIC']
        end = self.namespace['END']
        for frame, message in (
            (b'other\n', 'invalid source frame'),
            (prefix + b'null', 'invalid source digest'),
            (self.source_frame(4), 'invalid source digest'),
            (self.source_frame('wrong'), 'invalid source digest'),
            (prefix + b'null\n' + end[:-1], 'corrupt or incomplete'),
            (self.source_frame(None) + b'extra', 'corrupt or incomplete'),
        ):
            with self.subTest(frame=frame), self.assertRaisesRegex(ValueError, message):
                read(BytesIO(frame))

    def fake_stage(self):
        fixture = self.root / 'bundle'
        archive(fixture, member('opencode', data=PAYLOAD))
        tar = fixture.read_bytes()
        self.namespace['tempfile'] = SimpleNamespace(
            TemporaryDirectory=lambda **kwargs: TemporaryDirectory(dir=self.root, **kwargs))
        self.namespace['platform'] = SimpleNamespace(machine=lambda: 'x86_64')

        def download(url, dest, env, timeout, size):
            self.assertTrue(dest.is_relative_to(self.root))
            self.assertEqual(dest.name, 'release.tar.gz')
            self.assertEqual((timeout, size), (60, self.namespace['MAX_ARCHIVE']))
            self.assertTrue(Path(env['HOME']).is_relative_to(dest.parent))
            self.assertEqual((env['PATH'], env['CI']), ('/usr/bin:/bin', 'true'))
            self.assertTrue(url.endswith('/v2.3.0/opencode-linux-x64-musl.tar.gz'))
            dest.write_bytes(tar)

        return Mock(side_effect=download), Mock(return_value='opencode v2.3.0\n'), sha256(tar).hexdigest()

    def test_stage_validates_inputs_and_returns_without_io_for_an_already_current_install(self):
        stage = self.namespace['stage']
        output = BytesIO()
        runner, download = Mock(), Mock()
        for version, expected, archive_digest, message in (
            ('', DIGEST, '', 'VERSION must be a version'),
            ('wrong', DIGEST, '', 'VERSION must be a version'),
            ('2.3.0', '', '', 'OC_OPENCODE_SHA256'),
            ('2.3.0', 'wrong', '', 'OC_OPENCODE_SHA256'),
            ('2.3.0', DIGEST, 'wrong', 'ARCHIVE_SHA256'),
        ):
            with self.subTest(version=version, expected=expected, archive_digest=archive_digest), \
                    self.assertRaisesRegex(ValueError, message):
                stage(BytesIO(), version, expected, output, expected_archive_sha256=archive_digest,
                      runner=runner, downloader=download)
        stage(BytesIO(self.source_frame(DIGEST)), '2.3.0', DIGEST, output, runner=runner, downloader=download)
        self.assertIn('already up to date', self.stderr.getvalue())
        self.assertEqual(output.getvalue(), b'')
        download.assert_not_called()
        runner.assert_not_called()

    def test_stage_checks_digests_before_fake_version_probe_and_emits_the_exact_readback(self):
        download, runner, archive_hash = self.fake_stage()
        stage = self.namespace['stage']
        output = BytesIO()
        ordered = Mock()
        ordered.attach_mock(download, 'download')
        ordered.attach_mock(runner, 'runner')
        stage(BytesIO(self.source_frame(None)), '2.3.0', DIGEST, output, expected_archive_sha256=archive_hash,
              runner=runner, downloader=download)
        self.assertEqual([step[0] for step in ordered.mock_calls], ['download', 'runner'])
        argv, env, timeout = runner.call_args.args
        self.assertEqual((Path(argv[0]).name, argv[1:], timeout), ('opencode', ['--version'], 10))
        self.assertTrue(Path(argv[0]).is_relative_to(self.root))
        self.assertEqual(env['XDG_STATE_HOME'], str(Path(argv[0]).parent / 'state'))
        output.seek(0)
        header = self.namespace['read_candidate_metadata'](output)
        self.assertEqual(header, {'old': None, 'new': DIGEST, 'size': len(PAYLOAD), 'version': 'v2.3.0'})
        self.assertEqual(output.read(), PAYLOAD + self.namespace['END'])
        for want, pinned, message in ((DIGEST, 'a' * 64, 'archive digest'),
                                      ('a' * 64, '', 'binary digest')):
            runner.reset_mock()
            with self.subTest(want=want, pinned=pinned), self.assertRaisesRegex(ValueError, message):
                stage(BytesIO(self.source_frame(None)), '2.3.0', want, BytesIO(),
                      expected_archive_sha256=pinned, runner=runner, downloader=download)
            runner.assert_not_called()

    def test_stage_refuses_an_invalid_candidate_wrong_version_or_changed_readback(self):
        download, runner, _ = self.fake_stage()
        stage = self.namespace['stage']
        extract = self.namespace['extract_opencode_binary']
        self.namespace['extract_opencode_binary'] = Mock()
        with self.assertRaisesRegex(ValueError, 'executable regular file'):
            stage(BytesIO(self.source_frame(None)), '2.3.0', DIGEST, BytesIO(), runner=runner, downloader=download)
        runner.assert_not_called()
        self.namespace['extract_opencode_binary'] = extract
        runner.return_value = '2.4.0\n'
        with self.assertRaisesRegex(ValueError, 'version does not match'):
            stage(BytesIO(self.source_frame(None)), '2.3.0', DIGEST, BytesIO(), runner=runner, downloader=download)
        runner.return_value = '2.3.0\n'
        original_size = self.namespace['MAX_BINARY']
        self.namespace['MAX_BINARY'] = 1
        with self.assertRaisesRegex(ValueError, 'invalid size'):
            stage(BytesIO(self.source_frame(None)), '2.3.0', DIGEST, BytesIO(), runner=runner, downloader=download)
        self.namespace['MAX_BINARY'] = original_size
        os_read = Path.read_bytes

        def changed(path):
            if path.name == 'opencode' and path.is_relative_to(self.root):
                return b'x' * len(PAYLOAD)
            return os_read(path)

        output = BytesIO()
        with patch.object(Path, 'read_bytes', changed), self.assertRaisesRegex(ValueError, 'candidate changed'):
            stage(BytesIO(self.source_frame(None)), '2.3.0', DIGEST, output, runner=runner, downloader=download)
        self.assertEqual(output.getvalue(), b'')

    def test_candidate_metadata_refuses_noncanonical_framing_and_invalid_fields(self):
        read = self.namespace['read_candidate_metadata']
        self.assertIsNone(read(BytesIO()))
        self.assertEqual(read(BytesIO(self.candidate_frame(old='b' * 64)))['old'], 'b' * 64)
        good = {'old': None, 'new': DIGEST, 'size': len(PAYLOAD), 'version': '2.3.0'}
        magic = self.namespace['MAGIC']
        bad = [
            (b'bad magic\n', 'invalid update frame'),
            (magic + b' ' * 1025, 'invalid update header'),
            (magic + b'{}', 'invalid update header'),
        ]
        for fields in ({'extra': None}, {'old': 'bad'}, {'new': 'bad'}, {'size': True},
                       {'size': 0}, {'size': self.namespace['MAX_BINARY'] + 1}, {'version': 'wrong'}):
            bad.append((magic + json.dumps({**good, **fields}).encode() + b'\n', 'invalid update metadata'))
        for frame, error in bad:
            with self.subTest(frame=frame[:100]), self.assertRaisesRegex(ValueError, error):
                read(BytesIO(frame))

    def test_promotion_validates_the_entire_frame_before_replacing_a_scratch_install(self):
        home = self.root / 'home'
        home.mkdir(mode=0o700)
        promote = self.namespace['promote']
        install = home / '.opencode/bin/opencode'
        with self.assertRaisesRegex(ValueError, 'SHA256'):
            promote(home, BytesIO(), 'bad')
        promote(home, BytesIO(), DIGEST)
        with self.assertRaisesRegex(ValueError, 'candidate frame digest'):
            promote(home, BytesIO(self.candidate_frame(new='a' * 64)), DIGEST)
        self.assertEqual(list(home.iterdir()), [])
        promote(home, BytesIO(self.candidate_frame()), DIGEST)
        self.assertEqual(install.read_bytes(), PAYLOAD)
        self.assertIn('installed 2.3.0', self.stderr.getvalue())
        for frame, error in (
            (self.candidate_frame(contents=b'other', size=512, trailer=b''), 'truncated update frame'),
            (self.candidate_frame(contents=b'x' * len(PAYLOAD), old=DIGEST), 'corrupt or incomplete'),
            (self.candidate_frame(old=DIGEST, trailer=b'wrong'), 'corrupt or incomplete'),
            (self.candidate_frame(old=DIGEST) + b'extra', 'corrupt or incomplete'),
            (self.candidate_frame(old='a' * 64), 'changed during update'),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                promote(home, BytesIO(frame), DIGEST)
            self.assertEqual(install.read_bytes(), PAYLOAD)
            self.assertEqual(list(install.parent.iterdir()), [install])

    def test_install_identity_readback_detects_directory_changes_or_late_replacement(self):
        check = self.namespace['check_current_install']
        named = SimpleNamespace(st_dev=2, st_ino=7, st_size=len(PAYLOAD), st_mtime_ns=0, st_ctime_ns=0)
        moved = SimpleNamespace(**{**vars(named), 'st_ino': 8})
        directory = SimpleNamespace(st_dev=2, st_ino=9)
        self.namespace['read_old'] = Mock(return_value=PAYLOAD)
        for observations, error in (
            ([named, moved], 'changed during update'),
            ([named, named, moved], 'directory changed'),
            ([named, named, directory, directory, moved], 'changed during promotion'),
        ):
            with self.subTest(error=error):
                fstat = Mock(return_value=directory)
                lookup = Mock(side_effect=observations)
                self.namespace['os'] = SimpleNamespace(stat=lookup, fstat=fstat)
                with self.assertRaisesRegex(ValueError, error):
                    check(self.root, [80, 81, 82], DIGEST)
                self.assertEqual(lookup.call_args_list[0], call('opencode', dir_fd=82, follow_symlinks=False))

    def test_script_entry_routes_stop_before_host_mutation_or_candidate_execution(self):
        def absent_source(path, *_args, **_kwargs):
            if path == Path('/source'):
                raise FileNotFoundError('synthetic missing source')
            raise AssertionError(f'unexpected descriptor open: {path}')

        for args, expected in (([], 'expected snapshot'), (['unknown'], 'expected snapshot'),
                               (['promote'], 'SHA256'), (['stage'], 'VERSION'),
                               (['snapshot'], None)):
            with self.subTest(args=args):
                error, out = StringIO(), SimpleNamespace(buffer=BytesIO())
                stream = SimpleNamespace(buffer=BytesIO())
                with patch.object(sys, 'argv', [str(SCRIPT), *args]), patch.object(sys, 'stdin', stream), \
                        patch.object(sys, 'stdout', out), redirect_stderr(error), \
                        patch.dict(os.environ, {'OC_OPENCODE_VERSION': '', 'OC_OPENCODE_SHA256': '',
                                               'OC_OPENCODE_ARCHIVE_SHA256': ''}), \
                        patch.object(os, 'open', side_effect=absent_source) as open_path, \
                        patch.object(subprocess, 'Popen', side_effect=AssertionError('unexpected process')) as popen:
                    if expected:
                        with self.assertRaises(SystemExit) as stopped:
                            runpy.run_path(str(SCRIPT), run_name='__main__')
                        self.assertEqual(stopped.exception.code, 1)
                        self.assertIn(expected, error.getvalue())
                        self.assertEqual(out.buffer.getvalue(), b'')
                        open_path.assert_not_called()
                    else:
                        runpy.run_path(str(SCRIPT), run_name='__main__')
                        self.assertEqual(out.buffer.getvalue(), self.source_frame(None))
                        open_path.assert_called_once_with(Path('/source'),
                                                          os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                    popen.assert_not_called()
