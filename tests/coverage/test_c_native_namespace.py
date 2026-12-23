import gzip
import json
import os
from pathlib import Path
import tempfile
import unittest

import c_native_namespace as proof


def inventory():
    rows = []
    for number in range(1, 84):
        edges = [{'fallthrough': side, 'throw': False, 'count': 1} for side in (False, True)]
        rows.append({'line_number': number, 'function_name': 'fixture_clone', 'count': 1,
                     'unexecuted_block': False, 'branches': edges if number <= 46 else []})
    return {
        'gcc_version': '12.2.0', 'format_version': '1', 'current_working_directory': '/build',
        'data_file': 'native_namespace.gcno',
        'files': [{'file': proof.SOURCE.as_posix(), 'lines': rows}],
    }


def parse(report):
    return proof.parse_profile(json.dumps(report).encode(), Path('/build'), 207)


class ProfileTests(unittest.TestCase):
    def test_single_gzip_member_and_stream_bounds(self):
        frame = gzip.compress(b'approved report')
        self.assertEqual(proof.inflate([frame[:7], frame[7:]]), b'approved report')
        cases = [
            [frame[:-1]],
            [frame + b'garbage'],
            [frame, b'garbage'],
            [frame + frame],
            [gzip.compress(b'a' * (proof.EXPANDED_LIMIT + 1))],
        ]
        for chunks in cases:
            with self.subTest(length=sum(map(len, chunks))), self.assertRaises(proof.ProofError):
                proof.inflate(chunks)

    def test_strict_json(self):
        for payload in (b'{"count":0,"count":1}', b'{"count":NaN}', b'{"count":Infinity}'):
            with self.subTest(payload=payload), self.assertRaises(proof.ProofError):
                proof.read_json(payload)

    def test_report_needs_exact_source_and_independent_denominators(self):
        self.assertEqual(len(parse(inventory())), 83)

        def shorten_branches(row):
            row['files'][0]['lines'][0]['branches'].pop()

        def shorten_lines(row):
            row['files'][0]['lines'].pop()

        for change in (
            lambda report: report.update(format_version='2'),
            lambda report: report.update(gcc_version='12.2.1'),
            lambda report: report['files'].append(report['files'][0]),
            lambda report: report['files'][0].update(file='other.c'),
            lambda report: report['files'][0]['lines'][0].update(line_number=2),
            shorten_branches,
            shorten_lines,
        ):
            data = inventory()
            change(data)
            with self.assertRaises(proof.ProofError):
                parse(data)

    def test_rejects_invalid_line_and_branch_records(self):
        cases = (
            ('line_number', 0), ('line_number', 208), ('line_number', True), ('count', False),
            ('count', -1), ('count', 0), ('unexecuted_block', 0), ('function_name', 'two words'),
        )
        for key, value in cases:
            data = inventory()
            data['files'][0]['lines'][0][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(proof.ProofError):
                parse(data)
        for key, value in (('count', True), ('throw', True), ('fallthrough', 0)):
            data = inventory()
            data['files'][0]['lines'][0]['branches'][0][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(proof.ProofError):
                parse(data)

    def test_compare_zero_hit_shape_and_preserve_negative_counts(self):
        zero = inventory()
        for row in zero['files'][0]['lines']:
            row.update(count=0, unexecuted_block=True)
            for edge in row['branches']:
                edge['count'] = 0
        measured = inventory()
        self.assertEqual(proof.compare_profiles(parse(zero), parse(measured))['covered_branches'], 92)
        measured['files'][0]['lines'][0]['branches'][0]['count'] = 0
        report = proof.compare_profiles(parse(zero), parse(measured))
        self.assertEqual(report['covered_lines'], 83)
        self.assertEqual(report['covered_branches'], 91)
        self.assertEqual(report['uncovered_branches'], [[1, 0]])
        measured['files'][0]['lines'][0]['branches'].reverse()
        with self.assertRaisesRegex(proof.ProofError, 'compiler inventory'):
            proof.compare_profiles(parse(zero), parse(measured))
        with self.assertRaisesRegex(proof.ProofError, 'already has execution counts'):
            proof.compare_profiles(parse(measured), parse(measured))
        measured = inventory()
        measured['files'][0]['lines'][0]['unexecuted_block'] = True
        with self.assertRaisesRegex(proof.ProofError, 'unexecuted block'):
            proof.compare_profiles(parse(zero), parse(measured))

    def test_regular_file_read_refuses_links_fifo_and_limits(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = root / 'valid'
            data.write_bytes(b'123')
            self.assertEqual(proof.file_bytes(root, data.relative_to(root), 3), b'123')
            with self.assertRaises(proof.ProofError):
                proof.file_bytes(root, data.relative_to(root), 2)
            (root / 'symlink').symlink_to(data)
            with self.assertRaises(OSError):
                proof.file_bytes(root, Path('symlink'))
            (root / 'linked-dir').symlink_to(root, target_is_directory=True)
            with self.assertRaises(OSError):
                proof.file_bytes(root, Path('linked-dir/valid'))
            os.mkfifo(root / 'fifo')
            with self.assertRaises(proof.ProofError):
                proof.file_bytes(root, Path('fifo'))


class TrustContractTests(unittest.TestCase):
    def test_cached_id_needs_digest_architecture_and_system(self):
        image_id = '1' * 64
        digest = 'sha256:' + '2' * 64
        image = f'example.invalid/pinned@{digest}'
        self.assertEqual(proof.cache_identity(f'{image_id} {digest} amd64 linux', image), image_id)
        for fields in (f'{image_id} {digest} arm64 linux', f'{image_id} {digest} amd64 freebsd',
                       f'{image_id} sha256:other amd64 linux'):
            with self.subTest(fields=fields), self.assertRaises(proof.ProofError):
                proof.cache_identity(fields, image)

    def test_exit_status_and_negative_envelope_are_bound(self):
        result = {'source': proof.SOURCE.as_posix(), 'lines': 83, 'covered_lines': 83,
                  'branches': 92, 'covered_branches': 91, 'uncovered_lines': [],
                  'uncovered_branches': [[198, 1]]}
        output = proof.FRAME + json.dumps(result).encode() + b'\n'
        self.assertEqual(proof.verify_envelope(proof.INCOMPLETE, output, True), result)
        bad_types = proof.FRAME + json.dumps(dict(result, uncovered_branches=[[198, True]])).encode() + b'\n'
        for status, payload, negative in ((0, output, True), (0, output, False),
                                          (proof.INCOMPLETE, bad_types, True),
                                          (proof.INCOMPLETE, output + b'\n', True),
                                          (proof.INCOMPLETE, b'bad:' + output, True)):
            with self.subTest(status=status, negative=negative), self.assertRaises(proof.ProofError):
                proof.verify_envelope(status, payload, negative)

    def test_redirect_map_refuses_foreign_missing_and_real_effects(self):
        allowed = set(proof.REDIRECTS.values()) | proof.HELPERS
        full = ''.join(f'{name} U\n' for name in sorted(allowed))
        proof.checked_undefined(full, allowed)
        for data in (full + 'foreign U\n', full.replace('oc_model_mount U', 'mount U'),
                     full.replace('oc_model_mount U\n', ''), full.replace('oc_model_mount U', 'oc_model_mount w')):
            with self.subTest(), self.assertRaisesRegex(proof.ProofError, 'Unexpected undefined symbol'):
                proof.checked_undefined(data, allowed)

    def test_initializers_are_gc_runtime_only(self):
        sections = [
            ('.fini_array.00100', 'FINI_ARRAY', 8), ('.init_array.00100', 'INIT_ARRAY', 8),
            ('.rela.fini_array.00100', 'RELA', 24), ('.rela.init_array.00100', 'RELA', 24),
        ]
        relocations = {
            '.rela.init_array.00100': [['0', 'info', 'R_X86_64_64', '0', '.text', '+', '10']],
            '.rela.fini_array.00100': [['0', 'info', 'R_X86_64_64', '0', '.text', '+', '20']],
            '.rela.text': [['12', 'info', 'R_X86_64_PLT32', '0', '__gcov_init'],
                           ['22', 'info', 'R_X86_64_PLT32', '0', '__gcov_exit']],
        }
        symbols = {'_sub_I_00100_0': ('t', ['10', '8']), '_sub_D_00100_1': ('t', ['20', '8'])}
        proof.checked_initializers(sections, relocations, symbols)
        with self.assertRaisesRegex(proof.ProofError, 'Unexpected initializer sections'):
            proof.checked_initializers(sections + [('.init_array.00999', 'INIT_ARRAY', 8)], relocations, symbols)
        relocations['.rela.init_array.00100'][0][-1] = '99'
        with self.assertRaisesRegex(proof.ProofError, 'lifecycle routine'):
            proof.checked_initializers(sections, relocations, symbols)
        relocations['.rela.init_array.00100'][0][-1] = '10'
        relocations['.rela.text'][0][-1] = 'foreign_init'
        with self.assertRaisesRegex(proof.ProofError, 'lifecycle hook'):
            proof.checked_initializers(sections, relocations, symbols)
