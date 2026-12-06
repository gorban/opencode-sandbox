#!/usr/bin/env python3
"""Prove native_namespace.c coverage offline using the cached pinned Bookworm image.

Run on the Linux host with python3 -IB tests/coverage/c_native_namespace.py.
Run again with --negative-control to confirm one omitted case fails the floor.
"""

import argparse
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import zlib


HERE = Path('tests/coverage')
DRIVER = HERE / 'c_native_namespace.py'
MODEL = HERE / 'native_namespace_model.c'
SOURCE = Path('oc_claude/native_namespace.c')
OBJECT = Path('native_namespace.o')
DATA = Path('native_namespace.gcda')
PROFILE = Path('native_namespace.gcov.json.gz')
FLAGS = ('-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic', '-O0', '-fno-inline',
         '-fstack-protector-strong', '-U_FORTIFY_SOURCE', '-U_FILE_OFFSET_BITS',
         '-U_LARGEFILE64_SOURCE')
EFFECTS = ('prctl', 'read', 'open', 'close', 'mount', 'chdir', 'mkdir', 'syscall', 'umount2',
           'rmdir', 'dup2', 'dup3', 'setrlimit', 'execve', '_exit')
REDIRECTS = {name: f'oc_model_{name}' for name in EFFECTS}
HELPERS = {'memcmp', 'memcpy', 'strcmp', 'strnlen', '__errno_location', '__stack_chk_fail',
           '__gcov_exit', '__gcov_init', '__gcov_merge_add'}
EXPORTS = {'fixture_clone', 'fixture_seed_keyring', 'fixture_clear_keyring'}
LIFECYCLE = {'init': ('_sub_I_00100_0', '__gcov_init'), 'fini': ('_sub_D_00100_1', '__gcov_exit')}
INITIALIZER = re.compile(r'^\.(?:rela?\.)?(?:preinit_array|init_array|fini_array|ctors|dtors|init|fini)(?:\.|$)')
SECTION = re.compile(r'^\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+[a-f0-9]+\s+[a-f0-9]+\s+([a-f0-9]+)')
RELOCATION_SECTION = re.compile(r"^Relocation section '([^']+)'")
RELOCATION_CLASSES = frozenset(('R_X86_64_64', 'R_X86_64_PC32', 'R_X86_64_PLT32'))
HEX = re.compile(r'[a-f0-9]+')
SYM = re.compile(r'[a-zA-Z_][a-zA-Z_0-9]*')
PROFILE_LIMIT = 64 * 1024
EXPANDED_LIMIT = 256 * 1024
FRAME = b'OC-C-NATIVE-COVERAGE-V1\n'
ROWS_FRAME = b'OC-C-NATIVE-ROWS-V1\n'
INCOMPLETE = 3
COUNTS = (83, 92)
BUILD = Path('/build')
INPUTS = Path('/inputs')


class ProofError(RuntimeError):
    """The proof lacked valid evidence."""


def require(condition, message):
    if not condition:
        raise ProofError(message)


@contextmanager
def opened_regular(root, path, limit):
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with ExitStack() as stack:
        directory = os.open(root, directory_flags)
        stack.callback(os.close, directory)
        for name in path.parts[:-1]:
            directory = os.open(name, directory_flags, dir_fd=directory)
            stack.callback(os.close, directory)
        fd = os.open(path.name, file_flags, dir_fd=directory)
        stack.callback(os.close, fd)
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit,
                'Proof input is not a regular nonempty file within its size limit')
        yield fd


def read_chunks(fd, limit):
    remaining = limit
    while chunk := os.read(fd, min(8192, remaining + 1)):
        remaining -= len(chunk)
        require(remaining >= 0, 'Proof input exceeded its size limit')
        yield chunk


def file_bytes(root, path, limit=PROFILE_LIMIT):
    with opened_regular(root, path, limit) as fd:
        return b''.join(read_chunks(fd, limit))


def inflate(chunks):
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    output = bytearray()
    for chunk in chunks:
        require(not decoder.eof, 'Trailing bytes after the gcov gzip member')
        output.extend(decoder.decompress(chunk, EXPANDED_LIMIT + 1 - len(output)))
        require(len(output) <= EXPANDED_LIMIT and not decoder.unconsumed_tail,
                'Expanded gcov input exceeded its size limit')
        require(not decoder.unused_data, 'Trailing bytes after the gcov gzip member')
    require(decoder.eof, 'Incomplete gcov gzip member')
    return bytes(output)


def distinct_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate key in proof JSON')
        result[key] = value
    return result


def nonfinite(value):
    raise ProofError('Non-finite value in proof JSON')


def read_json(raw):
    return json.loads(raw.decode('utf-8'), object_pairs_hook=distinct_object, parse_constant=nonfinite)


def uint(value):
    return type(value) is int and 0 <= value <= 2**31 - 1


@dataclass(frozen=True)
class Row:
    number: int
    function: str
    hits: int
    partial: bool
    edges: tuple

    def shape(self):
        return self.number, self.function, tuple((fallthrough, throws) for fallthrough, throws, _ in self.edges)


def row_from(record, source_lines):
    number = record['line_number']
    function = record['function_name']
    hits = record['count']
    partial = record['unexecuted_block']
    raw_edges = record['branches']
    require(uint(number) and 1 <= number <= source_lines, 'Invalid gcov line number')
    require(isinstance(function, str) and SYM.fullmatch(function) and uint(hits)
            and type(partial) is bool and isinstance(raw_edges, list), 'Invalid gcov line data')
    edges = []
    for edge in raw_edges:
        fallthrough, throws, count = edge['fallthrough'], edge['throw'], edge['count']
        require(type(fallthrough) is bool and throws is False and uint(count)
                and (hits > 0 or count == 0), 'Invalid gcov branch data')
        edges.append((fallthrough, throws, count))
    return Row(number, function, hits, partial, tuple(edges))


def parse_profile(raw, build, source_lines, *, expected_counts=COUNTS):
    report = read_json(raw)
    require(report['gcc_version'] == '12.2.0' and report['format_version'] == '1'
            and report['current_working_directory'] == str(build)
            and report['data_file'] == 'native_namespace.gcno', 'Unexpected gcov report identity')
    files = report['files']
    require(isinstance(files, list) and len(files) == 1
            and files[0]['file'] == SOURCE.as_posix(), 'Unexpected gcov source')
    require(isinstance(files[0]['lines'], list), 'Missing gcov lines')
    rows = [row_from(record, source_lines) for record in files[0]['lines']]
    require(len({row.number for row in rows}) == len(rows), 'Duplicate gcov line number')
    counts = (len(rows), sum(len(row.edges) for row in rows))
    require(all(counts) and (expected_counts is None or counts == expected_counts),
            'Unexpected gcov line or branch denominator')
    return sorted(rows, key=lambda row: row.number)


def profile_at(build, source_lines, *, expected_counts=COUNTS):
    with opened_regular(build, PROFILE, PROFILE_LIMIT) as fd:
        raw = inflate(read_chunks(fd, PROFILE_LIMIT))
    return parse_profile(raw, build, source_lines, expected_counts=expected_counts)


def compare_profiles(baseline, measured):
    require(not any(row.hits or any(edge[2] for edge in row.edges) for row in baseline),
            'Compiler inventory already has execution counts')
    require([row.shape() for row in baseline] == [row.shape() for row in measured],
            'Measured lines or branches differ from the compiler inventory')
    missing_lines = [row.number for row in measured if row.hits == 0]
    missing_edges = [[row.number, pos] for row in measured
                     for pos, edge in enumerate(row.edges) if edge[2] == 0]
    if not missing_lines and not missing_edges:
        require(not any(row.partial for row in measured), 'A covered line retains an unexecuted block')
    lines = len(measured)
    branches = sum(len(row.edges) for row in measured)
    return {
        'source': SOURCE.as_posix(),
        'lines': lines, 'covered_lines': lines - len(missing_lines),
        'branches': branches, 'covered_branches': branches - len(missing_edges),
        'uncovered_lines': missing_lines, 'uncovered_branches': missing_edges,
    }


def coverage_rows(measured):
    rows = [[row.number, row.hits > 0, len(row.edges),
             sum(edge[2] > 0 for edge in row.edges)] for row in measured]
    report = {'source': SOURCE.as_posix(), 'rows': rows}
    output = ROWS_FRAME + json.dumps(report, ensure_ascii=True, separators=(',', ':')).encode('ascii') + b'\n'
    require(len(output) <= PROFILE_LIMIT, 'Coverage rows exceed the report limit')
    return output


def command(build, tool, *args, timeout=5, inspect=False):
    environment = {'PATH': '/usr/bin:/bin', 'HOME': '/proof-home', 'TMPDIR': str(build),
                   'LANG': 'C', 'LC_ALL': 'C'}
    with (build / 'tool.log').open('ab') as log, (build / 'inspect.out').open('wb') as output:
        result = subprocess.run([tool, *args], cwd=build, env=environment, timeout=timeout,
                                stdin=subprocess.DEVNULL, stdout=output if inspect else log, stderr=log)
    require(result.returncode == 0, f'{Path(tool).name} failed (exit {result.returncode})')
    if inspect:
        return file_bytes(build, Path('inspect.out'), EXPANDED_LIMIT).decode('ascii')


def symbols(text):
    data = {}
    for line in text.splitlines():
        name, kind, *details = line.split()
        require(name not in data, 'Duplicate ELF symbol')
        data[name] = kind, details
    return data


def no_extra_exports(build, obj, exports):
    reported = symbols(command(build, '/usr/bin/nm', '-g', '--defined-only', '-P', obj, inspect=True))
    require(set(reported) == exports and all(kind == 'T' for kind, _ in reported.values()),
            'Unexpected defined global symbol')


def checked_undefined(text, expected):
    reported = symbols(text)
    require(set(reported) == expected and all(kind == 'U' for kind, _ in reported.values()),
            'Unexpected undefined symbol or missing effect substitute')


def selected_sections(text):
    result = []
    for line in text.splitlines():
        match = SECTION.match(line)
        if match and (INITIALIZER.match(match[1]) or match[2] in {'PREINIT_ARRAY', 'INIT_ARRAY', 'FINI_ARRAY'}):
            result.append((match[1], match[2], int(match[3], 16)))
    return sorted(result)


def relocation_rows(text):
    result = {}
    section = None
    for line in text.splitlines():
        if match := RELOCATION_SECTION.match(line):
            section = match[1]
            require(section not in result, 'Duplicate ELF relocation section')
            result[section] = []
        else:
            columns = line.split()
            if columns and HEX.fullmatch(columns[0]):
                require(section is not None, 'ELF relocation row precedes its section')
                require(len(columns) == 7 and columns[2] in RELOCATION_CLASSES and columns[5] in ('+', '-')
                        and all(HEX.fullmatch(columns[index]) for index in (1, 3, 6)),
                        'Unexpected ELF relocation row')
                result[section].append(columns)
    return result


def checked_initializers(sections, relocs, local_symbols):
    require(sections == [
        ('.fini_array.00100', 'FINI_ARRAY', 8),
        ('.init_array.00100', 'INIT_ARRAY', 8),
        ('.rela.fini_array.00100', 'RELA', 24),
        ('.rela.init_array.00100', 'RELA', 24),
    ], 'Unexpected initializer sections')
    for kind, (symbol, helper) in LIFECYCLE.items():
        form, parts = local_symbols[symbol]
        require(form == 't' and len(parts) == 2 and all(HEX.fullmatch(x) for x in parts),
                'Invalid gcov initializer symbol')
        start, size = (int(x, 16) for x in parts)
        rows = relocs[f'.rela.{kind}_array.00100']
        require(len(rows) == 1 and len(rows[0]) == 7, 'Unexpected initializer relocation')
        slot, _, reference, text_start, section, operator, target = rows[0]
        require(int(slot, 16) == 0 and int(text_start, 16) == 0 and reference == 'R_X86_64_64'
                and section == '.text' and operator == '+' and int(target, 16) == start,
                'Initializer does not target the gcov lifecycle routine')
        calls = [row[4] for row in relocs['.rela.text']
                 if start <= int(row[0], 16) < start + size and not row[4].startswith('.')]
        require(calls == [helper], 'Initializer does not call only its gcov lifecycle hook')


def audit_target(build, obj, expected):
    header = command(build, '/usr/bin/readelf', '-Wh', obj, inspect=True)
    require(all(re.search(pattern, header, flags=re.M) for pattern in (
        r'^\s*Class:\s+ELF64$', r"^\s*Data:\s+2's complement, little endian$",
        r'^\s*Type:\s+REL \(Relocatable file\)$',
        r'^\s*Machine:\s+Advanced Micro Devices X86-64$',
    )), 'Unexpected ELF object ABI')
    no_extra_exports(build, obj, EXPORTS)
    checked_undefined(command(build, '/usr/bin/nm', '-u', '-P', obj, inspect=True), expected)
    sections = selected_sections(command(build, '/usr/bin/readelf', '-WS', obj, inspect=True))
    relocs = relocation_rows(command(build, '/usr/bin/readelf', '-Wr', obj, inspect=True))
    local_symbols = symbols(command(build, '/usr/bin/nm', '--defined-only', '-P', obj, inspect=True))
    checked_initializers(sections, relocs, local_symbols)


def stage(source, target, paths):
    target.mkdir(mode=0o700, exist_ok=True)
    for path in paths:
        dest = target / path
        dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        dest.write_bytes(file_bytes(source, path))


def measure(build, negative, *, export_rows=False):
    require(os.uname().machine == 'x86_64' and os.geteuid() != 0, 'Expected a nonroot x86-64 Linux container')
    mountpoints = {line.split()[4] for line in Path('/proc/self/mountinfo').read_text().splitlines()}
    require({'/build', '/proof-home', '/inputs'} <= mountpoints and '/run/secrets' not in mountpoints,
            'Unexpected proof mounts')
    stage(INPUTS / 'target' if export_rows else INPUTS, build, (SOURCE, MODEL))
    source_lines = len((build / SOURCE).read_bytes().splitlines())
    gcc, gcov = '/usr/bin/gcc', '/usr/bin/gcov'
    require(command(build, gcc, '-dumpmachine', inspect=True).strip() == 'x86_64-linux-gnu'
            and command(build, gcc, '-dumpfullversion', inspect=True).strip() == '12.2.0'
            and command(build, gcov, '--version', inspect=True).splitlines()[0].endswith(' 12.2.0'),
            'Unexpected compiler or gcov version')
    command(build, gcc, *FLAGS, '-fPIC', '--coverage', '-c', SOURCE, timeout=15)
    compiled_model = 'native_namespace_model.o'
    command(build, gcc, *FLAGS, '-c', MODEL, timeout=15)
    audit_target(build, OBJECT, set(REDIRECTS) | HELPERS)
    require(not (build / DATA).exists(), 'Unexpected existing compiler profile')
    command(build, gcov, '-b', '--json-format', 'native_namespace.gcno')
    expected_counts = None if export_rows else COUNTS
    baseline = profile_at(build, source_lines, expected_counts=expected_counts)
    (build / PROFILE).unlink()
    rewritten = 'modelled.o'
    command(build, '/usr/bin/objcopy',
            *(f'--redefine-sym={before}={after}' for before, after in REDIRECTS.items()), OBJECT, rewritten)
    audit_target(build, rewritten, set(REDIRECTS.values()) | HELPERS)
    no_extra_exports(build, compiled_model, {'main'} | set(REDIRECTS.values()))
    require(not selected_sections(command(build, '/usr/bin/readelf', '-WS', compiled_model, inspect=True)),
            'The model contains an initializer section')
    command(build, gcc, '--coverage', '-o', 'fixture_model', rewritten, compiled_model, timeout=15)
    command(build, './fixture_model', *(['--omit-keyring-mismatch'] if negative else []))
    with opened_regular(build, DATA, PROFILE_LIMIT):
        command(build, gcov, '-b', '--json-format', 'native_namespace.gcno')
    measured = profile_at(build, source_lines, expected_counts=expected_counts)
    summary = compare_profiles(baseline, measured)
    if export_rows:
        sys.stdout.buffer.write(coverage_rows(measured))
        return 0
    sys.stdout.buffer.write(FRAME + json.dumps(summary, ensure_ascii=True).encode('ascii') + b'\n')
    return INCOMPLETE if summary['uncovered_lines'] or summary['uncovered_branches'] else 0


def cache_identity(fields, image):
    image_id, digest, architecture, system = fields.split()
    require(re.fullmatch(r'[a-f0-9]{64}', image_id) and image.endswith('@' + digest)
            and architecture == 'amd64' and system == 'linux', 'Unexpected cached image identity')
    return image_id


def private_mount_policy(store):
    # An empty rootless override suppresses distribution defaults such as host subscription files.
    for config in (Path(store.env['XDG_CONFIG_HOME']), Path(store.env['HOME']) / '.config'):
        directory = config / 'containers'
        directory.mkdir(mode=0o700, parents=True)
        (directory / 'mounts.conf').touch(mode=0o600)


def run_measurement(root, scratch, negative):
    import pwd

    sys.path.insert(0, str(root / 'tools/ci'))
    import sonar_sandbox as sandbox
    from sonar_exec import capture

    def cached(*args, timeout):
        uid = os.getuid()
        environment = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'HOME': pwd.getpwuid(uid).pw_dir,
                       'XDG_RUNTIME_DIR': f'/run/user/{uid}'}
        status, output, _ = capture([sandbox.PODMAN, 'image', *args], cwd=scratch,
                                    env=environment, timeout=timeout, limit=PROFILE_LIMIT)
        require(status == 0, 'Pinned image is unavailable in the offline Podman cache')
        return output.decode('ascii').strip()

    inputs = scratch / 'inputs'
    stage(root, inputs, (SOURCE, MODEL, DRIVER))
    image_id = cache_identity(cached('inspect', '--format', '{{.Id}} {{.Digest}} {{.Architecture}} {{.Os}}',
                                     sandbox.PYTHON, timeout=20), sandbox.PYTHON)
    archive = scratch / 'image.tar'
    cached('save', '--format=docker-archive', '--output', str(archive), image_id, timeout=120)
    info = archive.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 2 * 1024**3, 'Invalid cached image archive')
    with sandbox.private_store(scratch / 'store') as store:
        private_mount_policy(store)
        store.require('load', '--input', str(archive), timeout=120, limit=PROFILE_LIMIT)
        imported = store.require('image', 'inspect', '--format', '{{.Id}}', image_id).decode('ascii').strip()
        require(imported == image_id, 'Imported image does not match the pinned cache entry')
        archive.unlink()
        args = [
            '--network=none', '--http-proxy=false', '--cpus=1', '--memory=256m', '--pids-limit=32',
            '--userns=keep-id:uid=1000,gid=1000',
            '--tmpfs=/build:rw,exec,nosuid,nodev,size=32m,mode=0700,U',
            '--tmpfs=/proof-home:rw,noexec,nosuid,nodev,size=16m,mode=0700,U',
            '--volume', f'{inputs}:/inputs:ro,Z', '--env=HOME=/proof-home',
        ]
        entry = ['-ec', f'exec /usr/local/bin/python -IB /inputs/{DRIVER} "$@"', 'c-proof', '--measure']
        if negative:
            entry.append('--negative-control')
        return store.run(image_id, args, entry, timeout=75, limit=PROFILE_LIMIT, user='1000:1000')


def verify_envelope(status, output, negative):
    require(len(output) <= PROFILE_LIMIT and output.startswith(FRAME)
            and output.count(b'\n') == 2 and output.endswith(b'\n'), 'Invalid proof report framing')
    expected = {
        'source': SOURCE.as_posix(), 'lines': COUNTS[0], 'covered_lines': COUNTS[0],
        'branches': COUNTS[1], 'covered_branches': COUNTS[1] - negative,
        'uncovered_lines': [], 'uncovered_branches': [[198, 1]] if negative else [],
    }
    report = read_json(output[len(FRAME):])
    require(report == expected and all(type(report[key]) is int for key in
            ('lines', 'covered_lines', 'branches', 'covered_branches'))
            and all(type(index) is int for edge in report['uncovered_branches'] for index in edge),
            'Unexpected proof counters or result shape')
    require(status == (INCOMPLETE if negative else 0), 'Unexpected proof exit status')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--negative-control', action='store_true')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--measure', action='store_true', help=argparse.SUPPRESS)
    mode.add_argument('--export-rows', action='store_true', help=argparse.SUPPRESS)
    options = parser.parse_args()
    try:
        if options.measure or options.export_rows:
            import resource

            resource.setrlimit(resource.RLIMIT_FSIZE, (1024**2, 1024**2))
            return measure(BUILD, options.negative_control, export_rows=options.export_rows)
        root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory(prefix='oc-c-coverage-', dir='/var/tmp') as directory:
            status, output, _ = run_measurement(root, Path(directory), options.negative_control)
        report = verify_envelope(status, output, options.negative_control)
        print(f"{report['source']}: {report['covered_lines']}/{report['lines']} lines, "
              f"{report['covered_branches']}/{report['branches']} branches")
        if options.negative_control:
            print('Coverage floor failed as expected. Uncovered branch outcome at line 198.', file=sys.stderr)
        return status
    except (KeyError, IndexError, OSError, RuntimeError, TypeError, ValueError, subprocess.SubprocessError,
            zlib.error) as failure:
        print(f'C coverage proof failed: {failure}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
