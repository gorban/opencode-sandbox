#!/usr/bin/env python3
"""ht1: compare the pure-tracer and compiled-tracer arms. Exit 0 only if every check passes.

Usage: ht1_compare.py --pure DIR --compiled DIR --out DIR [--summary FILE]
Each DIR holds timing.json, coverage.xml and host_env.json written by ht1_measure.py.
"""
import argparse
import json
from pathlib import Path
import re
import sys
from xml.etree import ElementTree as ET

REPORT_LIMIT = 4_000_000
NANO_CPUS, MEMORY, PIDS = 2_000_000_000, 2_147_483_648, 256


def read_json(directory, name):
    path = Path(directory) / name
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def load_lines(path):
    files = {}
    for entry in ET.parse(path).iter('class'):
        lines = {}
        for line in entry.findall('./lines/line'):
            match = re.match(r'\d+% \((\d+)/(\d+)\)', line.get('condition-coverage') or '')
            lines[int(line.get('number'))] = (int(line.get('hits')) > 0, line.get('branch'),
                                              (int(match[1]), int(match[2])) if match else None,
                                              line.get('missing-branches'))
        files[entry.get('filename')] = lines
    return files


def parity(base_path, arm_path):
    base, arm = load_lines(base_path), load_lines(arm_path)
    diffs = []
    for name in sorted(set(base) | set(arm)):
        if name not in base or name not in arm:
            diffs.append(('FILESET', name))
            continue
        for number in sorted(set(base[name]) | set(arm[name])):
            if base[name].get(number) != arm[name].get(number):
                diffs.append(('LINE', name, number, base[name].get(number), arm[name].get(number)))
    return {'files_pure': len(base), 'files_compiled': len(arm), 'lines_pure': sum(map(len, base.values())),
            'lines_compiled': sum(map(len, arm.values())), 'diffs': len(diffs), 'first_diffs': diffs[:20]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--pure', required=True)
    parser.add_argument('--compiled', required=True)
    parser.add_argument('--out', required=True)
    parser.add_argument('--summary')
    args = parser.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    arms = {'pure': args.pure, 'cp312': args.compiled}
    timing = {name: read_json(path, 'timing.json') for name, path in arms.items()}
    host = {name: read_json(path, 'host_env.json') for name, path in arms.items()}
    checks = {}
    present = all(timing.values())
    checks['both_timing_present'] = present
    if present:
        pure, comp = timing['pure'], timing['cp312']
        checks['both_rc_zero'] = pure.get('rc') == 0 and comp.get('rc') == 0
        checks['both_cleanup_retired'] = bool(pure['cleanup'].get('retired') and comp['cleanup'].get('retired'))
        checks['same_commit_tree_image'] = all(pure.get(key) == comp.get(key) and pure.get(key)
                                               for key in ('target_commit', 'target_tree', 'image'))
        checks['same_script_hashes'] = (bool(host['pure']) and bool(host['cp312'])
                                        and host['pure']['script_sha256'] == host['cp312']['script_sha256']
                                        and host['pure']['workflow_sha256'] == host['cp312']['workflow_sha256']
                                        and all(host['pure']['script_sha256'].values()))
        checks['same_git_sha'] = bool(host['pure']) and host['pure']['env'].get('GITHUB_SHA') == host['cp312']['env'].get('GITHUB_SHA')
        limits = all((arm.get('inspect', {}).get('NanoCpus') == NANO_CPUS or (arm.get('inspect', {}).get('CpuQuota') == 200000 and arm['inspect'].get('CpuPeriod') == 100000)) and arm['inspect'].get('Memory') == MEMORY
                     and arm['inspect'].get('PidsLimit') == PIDS and arm['inspect'].get('ReadonlyRootfs') is True
                     and arm['inspect'].get('NetworkMode') == 'none' for arm in (pure, comp))
        checks['requested_limits_per_inspect'] = limits
        checks['tracer_identity'] = (pure.get('active_tracer') == 'PyTracer' and pure.get('tracer_import_rc') != 0
                                     and comp.get('active_tracer') == 'CTracer' and comp.get('tracer_import_rc') == 0)
        checks['jobs_108_all_zero'] = all(arm.get('jobs_seen') == 108 and arm.get('jobs_nonzero') == 0 for arm in (pure, comp))
        checks['tests_equal_and_positive'] = (pure.get('tests_ran') == comp.get('tests_ran') and pure.get('tests_ran', 0) > 0
                                              and pure.get('tests_skipped') == comp.get('tests_skipped')
                                              and pure.get('fail_lines') == 0 and comp.get('fail_lines') == 0)
        checks['report_framing_ok'] = all(arm.get('parse_report_ok') is True and 0 < arm.get('coverage_xml_bytes', 0) <= REPORT_LIMIT
                                          for arm in (pure, comp))
        xml_paths = [Path(path) / 'coverage.xml' for path in arms.values()]
        if all(path.is_file() for path in xml_paths):
            result = parity(*xml_paths)
            checks['xml_parity_zero_diffs'] = result['diffs'] == 0 and result['files_pure'] > 0 and result['lines_pure'] == result['lines_compiled']
        else:
            result = None
            checks['xml_parity_zero_diffs'] = False
    else:
        result = None
    passed = all(checks.values())
    summary = {'passed': passed, 'checks': checks, 'parity': result, 'timing': timing, 'host': host,
               'qualified_production_saving_seconds': None}
    (out / 'comparison.json').write_text(json.dumps(summary, indent=1, sort_keys=True))
    rows = ['## ht1 root tracer n=1 (hosted ubuntu-24.04, two separate VMs)', '',
            f"Overall: {'PASS' if passed else 'FAIL'}", '', '| check | result |', '|---|---|']
    rows += [f"| {name} | {'ok' if ok else 'FAILED'} |" for name, ok in checks.items()]
    if present:
        rows += ['', '| seconds | pure (PyTracer) | compiled (CTracer) |', '|---|---|---|']
        names = ['pull_s', 'prepare_source_s', 'wheel_download_s', 'container_wall_s', 'total_wall_s']
        for name in names:
            rows.append(f"| {name} | {timing['pure'].get(name)} | {timing['cp312'].get(name)} |")
        for phase in sorted(set(timing['pure'].get('phases_s', {})) | set(timing['cp312'].get('phases_s', {}))):
            rows.append(f"| phase {phase} | {timing['pure'].get('phases_s', {}).get(phase)} | {timing['cp312'].get('phases_s', {}).get(phase)} |")
        pure_s, comp_s = timing['pure'].get('container_wall_s'), timing['cp312'].get('container_wall_s')
        if pure_s and comp_s:
            rows.append(f'\nContainer wall ratio pure/compiled: {pure_s / comp_s:.2f} ({pure_s}s vs {comp_s}s).')
        for name in arms:
            if host[name]:
                rows.append(f"\n{name} VM: cpus={host[name]['cpu_count']} models={host[name]['cpu_models']} "
                            f"ImageVersion={host[name]['env'].get('ImageVersion')} load={host[name]['loadavg_before']}")
    rows += ['', 'Limits: n=1 per arm on separate hosted VMs (a configuration comparison, not a statistic); root suites only, '
             'not the whole Measure; artifacts are public for 7 days; qualified_production_saving_seconds: null.']
    text = '\n'.join(rows) + '\n'
    print(text)
    if args.summary:
        with open(args.summary, 'a', encoding='utf-8') as stream:
            stream.write(text)
    return 0 if passed else 1


if __name__ == '__main__':
    sys.exit(main())
