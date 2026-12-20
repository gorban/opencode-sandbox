#!/usr/bin/env python3
"""ht1: compare the pure-tracer and compiled-tracer arms on current main e9119b7e.

Usage: ht1_compare.py --pure DIR --compiled DIR --out DIR [--summary FILE]
Each DIR holds timing.json, coverage.xml and host_env.json written by ht1_measure.py.
Exits 0 only if every provenance, limit, tracer, job-identity, owner, framing, and XML parity check passes.
"""
import argparse
import json
from pathlib import Path
import re
import sys
from xml.etree import ElementTree as ET

REPORT_LIMIT = 4_000_000
NANO_CPUS, MEMORY, PIDS = 2_000_000_000, 2_147_483_648, 256
EXPECTED_JOBS = 108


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
    return {'files_pure': len(base), 'files_compiled': len(arm),
            'lines_pure': sum(map(len, base.values())),
            'lines_compiled': sum(map(len, arm.values())),
            'diffs': len(diffs), 'first_diffs': diffs[:20]}


def job_identities_match(pure, comp):
    p_jobs = pure.get('job_results')
    c_jobs = comp.get('job_results')
    if not isinstance(p_jobs, list) or not isinstance(c_jobs, list):
        return False
    if len(p_jobs) != EXPECTED_JOBS or len(c_jobs) != EXPECTED_JOBS:
        return False
    key = lambda row: (row.get('start'), row.get('pattern'), row.get('rc'),
                       row.get('tests_ran'), row.get('tests_skipped'))
    return (pure.get('jobs_roster_sha256') == comp.get('jobs_roster_sha256')
            and bool(pure.get('jobs_roster_sha256'))
            and pure.get('job_identity_sha256') == comp.get('job_identity_sha256')
            and bool(pure.get('job_identity_sha256'))
            and [key(j) for j in p_jobs] == [key(j) for j in c_jobs]
            and all(j.get('rc') == 0 and j.get('tests_ran', 0) > 0 for j in p_jobs))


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
        checks['both_cleanup_retired'] = bool(pure.get('cleanup', {}).get('retired')
                                              and comp.get('cleanup', {}).get('retired')
                                              and pure.get('work_removed') and comp.get('work_removed'))
        checks['same_commit_tree_image'] = all(pure.get(key) == comp.get(key) and pure.get(key)
                                               for key in ('target_commit', 'target_tree', 'image'))
        checks['same_script_hashes'] = (bool(host['pure']) and bool(host['cp312'])
                                        and host['pure']['script_sha256'] == host['cp312']['script_sha256']
                                        and host['pure']['workflow_sha256'] == host['cp312']['workflow_sha256']
                                        and all(host['pure']['script_sha256'].values()))
        checks['same_git_sha'] = (bool(host['pure']) and bool(host['cp312'])
                                  and host['pure']['env'].get('GITHUB_SHA') == host['cp312']['env'].get('GITHUB_SHA'))
        limits = all(
            (arm.get('inspect', {}).get('NanoCpus') == NANO_CPUS
             or (arm.get('inspect', {}).get('CpuQuota') == 200000 and arm.get('inspect', {}).get('CpuPeriod') == 100000))
            and arm.get('inspect', {}).get('Memory') == MEMORY
            and arm.get('inspect', {}).get('PidsLimit') == PIDS
            and arm.get('inspect', {}).get('ReadonlyRootfs') is True
            and arm.get('inspect', {}).get('NetworkMode') == 'none'
            for arm in (pure, comp)
        )
        checks['requested_limits_per_inspect'] = limits
        checks['tracer_identity'] = (pure.get('active_tracer') == 'PyTracer' and pure.get('tracer_import_rc') != 0
                                     and comp.get('active_tracer') == 'CTracer' and comp.get('tracer_import_rc') == 0)
        checks['jobs_108_all_zero'] = all(arm.get('jobs_seen') == EXPECTED_JOBS and arm.get('jobs_nonzero') == 0
                                          for arm in (pure, comp))
        checks['job_identity_and_counts_equal'] = job_identities_match(pure, comp)
        checks['tests_equal_and_positive'] = (pure.get('tests_ran') == comp.get('tests_ran')
                                              and pure.get('tests_ran', 0) > 0
                                              and pure.get('tests_ran') == pure.get('tests_ran_by_jobs')
                                              and pure.get('tests_skipped') == comp.get('tests_skipped')
                                              and pure.get('tests_skipped') == pure.get('tests_skipped_by_jobs')
                                              and pure.get('fail_lines') == 0 and comp.get('fail_lines') == 0)
        checks['report_framing_ok'] = all(arm.get('parse_report_ok') is True
                                          and 0 < arm.get('coverage_xml_bytes', 0) <= REPORT_LIMIT
                                          for arm in (pure, comp))
        checks['root_owner_and_canonical_parity'] = (
            pure.get('root_owner_ok') is True and comp.get('root_owner_ok') is True
            and pure.get('canonical_report_ok') is True and comp.get('canonical_report_ok') is True
            and bool(pure.get('owner_files_sha256'))
            and pure.get('owner_files_sha256') == comp.get('owner_files_sha256')
            and bool(pure.get('canonical_metrics_sha256'))
            and pure.get('canonical_metrics_sha256') == comp.get('canonical_metrics_sha256')
            and bool(pure.get('canonical_xml_sha256'))
            and pure.get('canonical_xml_sha256') == comp.get('canonical_xml_sha256')
        )
        xml_paths = [Path(path) / 'coverage.xml' for path in arms.values()]
        if all(path.is_file() for path in xml_paths):
            result = parity(*xml_paths)
            checks['xml_parity_zero_diffs'] = (result['diffs'] == 0 and result['files_pure'] > 0
                                               and result['lines_pure'] == result['lines_compiled'])
        else:
            result = None
            checks['xml_parity_zero_diffs'] = False
    else:
        result = None
    passed = all(checks.values())
    summary = {'passed': passed, 'checks': checks, 'parity': result, 'timing': timing, 'host': host,
               'qualified_production_saving_seconds': None}
    (out / 'comparison.json').write_text(json.dumps(summary, indent=1, sort_keys=True))
    rows = ['## ht1 root tracer n=1 (e9119b7e, pure PyTracer vs compiled CTracer)', '',
            f"Overall: {'PASS' if passed else 'FAIL'}", '', '| check | result |', '|---|---|']
    rows += [f"| {name} | {'ok' if ok else 'FAILED'} |" for name, ok in checks.items()]
    if present:
        pb, cb = timing['pure'].get('breakdown', {}), timing['cp312'].get('breakdown', {})
        rows += ['', '| stage | pure (PyTracer) | compiled (CTracer) |', '|---|---|---|']
        for label, key_s, key_m in (
            ('setup (host + container)', 'setup_total_s', 'setup_runner_min'),
            ('execution (tests + xml)', 'execution_tests_xml_s', 'execution_runner_min'),
            ('container wall', 'container_wall_s', None),
            ('cleanup (retire + work rm)', 'cleanup_s', 'cleanup_runner_min'),
            ('end-to-end wall', 'end_to_end_wall_s', 'end_to_end_runner_min'),
        ):
            pv = f"{pb.get(key_s)} s ({pb.get(key_m)} min)" if key_m else f"{pb.get(key_s)} s"
            cv = f"{cb.get(key_s)} s ({cb.get(key_m)} min)" if key_m else f"{cb.get(key_s)} s"
            rows.append(f'| {label} | {pv} | {cv} |')
        for phase in sorted(set(timing['pure'].get('phases_s', {})) | set(timing['cp312'].get('phases_s', {}))):
            rows.append(f"| phase {phase} | {timing['pure'].get('phases_s', {}).get(phase)} s "
                        f"| {timing['cp312'].get('phases_s', {}).get(phase)} s |")
        pure_s, comp_s = timing['pure'].get('container_wall_s'), timing['cp312'].get('container_wall_s')
        if pure_s and comp_s:
            rows.append(f'\nContainer wall ratio pure/compiled: {pure_s / comp_s:.2f} ({pure_s}s vs {comp_s}s).')
        for name in arms:
            if host[name]:
                rows.append(f"\n{name} host: cpus={host[name]['cpu_count']} models={host[name]['cpu_models']} "
                            f"ImageVersion={host[name]['env'].get('ImageVersion')} load={host[name]['loadavg_before']}")
    rows += ['', 'Limits: n=1 per arm (root suites only, not the whole Measure); hosted arms run on separate VMs; '
             'artifacts are public for 7 days; qualified_production_saving_seconds: null.']
    text = '\n'.join(rows) + '\n'
    print(text)
    if args.summary:
        with open(args.summary, 'a', encoding='utf-8') as stream:
            stream.write(text)
    return 0 if passed else 1


if __name__ == '__main__':
    sys.exit(main())
