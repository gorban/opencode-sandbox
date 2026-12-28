"""Validate and rewrite the only data accepted from coverage execution."""

from collections.abc import Callable, Mapping
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import os
import re
from types import MappingProxyType
from xml.etree import ElementTree as XML

from core_coverage import open_directory, read_bounded, within
import sonar_c
import sonar_checkout as checkout
from sonar_exec import PublishError
import sonar_go
import sonar_js


# About 42 bytes per measured statement: room for every package in PRD K1's plan, still bounded.
REPORT_LIMIT = 8_000_000
REPORT_HEADER = b'OC-COVERAGE-XML\n'
CONDITION = re.compile(r'\d{1,3}% \((\d{1,3})/(\d{1,3})\)', re.ASCII)
LINE_NUMBER = re.compile(r'\d{1,8}', re.ASCII)
CLASSES_PATH = './packages/package/classes/class'
FILES_MISMATCH = 'Coverage XML does not contain exactly the measured files'
GENERIC_REPORT = 'generic-coverage.xml'
GENERIC_SOURCE_LIMIT = 2_000_000
GENERIC_LINE_LIMIT = 60_000
GENERIC_PATH = re.compile(r'[A-Za-z0-9_.@+/\-]+')
GENERIC_ASSET_LIMIT = 2 * 1024**2
GENERIC_ASSETS_LIMIT = 4 * 1024**2
ASSET_DIGEST = re.compile(r'[0-9a-f]{64}')
HUNK = re.compile(rb'^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@', re.MULTILINE)
@dataclass(frozen=True)
class Coverage:
    xml: bytes
    metrics: dict
    generic_xml: bytes | None = None


@dataclass(frozen=True)
class GenericCohort:
    paths: tuple[str, ...]
    pins: tuple[str, ...]
    measure: Callable
    assets: tuple[tuple[str, str], ...] = ()


# Each collector has an independent offline proof and exact scanner ownership.
GENERIC_COHORTS = (
    GenericCohort(sonar_c.PATHS, sonar_c.PINS, sonar_c.measure, sonar_c.ASSETS),
    GenericCohort((sonar_go.SOURCE,), sonar_go.PINS, sonar_go.measure, sonar_go.ASSETS),
    GenericCohort(sonar_js.PATHS, sonar_js.PINS, sonar_js.measure_prepared, sonar_js.ASSETS),
)


@dataclass(frozen=True)
class _GenericAssetSnapshot:
    digests: Mapping[str, str]
    _data: Mapping[str, bytes]

    def reader(self, declarations):
        owned = {name: self._data[name] for name, _ in declarations}

        def read_asset(name):
            if not isinstance(name, str) or name not in owned:
                raise PublishError('Generic coverage asset is outside the cohort inventory')
            return owned[name]

        return read_asset


def validate_generic_path(name, kind='source'):
    if (not isinstance(name, str) or not GENERIC_PATH.fullmatch(name)
            or any(part.lower() in ('', '.', '..', '.git') for part in name.split('/'))):
        raise PublishError(f'Generic coverage has an invalid {kind} path')


def cohort_assets(cohort):
    if type(cohort.assets) is not tuple:
        raise PublishError('Generic coverage asset declaration is invalid')
    for declaration in cohort.assets:
        if type(declaration) is not tuple or len(declaration) != 2:
            raise PublishError('Generic coverage asset declaration is invalid')
        name, digest = declaration
        validate_generic_path(name, 'asset')
        if not isinstance(digest, str) or not ASSET_DIGEST.fullmatch(digest):
            raise PublishError('Generic coverage asset SHA-256 is invalid')
        yield name, digest


def _generic_inventory():
    names = set()
    assets = {}
    asset_names = set()
    for cohort in GENERIC_COHORTS:
        if not cohort.paths:
            raise PublishError('Generic coverage cohort inventory is empty')
        for name in cohort.paths:
            validate_generic_path(name)
            if name in names:
                raise PublishError('Generic coverage cohorts overlap')
            names.add(name)
        for name, digest in cohort_assets(cohort):
            if name.lower() in asset_names:
                raise PublishError('Generic coverage asset inventories overlap')
            asset_names.add(name.lower())
            assets[name] = digest
    return names, assets


def generic_paths():
    """Exact, disjoint repository paths owned by cohorts in this trusted checkout."""
    return _generic_inventory()[0]


def generic_asset_digests():
    """Validated expected assets named in the reviewed registry."""
    return _generic_inventory()[1]


def baseline_scope(measures, exact_python=None):
    """Use an exact known Python scope, or the pinned policy for a separately bound tree."""
    names = set(measures)
    generic = generic_paths()
    if exact_python is not None:
        return names == exact_python | generic
    return generic <= names and all(within(name) for name in names - generic)


def new_coverable(repo, env, merge_base, revision, report_xml, generic_xml=None):
    """Lines the PR adds or changes in measured files that the report marks as coverable."""
    if revision.number is None:
        return None
    coverable = {}
    for entry in XML.fromstring(report_xml).iter('class'):
        coverable[entry.get('filename')] = {int(line.get('number')) for line in entry.iter('line')}
    if generic_xml is not None:
        for entry in XML.fromstring(generic_xml).iter('file'):
            coverable[entry.get('path')] = {int(line.get('lineNumber')) for line in entry.iter('lineToCover')}
    total = 0
    for name, lines in sorted(coverable.items()):
        # Sonar's changed-line formatter uses histogram diff with whitespace ignored.
        diff = checkout.git(repo, env, 'diff', '-U0', '-w', '--diff-algorithm=histogram', '--no-indent-heuristic',
                            '--no-ext-diff', '--no-textconv', '--no-renames', '--no-color',
                            merge_base, revision.head, '--', name, limit=4_000_000, label='git_diff')
        for match in HUNK.finditer(diff):
            start, count = int(match[1]), int(match[2] or 1)
            total += len(lines.intersection(range(start, start + count)))
    return total


def capture_generic_assets(read_asset):
    """Capture exact reviewed bytes from a trusted bounded reader before any measurement."""
    _, expected = _generic_inventory()
    digests, data = {}, {}
    remaining = GENERIC_ASSETS_LIMIT
    for name, digest in sorted(expected.items()):
        budget = min(GENERIC_ASSET_LIMIT, remaining)
        if budget <= 0:
            raise PublishError('Generic coverage assets exceed the snapshot byte limit')
        payload = read_asset(name, budget)
        if type(payload) is not bytes or not 0 < len(payload) <= budget:
            raise PublishError('Generic coverage asset is empty, mutable, or exceeds its byte budget')
        actual = sha256(payload).hexdigest()
        if actual != digest:
            raise PublishError('Generic coverage asset SHA-256 differs from its declaration')
        digests[name], data[name] = actual, payload
        remaining -= len(payload)
    return _GenericAssetSnapshot(MappingProxyType(digests), MappingProxyType(data))


def checkout_generic_assets(trusted_checkout):
    """Read only the declared assets relative to a held trusted checkout directory."""
    with ExitStack() as held:
        directory = None

        def read_asset(name, budget):
            nonlocal directory
            if directory is None:
                directory = open_directory(trusted_checkout, None, 'asset checkout')
                held.callback(os.close, directory)
            return _read_generic_path(directory, name, budget)

        try:
            return capture_generic_assets(read_asset)
        except (OSError, ValueError) as error:
            raise PublishError('Generic coverage asset is invalid') from error


def bound_generic_assets(assets, expected_assets):
    """Resolve the reviewed asset snapshot before opening a measurement store."""
    if assets is None and not expected_assets:
        assets = _GenericAssetSnapshot(MappingProxyType({}), MappingProxyType({}))
    if not isinstance(assets, _GenericAssetSnapshot) or assets.digests != expected_assets:
        raise PublishError('Generic coverage asset snapshot does not match the registry')
    return assets


def with_generic(report, source, store, *, assets=None):
    """Measure configured collectors through a supplied token-free store."""
    if not GENERIC_COHORTS:
        return report
    required, expected_assets = _generic_inventory()
    if required & report.metrics.keys():
        raise PublishError('Generic coverage overlaps Python coverage')
    assets = bound_generic_assets(assets, expected_assets)
    rows = {}
    for cohort in GENERIC_COHORTS:
        measured = cohort.measure(store, source, assets.reader(cohort.assets))
        if set(measured) != set(cohort.paths):
            raise PublishError('Generic coverage does not hold exactly the files owned by the cohort')
        rows.update(measured)
    generic = canonical_generic(source, rows)
    return Coverage(report.xml, report.metrics | generic.metrics, generic.xml)


def canonical_generic(source, rows, *, line_limits=None):
    """Render the validated line and branch rows for Sonar's generic coverage sensor."""
    if not rows:
        raise PublishError('Generic coverage has no source files')
    for name in rows:
        validate_generic_path(name)
    if sum(map(len, rows.values())) > GENERIC_LINE_LIMIT:
        raise PublishError('Generic coverage exceeds the line limit')
    if line_limits is not None and line_limits.keys() != rows.keys():
        raise PublishError('Generic source validation covers a different inventory')
    root = XML.Element('coverage', version='1')
    metrics = {}
    for name, lines in sorted(rows.items()):
        if not lines:
            raise PublishError('Generic coverage source has no coverable lines')
        entry = XML.SubElement(root, 'file', path=name)
        limit = _generic_line_count(source, name) if line_limits is None else line_limits[name]
        metrics[name] = generic_lines(lines, entry, limit)
    xml = XML.tostring(root, encoding='utf-8', xml_declaration=True)
    if len(xml) > REPORT_LIMIT:
        raise PublishError(f'Generic coverage exceeds the report limit, {len(xml)} of {REPORT_LIMIT} bytes')
    return Coverage(xml, metrics)


def _read_generic_path(directory, name, limit):
    *folders, filename = name.split('/')
    with ExitStack() as opened:
        for folder in folders:
            directory = open_directory(folder, directory, f'path {name}')
            opened.callback(os.close, directory)
        return read_bounded(filename, name, limit, directory)


def _generic_line_count(source, name):
    try:
        directory = open_directory(source, None, 'checkout')
        try:
            data = _read_generic_path(directory, name, GENERIC_SOURCE_LIMIT)
        finally:
            os.close(directory)
    except (OSError, ValueError) as error:
        raise PublishError('Generic coverage source is invalid') from error
    return len(data.splitlines())


def generic_lines(lines, entry, limit):
    counts = {'lines_to_cover': len(lines), 'uncovered_lines': 0,
              'conditions_to_cover': 0, 'uncovered_conditions': 0}
    previous = 0
    for number, hit, branches, covered in lines:
        if type(number) is not int or not previous < number <= limit or type(hit) is not bool:
            raise PublishError('Generic coverage has invalid or duplicate line data')
        if type(branches) is not int or type(covered) is not int or not 0 <= covered <= branches <= 255:
            raise PublishError('Generic coverage has invalid branch data')
        if covered and not hit:
            raise PublishError('Generic coverage has inconsistent branch hits')
        attrs = {'lineNumber': str(number), 'covered': str(hit).lower()}
        if branches:
            attrs.update(branchesToCover=str(branches), coveredBranches=str(covered))
        XML.SubElement(entry, 'lineToCover', attrs)
        counts['uncovered_lines'] += not hit
        counts['conditions_to_cover'] += branches
        counts['uncovered_conditions'] += branches - covered
        previous = number
    return counts


def parse_report(output):
    """The root element of one container's report, after the framing, size and declaration checks."""
    if not output.startswith(REPORT_HEADER):
        raise PublishError('Coverage output has missing framing')
    if len(output) > REPORT_LIMIT:
        raise PublishError(f'Coverage output exceeds the report limit, {len(output)} of {REPORT_LIMIT} bytes')
    raw = output[len(REPORT_HEADER):].decode('utf-8')
    if '<!DOCTYPE' in raw or '<!ENTITY' in raw:
        raise PublishError('Coverage XML contains a forbidden declaration')
    try:
        root = XML.fromstring(raw)
    except XML.ParseError as error:
        raise PublishError('Coverage XML is malformed') from error
    if root.tag != 'coverage':
        raise PublishError('Coverage XML root is not coverage')
    return root


def _strip_report_indentation(report):
    """Remove indentation between elements while preserving leaf text."""
    for element in report.iter():
        if len(element) and element.text and element.text.isspace():
            element.text = None
        if element.tail and element.tail.isspace():
            element.tail = None


def merge_reports(outputs, accepts):
    """One report holding every class of the reports of several containers, in the same framing.

    Each report passes the checks of `parse_report`, and each class of report `i` must satisfy
    `accepts[i]`, so a container reports only the files that are its own and a test cannot choose,
    by adding data for another file, which container measures it. The classes of the later reports
    are appended to the first one's, so `canonical_report` judges the whole as before, and refuses a
    file that two containers both report.
    """
    roots = [parse_report(output) for output in outputs]
    for index, (root, accept) in enumerate(zip(roots, accepts, strict=True)):
        for entry in root.findall(CLASSES_PATH):
            if not accept(entry.get('filename', '')):
                raise PublishError(f'Coverage container {index + 1} reported a file that is not its own')
    classes = roots[0].find('./packages/package/classes')
    if classes is None:
        raise PublishError(FILES_MISMATCH)
    for root in roots[1:]:
        classes.extend(root.findall(CLASSES_PATH))
    _strip_report_indentation(roots[0])
    merged = REPORT_HEADER + XML.tostring(roots[0], encoding='unicode').encode('utf-8')
    if len(merged) > REPORT_LIMIT:
        raise PublishError(f'Coverage output exceeds the report limit, {len(merged)} of {REPORT_LIMIT} bytes')
    return merged


def canonical_report(output, source, measured, branched):
    """The report rewritten from validated values only.

    `measured` is `(required, empty)` from the trusted harness: the files that must have coverable
    lines, and the statement-free files that Coverage.py may list with none. Nothing else is kept.
    Each file in `branched`, the cores, must also have branch data. A package module may have none.
    """
    required, empty = measured
    if not set(branched) <= set(required):
        raise PublishError('A file that must have branch data is not measured')
    tree = parse_report(output)
    entries = tree.findall(CLASSES_PATH)
    names = [entry.get('filename') for entry in entries]
    if len(names) != len(set(names)):
        raise PublishError(FILES_MISMATCH)
    covered = [entry for entry in entries if entry.find('./lines/line') is not None]
    if ({entry.get('filename') for entry in covered} != set(required)
            or not set(names) - set(required) <= set(empty)):
        raise PublishError(FILES_MISMATCH)
    entries = covered
    report = XML.Element('coverage')
    XML.SubElement(XML.SubElement(report, 'sources'), 'source').text = '.'
    classes = XML.SubElement(XML.SubElement(XML.SubElement(report, 'packages'), 'package'), 'classes')
    metrics = {}
    for entry in sorted(entries, key=lambda item: item.get('filename')):
        filename = entry.attrib['filename']
        line_limit = len((source / filename).read_bytes().splitlines())
        lines = XML.SubElement(XML.SubElement(classes, 'class', filename=filename), 'lines')
        metrics[filename] = canonical_lines(entry, lines, line_limit)
    if not all(metrics[name]['conditions_to_cover'] for name in branched):
        raise PublishError('A measured core has no branch coverage data')
    return Coverage(XML.tostring(report, encoding='utf-8', xml_declaration=True), metrics)


def canonical_lines(entry, destination, line_limit):
    counts = {'lines_to_cover': 0, 'uncovered_lines': 0, 'conditions_to_cover': 0, 'uncovered_conditions': 0}
    previous = 0
    for line in entry.findall('./lines/line'):
        number, hits = line.get('number', ''), line.get('hits')
        if not LINE_NUMBER.fullmatch(number) or not previous < int(number) <= line_limit or hits not in ('0', '1'):
            raise PublishError('Coverage XML has invalid or duplicate line data')
        previous = int(number)
        attrs = {'number': str(previous), 'hits': hits}
        counts['lines_to_cover'] += 1
        counts['uncovered_lines'] += hits == '0'
        if line.get('branch') == 'true':
            covered, total = branch_counts(line.get('condition-coverage', ''), hits)
            counts['conditions_to_cover'] += total
            counts['uncovered_conditions'] += total - covered
            attrs.update(branch='true', **{'condition-coverage': f'{covered * 100 // total}% ({covered}/{total})'})
        XML.SubElement(destination, 'line', attrs)
    return counts


def branch_counts(value, hits):
    condition = CONDITION.fullmatch(value)
    if not condition:
        raise PublishError('Coverage XML has invalid branch data')
    covered, total = map(int, condition.groups())
    if covered > total or not 1 <= total <= 255 or (hits == '0' and covered):
        raise PublishError('Coverage XML has inconsistent branch counts')
    return covered, total
