"""Validate and rewrite the only data accepted from coverage execution."""

from contextlib import ExitStack
from dataclasses import dataclass
import os
import re
from xml.etree import ElementTree as XML

from core_coverage import open_directory, read_bounded
from sonar_exec import PublishError


# About 42 bytes per measured statement: room for every package in PRD K1's plan, still bounded.
REPORT_LIMIT = 4_000_000
REPORT_HEADER = b'OC-COVERAGE-XML\n'
CONDITION = re.compile(r'\d{1,3}% \((\d{1,3})/(\d{1,3})\)', re.ASCII)
LINE_NUMBER = re.compile(r'\d{1,8}', re.ASCII)
CLASSES_PATH = './packages/package/classes/class'
FILES_MISMATCH = 'Coverage XML does not contain exactly the measured files'
GENERIC_REPORT = 'generic-coverage.xml'
GENERIC_SOURCE_LIMIT = 2_000_000
GENERIC_LINE_LIMIT = 60_000
GENERIC_PATH = re.compile(r'[A-Za-z0-9_.@+/\-]+')
# Activate a cohort only with its own offline measurement and scanner scope review.
GENERIC_COHORTS = ()


@dataclass(frozen=True)
class Coverage:
    xml: bytes
    metrics: dict
    generic_xml: bytes | None = None


def validate_generic_path(name):
    if (not isinstance(name, str) or not GENERIC_PATH.fullmatch(name)
            or any(part.lower() in ('', '.', '..', '.git') for part in name.split('/'))):
        raise PublishError('Generic coverage has an invalid source path')


def generic_paths():
    """Exact, disjoint repository paths owned by cohorts in this trusted checkout."""
    names = set()
    for paths, _, _ in GENERIC_COHORTS:
        if not paths:
            raise PublishError('Generic coverage cohort inventory is empty')
        for name in paths:
            validate_generic_path(name)
            if name in names:
                raise PublishError('Generic coverage cohorts overlap')
            names.add(name)
    return names


def with_generic(report, source, store):
    """Measure any configured cohorts in the token-free store and keep their report separate."""
    if not GENERIC_COHORTS:
        return report
    required = generic_paths()
    if required & report.metrics.keys():
        raise PublishError('Generic coverage overlaps Python coverage')
    rows = {}
    for paths, _, measure in GENERIC_COHORTS:
        measured = measure(store, source)
        if set(measured) != set(paths):
            raise PublishError('Generic coverage does not hold exactly the files owned by the cohort')
        rows.update(measured)
    generic = canonical_generic(source, rows)
    return Coverage(report.xml, report.metrics | generic.metrics, generic.xml)


def canonical_generic(source, rows):
    """Render the validated line and branch rows for Sonar's generic coverage sensor."""
    if not rows:
        raise PublishError('Generic coverage has no source files')
    for name in rows:
        validate_generic_path(name)
    if sum(map(len, rows.values())) > GENERIC_LINE_LIMIT:
        raise PublishError('Generic coverage exceeds the line limit')
    root = XML.Element('coverage', version='1')
    metrics = {}
    for name, lines in sorted(rows.items()):
        if not lines:
            raise PublishError('Generic coverage source has no coverable lines')
        entry = XML.SubElement(root, 'file', path=name)
        metrics[name] = generic_lines(lines, entry, _generic_line_count(source, name))
    xml = XML.tostring(root, encoding='utf-8', xml_declaration=True)
    if len(xml) > REPORT_LIMIT:
        raise PublishError('Generic coverage exceeds the report limit')
    return Coverage(xml, metrics)


def _generic_line_count(source, name):
    *folders, filename = name.split('/')
    try:
        with ExitStack() as opened:
            current = open_directory(source, None, 'checkout')
            opened.callback(os.close, current)
            for folder in folders:
                current = open_directory(folder, current, f'path {name}')
                opened.callback(os.close, current)
            data = read_bounded(filename, name, GENERIC_SOURCE_LIMIT, current)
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
    if not output.startswith(REPORT_HEADER) or len(output) > REPORT_LIMIT:
        raise PublishError('Coverage output has missing framing or exceeds the report limit')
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
    merged = REPORT_HEADER + XML.tostring(roots[0], encoding='unicode').encode('utf-8')
    if len(merged) > REPORT_LIMIT:
        raise PublishError('Coverage output has missing framing or exceeds the report limit')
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
