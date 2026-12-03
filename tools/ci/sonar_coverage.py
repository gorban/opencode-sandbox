"""Validate and rewrite the only data accepted from coverage execution."""

from dataclasses import dataclass
import re
from xml.etree import ElementTree as XML

from sonar_exec import PublishError


# About 42 bytes per measured statement: room for every package in PRD K1's plan, still bounded.
REPORT_LIMIT = 4_000_000
REPORT_HEADER = b'OC-COVERAGE-XML\n'
CONDITION = re.compile(r'\d{1,3}% \((\d{1,3})/(\d{1,3})\)', re.ASCII)
LINE_NUMBER = re.compile(r'\d{1,8}', re.ASCII)
CLASSES_PATH = './packages/package/classes/class'
FILES_MISMATCH = 'Coverage XML does not contain exactly the measured files'


@dataclass(frozen=True)
class Coverage:
    xml: bytes
    metrics: dict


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
    if tree.tag != 'coverage' or len(names) != len(set(names)):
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
