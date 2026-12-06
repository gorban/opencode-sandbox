"""Run the three disjoint native measurements against a held source."""

from contextlib import contextmanager

import sonar_r5_stage as stage
import sonar_c as c
from sonar_coverage import Coverage, canonical_generic
from sonar_exec import PublishError
import sonar_go as go
import sonar_js as js
import sonar_r5_source as source_scope
import sonar_sandbox as sandbox


def require_owned(rows, owners):
    if rows.keys() != set(owners):
        raise PublishError('Generic coverage does not hold exactly the files owned by the role')
    return rows


def coverage_scope(source, settings, owners):
    """Bind generic source discovery to the same trusted settings used for the scan."""
    if type(settings) is not bytes or not 0 < len(settings) <= 65_536:
        raise PublishError('Missing or oversized trusted coverage settings')
    try:
        lines = settings.decode('ascii').splitlines()
    except UnicodeDecodeError as error:
        raise PublishError('Invalid trusted coverage settings') from error
    fields = {}
    for line in lines:
        if not line or line.startswith('#'):
            continue
        name, separator, value = line.partition('=')
        if not name or not separator or name in fields:
            raise PublishError('Invalid or duplicate trusted coverage setting')
        fields[name] = value
    if fields.get('sonar.sources') != '.' or fields.get('sonar.tests') != 'tests,tools/dashboard/tests':
        raise PublishError('Unexpected trusted Sonar source or test roots')
    return source_scope.materialized_source(source, owners,
                                            source_exclusions=fields.get('sonar.exclusions'),
                                            coverage_exclusions=fields.get('sonar.coverage.exclusions'))


def prepare_js(source, read_asset):
    manifest = str(js.FIXTURES / 'manifest.json')
    materialized = {str(path) for path in js.INPUTS} - {name for name, _ in js.ASSETS}
    raw_manifest = source.reader((manifest,))(manifest, js.FIXTURE_LIMIT)
    paths = js.fixture_paths(read_asset(str(js.PATH_LIST)), raw_manifest)
    materialized.update(str(js.FIXTURES / path) for path in paths)
    return js.prepare(source.reader(materialized), read_asset)


def measure_python_and_c(source, scratch, measure_python, assets, copy_slot):
    parent = None
    with copy_slot as copy:
        def retire_remaining_copy():
            if not copy.present():
                return
            if parent is not None and parent.retired is not True:
                raise PublishError('Python coverage copy may still be mounted')
            copy.retire()

        with sandbox.preserve_failure(retire_remaining_copy, f'Private Python source copy retained at {scratch}'):
            python_input = copy.stage()
            with sandbox.private_store(scratch / sandbox.MEASURE_STORE, generic_measurement=True) as parent:
                report = measure_python(parent, python_input)
                copy.recheck()
                copy.retire(check=parent.check_pins)
                rows = require_owned(
                    c.measure(parent, source.reader(c.PATHS), assets.reader(c.ASSETS),
                              lambda files: stage.staged_inputs(scratch, files, operation=source.operation)), c.PATHS)
    return report, rows


def collect_roles(source, scratch, measure_python, assets, copy_slot):
    """Retire each store before opening the next and accept rows after source verification."""
    report, rows = measure_python_and_c(source, scratch, measure_python, assets, copy_slot)
    with sandbox.generic_child_store(scratch, 'go') as child:
        rows = rows | require_owned(go.measure(child, source.reader((go.SOURCE,)), assets.reader(go.ASSETS)),
                                  (go.SOURCE,))

    @contextmanager
    def js_stage(_mode, staged, tooling):
        files = {f'source/{name}': data for name, data in staged.items()}
        files.update({f'tooling/{name}': data for name, data in tooling.items()})
        with stage.staged_inputs(scratch, files, operation=source.operation) as root:
            yield root / 'source', root / 'tooling'

    with sandbox.generic_child_store(scratch, 'js') as child:
        prepared = prepare_js(source, assets.reader(js.ASSETS))
        rows = rows | require_owned(js.measure_prepared(child, prepared, js_stage), js.PATHS)

    verified = source.recheck()
    if report.metrics.keys() & rows.keys():
        raise PublishError('Generic coverage overlaps Python coverage')
    generic = canonical_generic(None, rows, line_limits=verified.line_limits)
    return Coverage(report.xml, report.metrics | generic.metrics, generic.xml)
