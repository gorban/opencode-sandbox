"""Run the three disjoint native measurements against a held source."""

from contextlib import ExitStack, contextmanager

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


def _retire_copy_guard(copy, store_ref, message):
    def retire():
        if not copy.present():
            return
        store = store_ref()
        if store is not None and store.retired is not True:
            raise PublishError(message)
        copy.retire()
    return retire


def bind_dashboard_inputs(source):
    """Capture the reviewed source frontier even when only core will measure native code."""
    for paths, limit in ((c.PATHS, c.SOURCE_LIMIT), ((go.SOURCE,), go.SOURCE_LIMIT), (js.PATHS, js.SOURCE_LIMIT)):
        read = source.reader(paths)
        for path in paths:
            if not read(path, limit):
                raise PublishError('Dashboard trial requires nonempty native source inputs')


def measure_python_and_c(source, scratch, measure_python, assets, copy_slot, *, own_copy_slot=None,
                         own_tooling=None, dashboard_only=False):
    parent = None
    own_store = None

    def retire_own_tooling():
        if own_tooling is None:
            return
        if own_store is not None and own_store.retired is not True:
            raise PublishError('Python own tooling may still be mounted')
        sandbox.remove_own_tooling(own_tooling)

    with sandbox.preserve_failure(retire_own_tooling, f'Private own tooling retained at {scratch}'), \
            copy_slot as copy, \
            sandbox.preserve_failure(
                _retire_copy_guard(copy, lambda: parent, 'Python coverage copy may still be mounted'),
                f'Private Python source copy retained at {scratch}',
            ):
        if dashboard_only:
            bind_dashboard_inputs(source)
        python_input = copy.stage()
        with ExitStack() as own_stack:
            own_copy = None
            own_input = None
            if own_copy_slot is not None:
                own_copy = own_stack.enter_context(own_copy_slot)
                own_stack.enter_context(sandbox.preserve_failure(
                    _retire_copy_guard(own_copy, lambda: own_store, 'Python own coverage copy may still be mounted'),
                    f'Private Python own source copy retained at {scratch}',
                ))
                own_input = own_copy.stage()
            with sandbox.private_store(scratch / sandbox.MEASURE_STORE, generic_measurement=True) as parent:
                if own_copy is not None:
                    with sandbox.generic_child_store(scratch, 'own') as own_store:
                        report = measure_python(parent, python_input, own_store=own_store, own_mount_source=own_input)
                    own_copy.recheck()
                    own_copy.retire()
                    if own_tooling is not None:
                        sandbox.remove_own_tooling(own_tooling)
                else:
                    report = measure_python(parent, python_input)
                copy.recheck()
                copy.retire(check=parent.check_pins)
                if dashboard_only:
                    return report, {}
                rows = require_owned(
                    c.measure(parent, source.reader(c.PATHS), assets.reader(c.ASSETS),
                              lambda files: stage.staged_inputs(scratch, files, operation=source.operation)), c.PATHS)
    return report, rows


def collect_roles(source, scratch, measure_python, assets, copy_slot, *, own_copy_slot=None, own_tooling=None):
    """Retire each store before opening the next and accept rows after source verification."""
    report, rows = measure_python_and_c(source, scratch, measure_python, assets, copy_slot,
                                        own_copy_slot=own_copy_slot, own_tooling=own_tooling)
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
