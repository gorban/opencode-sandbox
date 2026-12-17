"""Shared helpers for the gate tests: the negative-case registry behind the rule-ID meta-test."""
import os
import pathlib
import shutil
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import box, gate  # noqa: E402

CASES = {}
CI_BASELINES = (ROOT / gate.CI_BASELINES_PATH).read_bytes()


def with_ci_baselines(files):
    """Supply the real baseline and its selected Sonar code bundle; explicit test mutations win."""
    bundle = {}
    if gate.SONAR_CODE_PINS[gate.SONAR_CODE_ENTRY][1] is not None:
        real = gate.DirTree(ROOT)
        for path in gate.SONAR_CODE_PINS:
            entry = real.get(path)
            if entry is not None:
                bundle[path] = (entry.mode, real.read(entry))
    return bundle | {gate.CI_BASELINES_PATH: CI_BASELINES} | files


def write_ci_baseline_fixture(root):
    """Materialize the same complete workflow fixture only inside a test's owned scratch directory."""
    for path, value in with_ci_baselines({}).items():
        mode, payload = value if isinstance(value, tuple) else ('100644', value)
        if mode not in ('100644', '100755'):
            raise ValueError('the workflow fixture requires regular pinned code')
        leaf = root / path
        leaf.parent.mkdir(parents=True, exist_ok=True)
        leaf.write_bytes(payload)
        leaf.chmod(int(mode[-3:], 8))


def scratch_repo_of(testcase, source=ROOT, files=None):
    """A scratch git repository (made through the guard, removed at cleanup) with one commit holding the files of the working tree
    `source` (without its own .git), or the given {path: text} files. In the test container the worktree's `.git` is a file that points
    outside the mount, so a test that wants git objects of "the real tree" cannot read `HEAD` of ROOT: it judges this copy."""
    top = box.make_scratch_dir('oc-box-scratch-')
    testcase.addCleanup(lambda: shutil.rmtree(top, ignore_errors=True))
    repo = top + '/repo'                      # the scratch directory holds its owner marker: the repository is one level down
    if files is None:
        shutil.copytree(str(source), repo, symlinks=True, ignore=lambda d, names: ['.git'] if os.path.realpath(d) == os.path.realpath(str(source)) else [])
    else:
        os.mkdir(repo)
        for path, text in files.items():
            full = pathlib.Path(repo) / path
            full.parent.mkdir(parents=True, exist_ok=True)
            full.write_bytes(text if isinstance(text, bytes) else text.encode())
    run = lambda *a: box.run_git_writer(repo, list(a), timeout=120)
    run('init', '-q')
    run('add', '-A', '-f')
    run('commit', '-q', '-m', 'x')
    return repo


def neg(*rule_ids):
    """Register a negative case: a test method that returns the Report (or the rule IDs it produced),
    which must contain every named rule ID. The decorated method is itself a test (the wrapper asserts
    the IDs); the meta-test requires every rule ID in gate.RULES to have one, that each is a real,
    unskipped method of a TestCase class, and fails for a rule ID that has none."""
    def decorate(fn):
        for rule_id in rule_ids:
            CASES.setdefault(rule_id, []).append(fn)

        def test(self):
            result = fn(self)
            missing = [r for r in rule_ids if r not in ids_of(result)]
            self.assertFalse(missing, 'rule ids not produced: %s' % missing)
        test.__name__ = fn.__name__
        test.__doc__ = fn.__doc__
        test.rule_ids = rule_ids
        return test
    return decorate


def ids_of(result):
    if isinstance(result, gate.Report):
        return set(result.ids())
    return set(result)


def uncovered_rules(rules, cases):
    return sorted(set(rules) - set(cases))


def sonar_mirror_slot():
    slot = gate.sonar_bundle_slot(gate.DirTree(ROOT))
    assert slot is not None
    return slot


def live_sonar_properties():
    return gate._sonar_slot_value((gate.SONARCLOUD_PROPERTIES, gate.SONARCLOUD_PROPERTIES_NEXT), sonar_mirror_slot())


def sonar_mirror_fixture():
    trusted = 'tools/ci/sonar-project.properties'
    files = {'.sonarcloud.properties': live_sonar_properties(), trusted: (ROOT / trusted).read_bytes()}
    if gate.SONAR_CODE_PINS[gate.SONAR_CODE_ENTRY][1] is not None:
        files[gate.SONAR_CODE_ENTRY] = (ROOT / gate.SONAR_CODE_ENTRY).read_bytes()
    return files


def mem(files=None, **kw):
    base = sonar_mirror_fixture() | {'AGENTS.md': 'Plain text.\n', '.gitignore': 'x\n'}
    base.update(files or {})
    return gate.MemTree(base)


def agent(files=None):
    rep = gate.Report()
    t = mem(files)
    gate.agent_config(t, rep)
    return rep


def paths_only(files):
    rep = gate.Report()
    gate.check_paths(gate.MemTree(files), rep)
    return rep


SHA = gate.CHECKOUT_PIN[1]
SHA2 = 'b' * 40
PINNED = 'actions/checkout@%s # %s' % (SHA, gate.CHECKOUT_PIN[2])
PLAIN_PINNED = 'actions/checkout@%s' % SHA
DOCKER_HEAD = ('timeout --signal=KILL 600 docker run --rm --label dashboard-run=$GITHUB_RUN_ID %s--cap-drop=all '
               '--security-opt no-new-privileges --read-only --tmpfs /tmp --pids-limit 1024 --memory 4g --user "$(id -u):$(id -g)" ')


def good_dashboard_yml(sha=SHA, tag=gate.CHECKOUT_PIN[2]):
    uses = 'actions/checkout@%s # %s' % (sha, tag)
    judges = '\n'.join('          ' + gate.judge_line('base', n) for n in gate.JUDGES)
    return '''name: oc-sandbox dashboard
on:
  pull_request:
    branches: [main]
    types: [opened, synchronize, reopened, edited]
permissions: {}
defaults:
  run:
    shell: bash
jobs:
  gate:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    permissions:
      contents: read
    steps:
      - uses: %(uses)s
        with:
          persist-credentials: false
      - name: Assert the merge commit
        run: |
          %(merge)s
      - name: Judges from base
        run: |
%(judges)s
      - name: Head checks
        run: |
          /usr/bin/python3 -I -B head/tools/dashboard/toolchain.py validate
          /usr/bin/python3 -I -B -m unittest discover -s head/tools/dashboard/tests
  toolchain-changed:
    needs: gate
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions:
      contents: read
    steps:
      - uses: %(uses)s
        with:
          persist-credentials: false
      - run: /usr/bin/python3 -I -B base/tools/dashboard/gate.py plan --toolchain-changed --repo head --base-rev "$BASE" --rev "$HEAD"
  policy-changed:
    needs: gate
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions:
      contents: read
    steps:
      - uses: %(uses)s
        with:
          persist-credentials: false
      - run: %(policy)s
  checks:
    needs: gate
    runs-on: ubuntu-24.04
    timeout-minutes: 25
    permissions:
      contents: read
    steps:
      - uses: %(uses)s
        with:
          persist-credentials: false
      - name: Plan from base
        run: %(plan)s
      - name: Install
        run: |
          %(docker)s-v $RUNNER_TEMP/inst:/work dashboard-userspace:ci npm ci --workspaces=false --ignore-scripts
      - name: Sync
        run: |
          %(docker_none)s-v $RUNNER_TEMP/app:/app dashboard-userspace:ci npm run check --workspaces=false
      - name: Cleanup
        if: always()
        run: %(cleanup)s
  required:
    name: oc-sandbox dashboard / required
    needs: [gate, checks]
    if: ${{ always() }}
    runs-on: ubuntu-24.04
    timeout-minutes: 2
    permissions: {}
    steps:
      - name: Require the gate and checks jobs to succeed
        env:
          GATE_RESULT: ${{ needs.gate.result }}
          CHECKS_RESULT: ${{ needs.checks.result }}
        run: |
          %(r1)s
          %(r2)s
''' % {'uses': uses, 'merge': gate.MERGE_ASSERT_LINE, 'judges': judges, 'plan': gate.judge_line('base', 'plan'),
       'docker': DOCKER_HEAD % '', 'docker_none': DOCKER_HEAD % '--network=none ', 'cleanup': gate.CLEANUP_LINE,
       'policy': gate.POLICY_CHANGED_LINE, 'r1': gate.REQUIRED_LINES[0], 'r2': gate.REQUIRED_LINES[1]}


def good_trusted_yml(sha=SHA):
    """A complete dashboard-trusted.yml of the round 3 merge-tree shape (the two steps are the checkout of main and one run step)."""
    lines = '\n          '.join(list(gate.TRUSTED_RUN_LINES) + [gate.trusted_judge_line(n) for n in gate.TRUSTED_JUDGES])
    return '''name: oc-sandbox dashboard-trusted
on:
  pull_request_target:
    branches: [main]
    types: [opened, synchronize, reopened, edited]
permissions: {}
jobs:
  required:
    name: oc-sandbox dashboard-trusted / required
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    permissions:
      contents: read
    concurrency:
      group: oc-sandbox-dashboard-trusted-${{ github.event.pull_request.number }}
      cancel-in-progress: false
    env:
      GIT_CONFIG_NOSYSTEM: '1'
      GIT_CONFIG_GLOBAL: /dev/null
      GIT_ATTR_NOSYSTEM: '1'
      GIT_NO_REPLACE_OBJECTS: '1'
      GIT_AUTHOR_NAME: dashboard-trusted
      GIT_AUTHOR_EMAIL: dashboard-trusted@invalid
      GIT_COMMITTER_NAME: dashboard-trusted
      GIT_COMMITTER_EMAIL: dashboard-trusted@invalid
      MAIN_SHA: ${{ github.sha }}
      PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}
      PR_NUMBER: ${{ github.event.pull_request.number }}
    steps:
      - name: Check out main at the commit of this run
        uses: actions/checkout@%(sha)s # %(tag)s
        with:
          ref: ${{ github.sha }}
          persist-credentials: false
          fetch-depth: 0
      - name: Test-merge the head into main as objects and judge the merge
        run: |
          %(lines)s
''' % {'sha': sha, 'tag': gate.CHECKOUT_PIN[2], 'lines': lines}


def exact_pins_tree(extra=None, pkg=None):
    """A small tree that passes exact-pins: pins readable, package.json valid."""
    import json
    pkg_obj = pkg if pkg is not None else {
        'name': 'dashboard', 'private': True, 'version': '0.0.1', 'type': 'module',
        'scripts': {'check': 'svelte-check'},
        'devDependencies': {'svelte': '5.59.2', 'vitest': '5.1.2'},
        'engines': {'node': '26.13.1', 'npm': '11.20.0'},
        'allowScripts': {'fsevents': False},
    }
    files = {
        'tools/dashboard/mise.toml': '[tools]\nnode = "26.13.1"\n',
        'tools/dashboard/mise.lock': '[[tools.node]]\nversion = "26.13.1"\n',
        'tools/dashboard/toolchain.py': "NODE_VERSION = '26.13.1'\nNPM_VERSION = '11.20.0'\n",
        gate.APP_PKG: json.dumps(pkg_obj),
        gate.APP + '/.npmrc': gate.NPMRC_CONTENT,
    }
    files.update(extra or {})
    return gate.MemTree(files)
