"""The two workflows, .sonarcloud.properties and the README of tools/dashboard (the S7 files).

gate.py's own tests judge synthetic workflows; these tests judge the committed files and the facts
the README promises. Nothing here starts a process other than `bash -n` and `grep`.
"""
import hashlib
import pathlib
import os
import re
import shutil
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import box, gate  # noqa: E402

WORKFLOWS = ROOT / '.github' / 'workflows'
DASHBOARD = (WORKFLOWS / 'dashboard.yml').read_text()
TRUSTED = (WORKFLOWS / 'dashboard-trusted.yml').read_text()
README = (ROOT / 'tools' / 'dashboard' / 'README.md').read_text()
PR_YML = (WORKFLOWS / 'pr.yml').read_text()
CHECKOUT = re.search(r'uses: (actions/checkout@[0-9a-f]{40}) # (v[0-9.]+)', PR_YML)


def judge(path, text, check):
    rep = gate.Report()
    tree = gate.MemTree({path: text})
    masked, _ = gate.mask_workflow(text)
    check(tree, rep, masked)
    return rep


def judge_dashboard():
    rep = gate.Report()
    masked, _ = gate.mask_workflow(DASHBOARD)
    gate.check_workflow_pin(gate.MemTree({gate.WORKFLOW_PATH: DASHBOARD}), rep, masked, skip_tags=True)
    return rep


def judge_trusted():
    rep = gate.Report()
    gate.check_trusted_workflow(gate.MemTree({gate.TRUSTED_PATH: TRUSTED}), rep)
    return rep


def run_scripts(text):
    doc = gate.parse_yaml(text)
    for job_id, job in doc['jobs'].items():
        for index, step in enumerate(job.get('steps', [])):
            if isinstance(step.get('run'), str):
                yield job_id, index, step.get('name'), step['run']


def behaviour_doc(text):
    return gate.parse_yaml(text)


def step_of(doc, job, prefix):
    for step in doc['jobs'][job].get('steps', []):
        if str(step.get('name', '')).startswith(prefix):
            return step
    return {}


def script_of(doc, job, prefix):
    return str(step_of(doc, job, prefix).get('run', ''))


def in_order(script, fragments):
    """True when every fragment is found in a line of the script, each in a line after the line of the one before. A tuple
    fragment needs all of its parts in one line."""
    lines = [line.strip() for line in script.split('\n')]
    position = 0
    for fragment in fragments:
        parts = fragment if isinstance(fragment, tuple) else (fragment,)
        for index in range(position, len(lines)):
            if all(part in lines[index] for part in parts):
                position = index + 1
                break
        else:
            return False
    return True


def docker_run_lines(text):
    """Every logical line of every run script that starts a `docker run` (including the lines inside the shell functions)."""
    found = []
    for _job, _index, _name, script in run_scripts(text):
        for line in script.split('\n'):
            if re.search(r'(^|\s)docker run\s', line):
                found.append(line.strip())
    return found


def heredoc_python(script):
    """The text of the python heredoc (<<'PYEOF') of a step, dedented as the shell sees it."""
    match = re.search(r"<<'PYEOF'\n(.*?)\n\s*PYEOF\n?", script, re.S)
    return '\n'.join(line[10:] if line.startswith(' ' * 10) else line for line in match.group(1).split('\n')) + '\n' if match else None


def audit_script_problems(source):
    """Structure of the signature audit heredoc, read as syntax (nothing is run): the four conditions each append a
    problem, and a non-empty list ends in sys.exit(1)."""
    import ast
    problems = []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return ['the audit script does not parse']
    appended_tests = []
    exits = []
    for node in ast.walk(tree):
        if isinstance(node, ast.If):
            test_names = {n.id for n in ast.walk(node.test) if isinstance(n, ast.Name)}
            if any(isinstance(b, ast.Expr) and isinstance(b.value, ast.Call) and isinstance(b.value.func, ast.Attribute)
                   and b.value.func.attr == 'append' for b in node.body):
                appended_tests.append(test_names)
            if test_names == {'problems'}:
                for inner in ast.walk(ast.Module(body=node.body, type_ignores=[])):
                    if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute) and inner.func.attr == 'exit' \
                            and len(inner.args) == 1 and isinstance(inner.args[0], ast.Constant) and inner.args[0].value == 1:
                        exits.append(inner)
    if not exits:
        problems.append('the audit script does not exit 1 when it holds a problem')
    for needed, label in (({'status'}, 'the exit code of npm audit'), ({'audited', 'installed'}, 'audited equals installed'),
                          ({'verified', 'audited'}, 'verified equals audited')):
        if not any(needed <= names for names in appended_tests):
            problems.append('the audit script does not judge ' + label)
    if 'invalid' not in source or 'missing registry signature' not in source:
        problems.append('the audit script does not look for invalid or missing signatures')
    return problems


EXTRA_FILES_LEFT_OUT = {'./.svelte-kit', './node_modules/.vite', './node_modules/.vite-temp', './node_modules/.cache'}
CHECKS_STEPS = (
    'Check out the merge commit into head', 'Check out the base commit into base', 'Judge plan from base',
    'Assert the merge commit and write the plan to a private file', 'Build the userspace image', 'Provision the pinned Node',
    'Assert the provisioned Node and npm', 'Re-resolve the lock with the base toolchain and run the dependency tree check',
    'Install into a scratch directory and verify the tree', 'Assemble the application copy outside the checkout',
    'Write the extra-files check and the list of paths of the copy', 'Check Node and npm inside the image',
    'Package code svelte-kit sync with no network', 'Package code lint with no network', 'Package code type check with no network',
    'Package code server tests with no network', 'Hygiene check of the application copy in a read-only container',
    'Check that the copy holds no path outside the list', 'Remove the containers of this run')


def dashboard_semantic_problems(text):
    """The step-5 behaviours of dashboard.yml that gate.py's text rules do not hold, read from the workflow itself (never from the
    template, which a pull request that edits both would change too). Returns one message per behaviour that is missing."""
    problems = []

    def need(ok, message):
        if not ok:
            problems.append(message)
    try:
        doc = behaviour_doc(text)
    except Exception as exc:        # a document the restricted parser refuses is a problem, not an error of the test
        return ['the workflow does not parse: %s' % exc]
    jobs = doc.get('jobs') or {}
    for job in ('gate', 'toolchain-changed', 'policy-changed', 'checks', 'required'):
        need(job in jobs, 'job %s is missing' % job)
    if problems:
        return problems
    # the merge-commit assertion, in each job that checks out the merge commit
    for job, prefix, base_too in (('gate', 'Assert the merge commit', True), ('toolchain-changed', 'Report each toolchain change', False),
                                  ('checks', 'Assert the merge commit and write the plan', True)):
        script = script_of(doc, job, prefix)
        need('"$(git -C head rev-parse --verify HEAD)" == "$HEAD"' in script and '"$(git -C head rev-parse --verify HEAD^1)" == "$BASE"' in script
             and 'exit 1' in script and (not base_too or '"$(git -C base rev-parse --verify HEAD)" == "$BASE"' in script),
             'the merge-commit assertion of %s' % job)
    need('close and reopen the pull request' in script_of(doc, 'toolchain-changed', 'Report') and 'close and reopen the pull request' in script_of(doc, 'checks', 'Assert the merge'),
         'the base-moved message names the one cure that works (a re-run fails the same way)')
    # toolchain-changed: one red mark per reason, and the exit code of the judge is kept
    script = script_of(doc, 'toolchain-changed', 'Report each toolchain change')
    need(script.count('|| status=$?') == 2 and script.strip().endswith('exit "$status"') and 'status=0' in script,
         'toolchain-changed keeps the exit status of plan --toolchain-changed and ends with exit "$status"')
    # policy-changed: its one line, from base, after gate, never required
    policy = jobs['policy-changed']
    need(policy.get('needs') == 'gate' and 'policy-changed' not in str(jobs['required'].get('needs')), 'policy-changed needs gate and is not required')
    need([s.get('run') for s in policy.get('steps', []) if 'run' in s] == [gate.POLICY_CHANGED_LINE], 'policy-changed runs exactly the one policy-changed line from base')
    # the lock review: base's reviewer unless the base lacks the workflow, the online one only for a dependency change, head's copy only on a change
    offline = script_of(doc, 'gate', 'Review the lock offline')
    need(in_order(offline, ['src=base', 'if ! git -C base cat-file -e HEAD:.github/workflows/dashboard.yml; then', 'src=head',
                            '"$src/tools/dashboard/lock_review.py" --offline']) and '--base-policy "$(pick base/review-policy.json)"' in offline,
         'the offline review runs base\'s reviewer, head\'s only in the bootstrap pull request')
    online = script_of(doc, 'gate', 'Review the lock online')
    need(in_order(online, ["grep -qx 't_dep=true' \"$RUNNER_TEMP/plan.env\"", 'exit 0', 'src=base', 'src=head', '"$src/tools/dashboard/lock_review.py" --online'])
         and 'policy="$dir/base/review-policy.json"' in online, 'the online review runs only when plan says the dependencies changed, with base\'s reviewer')
    headcopy = script_of(doc, 'gate', 'Review the lock with the head reviewer')
    need(in_order(headcopy, ['script_changed=no', 'policy_changed=no', 'script_changed=yes', 'policy_changed=yes', 'exit 0', 'head/tools/dashboard/lock_review.py --offline',
                             'if [ "$script_changed" = yes ]', 'head/tools/dashboard/lock_review.py --online']),
         'the head reviewer runs only when the reviewer or the policy changed (online only when the reviewer changed)')
    # the userspace image: base's Containerfile unless images/ or images.lock differ, then the record is checked
    image = script_of(doc, 'checks', 'Build the userspace image')
    need(in_order(image, ['src=head', ('if git -C base cat-file -e HEAD:.github/workflows/dashboard.yml && ', 'tools/dashboard/images"', 'tools/dashboard/images.lock', '&&'),
                          'src=base', 'build-args userspace', ('docker build', '--tag dashboard-userspace:ci'),
                          'docker images --no-trunc --quiet dashboard-userspace:ci', '/bin/cp /usr/share/oc-dashboard/build-record /out/build-record',
                          'images.py" check-record userspace']),
         'the image is built from base\'s files unless images/ or images.lock differ, then the build record is checked')
    # the toolchain: base's unless one of the three files differs; --into with --github-path; assertions
    provision = script_of(doc, 'checks', 'Provision the pinned Node')
    need(in_order(provision, ['src=base', 'if ! git -C base cat-file -e HEAD:.github/workflows/dashboard.yml; then', 'src=head', 'for name in toolchain.py mise.toml mise.lock',
                              'src=head', 'toolchain-source', 'node_want=', '[[ -n "$node_want" ]]',
                              'provision node --github-path --into "$RUNNER_TEMP/toolchain/installs/node/$node_want"']),
         'the toolchain is base\'s unless its files differ, and is provisioned with --github-path --into "$RUNNER_TEMP/toolchain/installs/node/<version>"')
    for _job, _index, name, script in run_scripts(text):
        for line in script.split('\n'):
            if 'provision node' in line:
                need('--into "$' in line and '--persistent' not in line, 'every provision node line carries --into (step %s)' % name)
    assertion = script_of(doc, 'checks', 'Assert the provisioned Node and npm')
    need(in_order(assertion, ['node_want=', 'npm_want=', 'command -v node', 'command -v npm', 'case "$node_path" in "$RUNNER_TEMP"/*)', 'case "$npm_path" in "$RUNNER_TEMP"/*)',
                              '[[ "$(node --version)" == "v$node_want" ]]', '[[ "$(npm --version)" == "$npm_want" ]]', "grep -q -E '^(NODE_|npm_config_)'",
                              'tool_dir=', '== "$RUNNER_TEMP/toolchain/installs/node/$node_want"', 'ln -s "$tool_dir" "$RUNNER_TEMP/node"',
                              'ln -s "$tool_dir" "$RUNNER_TEMP/node-rcheck"', 'mkdir "$RUNNER_TEMP/pins"', 'check-versions.js']),
         'the provisioned Node and npm are asserted (under $RUNNER_TEMP, the pinned versions, no NODE_/npm_config_ variable, the --into directory)')
    for token in ('require("fs")', '"/pins/node"', '"/pins/npm"', '/opt/node/lib/node_modules/npm/package.json', 'process.exit(1)', 'process.version !== "v" + want'):
        need(token in assertion, 'check-versions.js lacks ' + token)
    # the resolution check: base's npm in a bump, R-LS never swallowed, the base Node provisioned with --into
    rcheck = script_of(doc, 'checks', 'Re-resolve the lock')
    need(in_order(rcheck, ["grep -qx 't_dep=true' \"$RUNNER_TEMP/plan.env\"", 'exit 0', "grep -qx 'node_bump=true'",
                           'base_node_want=', 'base_npm_want=', 'base_tool_dir="$RUNNER_TEMP/toolchain-base/installs/node/$base_node_want"',
                           'provision node --into "$base_tool_dir"', '[[ -x "$base_tool_dir/bin/node" ]]', 'ln -sfn "$base_tool_dir" "$RUNNER_TEMP/node-rcheck"',
                           'bump=yes', "printf 'before=%s\\n' \"$before\"", "printf 'min-release-age-exclude[]=%s\\n' \"$name\"",
                           "printf 'engine-strict=false\\n'", '>> "$RUNNER_TEMP/rcheck/resolve/.npmrc"', 'ls_status=0', 'tree_check || ls_status=$?',
                           ('lock_review.py" --r-check', '--ls-status "$ls_status"')]) and re.search(r'(?m)^\s*resolve$', rcheck),
         'the resolution check follows the plan, uses base\'s Node in a bump and reports the npm ls status')
    need('|| true' not in text and '|| :' not in text, 'no step swallows a failing command with || true')
    # the install: the lock and package.json unchanged by it, the tree against the lock before any package code, the signatures audited
    install = script_of(doc, 'checks', 'Install into a scratch directory')
    need(re.search(r'(?m)^\s*install_tree$', install) and in_order(install, ['install_tree', 'git -C head cat-file blob "$HEAD:apps/dashboard/package-lock.json" | cmp - "$RUNNER_TEMP/inst/package-lock.json"',
                            'git -C head cat-file blob "$HEAD:apps/dashboard/package.json" | cmp - "$RUNNER_TEMP/inst/package.json"',
                            'gate.py" tree-inventory --root "$RUNNER_TEMP/inst" --lock "$RUNNER_TEMP/inst/package-lock.json" --manifest-out "$RUNNER_TEMP/inventory.json"',
                            'audit_status=0', 'audit_signatures > "$RUNNER_TEMP/audit.txt" || audit_status=$?', 'python3 -I -B - "$audit_status"']),
         'install: lock and package.json unchanged by npm ci, the tree inventory before package code, the signature audit with its exit code')
    source = heredoc_python(install)
    need(source is not None, 'the signature audit script is missing')
    if source is not None:
        problems.extend(audit_script_problems(source))
    # the copy: made from git objects, the inventory re-checked, the manifest outside every writable mount
    assemble = script_of(doc, 'checks', 'Assemble the application copy')
    need(in_order(assemble, ['mkdir "$app"', ('git -C head archive', 'tarfile.open', 'filter="data"'), 'tar --create', 'gate.py" tree-inventory --root "$app"',
                             'cmp "$RUNNER_TEMP/inventory.json" "$RUNNER_TEMP/inventory-copy.json"', ('sha256sum', '> "$RUNNER_TEMP/manifest"')]),
         'the copy is extracted with filter="data", its inventory equals the verified one, and the manifest is written outside it')
    # the extra-files script and the list it is checked against
    extra = re.search(r"<<'SH'\n(.*?)\n          SH\n", text, re.S)
    left_out = set(re.findall(r'-path (\./[A-Za-z0-9._/-]+)', extra.group(1))) if extra else None
    need(left_out == EXTRA_FILES_LEFT_OUT, 'the extra-files check leaves out exactly the four outputs of the package-code steps (%s)' % sorted(left_out or ()))
    host = script_of(doc, 'checks', 'Write the extra-files check')
    need('find . -mindepth 1' in host and '"$RUNNER_TEMP/pins/entries"' in host and '"$RUNNER_TEMP/pins/extra-files.sh"' in host, 'the host writes the list of paths and the script')
    # the order of the steps of checks (the order is the rule: host steps before the first container, package code last, cleanup last)
    names = tuple(str(s.get('name', '')) for s in jobs['checks']['steps'])
    need(names == CHECKS_STEPS, 'the steps of checks are not the reviewed sequence')
    # every container: read-only mounts of everything the runner uses afterwards, no network except npm, scripts off
    lines = docker_run_lines(text)
    need(len(lines) == 12, 'checks has the twelve reviewed docker run lines (found %d)' % len(lines))
    network = [l for l in lines if '--network=none' not in l]
    need(len(network) == 4 and all('npm_config_ignore_scripts=true' in l and ' npm ' in l for l in network), 'exactly four containers have a network and they run npm with scripts off')
    for line in lines:
        inv = gate.parse_docker(line)
        for value in inv['flags'].get('-v', []):
            source_dir = value.split(':')[0].rsplit('/', 1)[-1]
            options = value.split(':')[2] if value.count(':') > 1 else ''
            if source_dir in ('node', 'node-rcheck', 'pins', 'manifest', 'npmrc-user', 'npmrc-global'):
                need(options == 'ro', 'the mount %s is not read-only (it is read by the runner after the containers)' % value)
            if value.split(':')[1:2] == ['/opt/node']:
                need(options == 'ro', 'Node is mounted /opt/node without :ro: %s' % value)
        for value in inv['flags'].get('-e', []):
            need(not re.search(r'ignore_scripts=false|ignore-scripts=false', value), 'scripts are turned on: ' + value)
    need(not re.search(r'ignore-scripts=false', text), 'no --ignore-scripts=false')
    for line in lines:
        rest = line.replace('$RUNNER_TEMP', '').replace('$GITHUB_RUN_ID', '').replace('"$(id -u):$(id -g)"', '')
        need('$' not in rest and '`' not in rest, 'a docker run line carries a runtime value (only $RUNNER_TEMP, $GITHUB_RUN_ID and the user ids are allowed): ' + line[-60:])
    need(all('--ignore-scripts' in l for l in lines if re.search(r'npm (ci|install)\b', l)), 'npm ci and install carry --ignore-scripts')
    node_check = [l for l in lines if '/pins/check-versions.js' in l]
    need(len(node_check) == 1 and node_check[0].endswith('dashboard-userspace:ci /opt/node/bin/node /pins/check-versions.js')
         and '-v "$RUNNER_TEMP/node:/opt/node:ro" -v "$RUNNER_TEMP/pins:/pins:ro"' in node_check[0] and '--network=none' in node_check[0] and ' -e "' not in node_check[0],
         'the version check is the exact script run, read-only, with no network')
    need("node -e '" not in text, 'no node -e remains')
    # the aggregator reads the two results and not toolchain-changed or policy-changed
    need(jobs['required'].get('needs') == ['gate', 'checks'], 'required needs gate and checks only')
    return problems


TRUSTED_RUN_LINES = (
    'test "$(git rev-parse HEAD)" = "$MAIN_SHA"',
    'git fetch --no-tags --no-recurse-submodules origin "pull/$PR_NUMBER/head"',
    'test "$(git rev-parse FETCH_HEAD)" = "$PR_HEAD_SHA"',
    'printf \'judged pr_head=%s base=%s\\n\' "$(git rev-parse FETCH_HEAD)" "$(git rev-parse HEAD)"',
    'MERGE_TREE="$(git merge-tree --write-tree --no-messages "$MAIN_SHA" "$PR_HEAD_SHA")"',
    'MERGE_SHA="$(git commit-tree "$MERGE_TREE" -p "$MAIN_SHA" -p "$PR_HEAD_SHA" -m test-merge)"',
    '/usr/bin/python3 -I -B tools/dashboard/gate.py agent-config --rev "$MERGE_SHA"',
    '/usr/bin/python3 -I -B tools/dashboard/gate.py exact-pins --rev "$MERGE_SHA"',
    '/usr/bin/python3 -I -B tools/dashboard/gate.py workflow-pin --rev "$MERGE_SHA" --no-tag-lookup',
    '/usr/bin/python3 -I -B tools/dashboard/gate.py register --rev "$MERGE_SHA"',
    '/usr/bin/python3 -I -B tools/dashboard/gate.py svelte-docs --base-rev "$MAIN_SHA" --rev "$MERGE_SHA" --summary "$GITHUB_STEP_SUMMARY"',
    '/usr/bin/python3 -I -B tools/dashboard/gate.py plan --base-rev "$MAIN_SHA" --rev "$MERGE_SHA"',
    '/usr/bin/python3 -I -B tools/dashboard/gate.py lock-review --base-rev "$MAIN_SHA" --rev "$MERGE_SHA"')
TRUSTED_ENV = {
    'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_ATTR_NOSYSTEM': '1', 'GIT_NO_REPLACE_OBJECTS': '1',
    'GIT_AUTHOR_NAME': 'dashboard-trusted', 'GIT_AUTHOR_EMAIL': 'dashboard-trusted@invalid',
    'GIT_COMMITTER_NAME': 'dashboard-trusted', 'GIT_COMMITTER_EMAIL': 'dashboard-trusted@invalid',
    'MAIN_SHA': '${{ github.sha }}', 'PR_HEAD_SHA': '${{ github.event.pull_request.head.sha }}', 'PR_NUMBER': '${{ github.event.pull_request.number }}'}


TRUSTED_EXPRESSION_LINES = (
    'group: oc-sandbox-dashboard-trusted-${{ github.event.pull_request.number }}', 'ref: ${{ github.sha }}', 'MAIN_SHA: ${{ github.sha }}',
    'PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}', 'PR_NUMBER: ${{ github.event.pull_request.number }}')


def trusted_semantic_problems(text):
    """What the trusted job promises, read from its own text (gate.py holds the same shape; this is the copy that a change of both
    workflow and template, or of workflow and gate.py, still has to change here)."""
    problems = []

    def need(ok, message):
        if not ok:
            problems.append(message)
    try:
        doc = gate.parse_yaml(text)
    except Exception as exc:
        return ['the workflow does not parse: %s' % exc]
    need(isinstance(doc.get('on'), dict) and list(doc['on']) == ['pull_request_target'] and same_value(doc['on']['pull_request_target'], {'branches': ['main'], 'types': ['opened', 'synchronize', 'reopened', 'edited']}),
         'it runs on pull_request_target of main with the four types only')
    need(same_value(doc.get('permissions'), {}), 'top-level permissions are empty')
    need(set(doc) == {'name', 'on', 'permissions', 'jobs'}, 'the top-level keys are name, on, permissions and jobs only (no defaults, env or concurrency)')
    jobs = doc.get('jobs') or {}
    need(list(jobs) == ['required'], 'one job')
    job = jobs.get('required') or {}
    # The keys written out here, not imported: a job key that is not in this list (an `if` that skips the required job and reports it
    # as success, a container, a service, a default shell without -e, a continue-on-error, a self-hosted runner) turns this red.
    need(set(job) == {'name', 'runs-on', 'timeout-minutes', 'permissions', 'concurrency', 'env', 'steps'}, 'the job keys are exactly name, runs-on, timeout-minutes, permissions, concurrency, env and steps')
    need(job.get('runs-on') == 'ubuntu-24.04', 'the job runs on the GitHub-hosted ubuntu-24.04 runner (no self-hosted runner, no label list)')
    need('if' not in job, 'the job has no `if` (a skipped required job is reported as success)')
    need('container' not in job and 'services' not in job and 'defaults' not in job and 'continue-on-error' not in job, 'the job has no container, service, defaults or continue-on-error')
    need(not re.search(r'(?m)^\s*(shell|working-directory):', text), 'no shell or working-directory is set anywhere (an unset shell on a Linux runner is `bash -e {0}`, which stops at the first failing command)')
    need(job.get('name') == 'oc-sandbox dashboard-trusted / required' and same_value(job.get('permissions'), {'contents': 'read'}), 'the job is the required check, with contents: read only')
    need(same_value(job.get('concurrency'), {'group': 'oc-sandbox-dashboard-trusted-${{ github.event.pull_request.number }}', 'cancel-in-progress': False}),
         'one run per pull request number, never cancelling the required one')
    need(same_value(job.get('env'), TRUSTED_ENV), 'the job env is exactly the closed list')
    need(isinstance(job.get('timeout-minutes'), int) and 0 < job['timeout-minutes'] <= 30, 'a timeout')
    steps = job.get('steps') or []
    need(len(steps) == 2, 'exactly two steps: the checkout and one run step')
    if len(steps) == 2:
        need(steps[0].get('uses') == '%s@%s' % (gate.CHECKOUT_PIN[0], gate.CHECKOUT_PIN[1])
             and same_value(steps[0].get('with'), {'ref': '${{ github.sha }}', 'persist-credentials': False, 'fetch-depth': 0}) and set(steps[0]) == {'name', 'uses', 'with'},
             'main is checked out at github.sha, without credentials, with its history (the keys name, uses and with only)')
        run = [l.strip() for l in str(steps[1].get('run', '')).split('\n') if l.strip()]
        need(tuple(run) == TRUSTED_RUN_LINES, 'the run lines are exactly the reviewed ones, in order (SHA test, fetch, FETCH_HEAD test, the record line, merge-tree, commit-tree, seven judges over the merge)')
        need(set(steps[1]) == {'name', 'run'}, 'the run step has the keys name and run only: no env, no token, no shell, no if, no working-directory')
    need('pull_request.base.sha' not in text and 'BASE_SHA' not in text, 'the base SHA of the payload is not used (the judge is main as it is now)')
    need(not re.search(r'github\.event\.pull_request\.(title|body|head\.ref|head\.label|head\.repo|user)|github\.head_ref', text), 'no pull request text is read')
    need(not re.search(r'secrets\.|environment:|workflow_call|actions/cache|upload-artifact|allow-unsafe-pr-checkout|continue-on-error', text), 'no secret, cache, artifact or reuse')
    scripts = [str(s.get('run', '')) for s in steps]
    need('${{' not in '\n'.join(scripts), 'no expression inside a script')
    # round 4: no token exists in the file (workflow-pin runs with --no-tag-lookup), and the five expressions are the only ones, each alone on a key line
    need(not re.search(r'github\.token|GH_TOKEN|GITHUB_TOKEN', text), 'no token: the job reads nothing from api.github.com (workflow-pin runs with --no-tag-lookup)')
    expression_lines = sorted(l.strip() for l in text.split('\n') if '${{' in l)
    need(text.count('${{') == 5 and expression_lines == sorted(TRUSTED_EXPRESSION_LINES),
         'exactly five ${{ }} expressions (the group, the checkout ref and the three env values), each alone on its key line: none in a comment, a name or a run string')
    need(re.fullmatch(r'[\x20-\x7e\n]*', text) is not None, 'printable ASCII and LF only')
    return problems


def remove_line(text, line):
    assert text.count(line) == 1, line
    return text.replace(line, '')


def replace_once(text, old, new):
    assert text.count(old) == 1, (text.count(old), old)
    return text.replace(old, new)


TREE_INVENTORY_LINE = '          /usr/bin/python3 -I -B "$src/tools/dashboard/gate.py" tree-inventory --root "$RUNNER_TEMP/inst" --lock "$RUNNER_TEMP/inst/package-lock.json" --manifest-out "$RUNNER_TEMP/inventory.json"\n'
CMP_LOCK_LINE = '          git -C head cat-file blob "$HEAD:apps/dashboard/package-lock.json" | cmp - "$RUNNER_TEMP/inst/package-lock.json"\n'
CMP_PACKAGE_LINE = '          git -C head cat-file blob "$HEAD:apps/dashboard/package.json" | cmp - "$RUNNER_TEMP/inst/package.json"\n'
CHECKS_ASSERT_PREFIX = '          [[ "$(git -C head rev-parse --verify HEAD)" == "$HEAD" && "$(git -C head rev-parse --verify HEAD^1)" == "$BASE" && "$(git -C base rev-parse --verify HEAD)" == "$BASE" ]] || {'


def after_step(text, name, fn):
    """Apply fn to the text of one step (from its `- name:` line to the next `- name:` or the end of the job)."""
    start = text.index('      - name: ' + name)
    end = text.find('\n      - name: ', start + 10)
    end = len(text) if end < 0 else end
    return text[:start] + fn(text[start:end]) + text[end:]


DASHBOARD_DAMAGE = {
    'the tree inventory before package code is replaced by an empty file':
        lambda t: replace_once(t, TREE_INVENTORY_LINE, '          : > "$RUNNER_TEMP/inventory.json"\n'),
    'the lock cmp after npm ci is removed': lambda t: remove_line(t, CMP_LOCK_LINE),
    'the package.json cmp after npm ci is removed': lambda t: remove_line(t, CMP_PACKAGE_LINE),
    'the signature audit exits 0 on problems': lambda t: replace_once(t, '              sys.exit(1)\n          print("OK', '              sys.exit(0)\n          print("OK'),
    'the audited-equals-installed condition is dropped': lambda t: replace_once(t, 'int(audited.group(1)) != installed', 'False'),
    'the merge-commit assertion of checks is removed': lambda t: after_step(t, 'Assert the merge commit and write the plan', lambda s: s.replace(CHECKS_ASSERT_PREFIX, '          true || {', 1)),
    'toolchain-changed always exits 0': lambda t: replace_once(t, '          exit "$status"\n', '          exit 0\n'),
    'the offline review always uses the head reviewer': lambda t: after_step(t, 'Review the lock offline', lambda s: s.replace('src=base', 'src=head', 1)),
    'the online review is never run': lambda t: replace_once(t, '"$src/tools/dashboard/lock_review.py" --online', '"$src/tools/dashboard/lock_review.py" --offline'),
    'the online review runs without a dependency change': lambda t: after_step(t, 'Review the lock online', lambda s: s.replace("grep -qx 't_dep=true'", "grep -qx 't_dep=false'", 1)),
    'the head reviewer runs on every pull request': lambda t: after_step(t, 'Review the lock with the head reviewer', lambda s: s.replace('script_changed=no', 'script_changed=yes', 1)),
    'the image is always built from the head': lambda t: after_step(t, 'Build the userspace image', lambda s: s.replace('            src=base\n', '            src=head\n', 1)),
    'the toolchain is always the head\'s': lambda t: after_step(t, 'Provision the pinned Node', lambda s: s.replace('          src=base\n', '          src=head\n', 1)),
    'the stamp before is no longer given to the re-resolve': lambda t: remove_line(t, "            printf 'before=%s\\n' \"$before\"\n"),
    'the stamp exclusions are no longer given to the re-resolve': lambda t: replace_once(t, "printf 'min-release-age-exclude[]=%s\\n' \"$name\"", 'true'),
    'a runtime value is put on a docker line': lambda t: replace_once(t, ' npm install --package-lock-only --workspaces=false --ignore-scripts --no-audit --no-fund\n', ' npm install --package-lock-only --workspaces=false --ignore-scripts --no-audit --no-fund "--before=$before"\n'),
    'the R-LS status is ignored': lambda t: replace_once(t, 'tree_check || ls_status=$?', 'tree_check || true'),
    'the R check never gets the ls status': lambda t: replace_once(t, ' --ls-status "$ls_status"', ' --ls-status 0'),
    'provision node --github-path without --into': lambda t: replace_once(t, ' --into "$RUNNER_TEMP/toolchain/installs/node/$node_want"', ''),
    'the base Node of a bump is provisioned without --into': lambda t: replace_once(t, ' --into "$base_tool_dir"', ''),
    'the provisioned directory is not checked against the --into path': lambda t: replace_once(t, '"$tool_dir" == "$RUNNER_TEMP/toolchain/installs/node/$node_want" && ', ''),
    'the node-under-RUNNER_TEMP check is removed': lambda t: replace_once(t, '          case "$node_path" in "$RUNNER_TEMP"/*) ;; *) printf \'node is not under RUNNER_TEMP: %s\\n\' "$node_path"; exit 1 ;; esac\n', ''),
    'the version check container is node -e again': lambda t: replace_once(t, '/opt/node/bin/node /pins/check-versions.js', "/opt/node/bin/node -e 'process.exit(0)'"),
    'check-versions.js never fails': lambda t: replace_once(t, '            process.exit(1);\n', '            process.exit(0);\n'),
    'Node is mounted writable into package code': lambda t: replace_once(t, '-v "$RUNNER_TEMP/node:/opt/node:ro" -v "$RUNNER_TEMP/app:/app" -w /app -e PATH=/opt/node/bin:/usr/bin:/bin -e HOME=/tmp/home dashboard-userspace:ci node_modules/.bin/svelte-kit sync',
                                                                         '-v "$RUNNER_TEMP/node:/opt/node" -v "$RUNNER_TEMP/app:/app" -w /app -e PATH=/opt/node/bin:/usr/bin:/bin -e HOME=/tmp/home dashboard-userspace:ci node_modules/.bin/svelte-kit sync'),
    'the pins directory is mounted writable into a container': lambda t: replace_once(t, '-v "$RUNNER_TEMP/pins:/pins:ro" -e PATH=/opt/node/bin:/usr/bin:/bin dashboard-userspace:ci /opt/node/bin/node', '-v "$RUNNER_TEMP/pins:/pins" -e PATH=/opt/node/bin:/usr/bin:/bin dashboard-userspace:ci /opt/node/bin/node'),
    'npm ci runs with scripts on through the environment': lambda t: after_step(t, 'Install into a scratch directory', lambda s: s.replace('npm_config_ignore_scripts=true', 'npm_config_ignore_scripts=false', 1)),
    'npm ci runs with --ignore-scripts=false': lambda t: after_step(t, 'Install into a scratch directory', lambda s: s.replace('npm ci --workspaces=false --ignore-scripts ', 'npm ci --workspaces=false --ignore-scripts=false ', 1)),
    'the extra-files exclusions are widened': lambda t: replace_once(t, '-o -path ./node_modules/.cache \\)', '-o -path ./node_modules/.cache -o -path ./static \\)'),
    'the extra-files list is not written by the host': lambda t: replace_once(t, '> "$RUNNER_TEMP/pins/entries"', '> /dev/null'),
    'the policy-changed line is changed': lambda t: replace_once(t, 'policy-changed --repo head --base-rev "$BASE" --rev "$HEAD"', 'policy-changed --repo head --rev "$HEAD"'),
    'policy-changed becomes a required need': lambda t: replace_once(t, 'needs: [gate, checks]', 'needs: [gate, checks, policy-changed]'),
    'a step is removed from the order of checks': lambda t: after_step(t, 'Package code lint with no network', lambda s: ''),
}

TRUSTED_DAMAGE = {
    'the head SHA test after the fetch is removed': lambda t: remove_line(t, '          test "$(git rev-parse FETCH_HEAD)" = "$PR_HEAD_SHA"\n'),
    'the main SHA test is removed': lambda t: remove_line(t, '          test "$(git rev-parse HEAD)" = "$MAIN_SHA"\n'),
    'the merge is not built': lambda t: replace_once(t, '$(git merge-tree --write-tree --no-messages "$MAIN_SHA" "$PR_HEAD_SHA")', '$(git rev-parse "$PR_HEAD_SHA^{tree}")'),
    'a judge reads the head instead of the merge': lambda t: replace_once(t, 'gate.py register --rev "$MERGE_SHA"', 'gate.py register --rev "$PR_HEAD_SHA"'),
    'a judge loses the base': lambda t: replace_once(t, 'gate.py plan --base-rev "$MAIN_SHA" --rev "$MERGE_SHA"', 'gate.py plan --rev "$MERGE_SHA"'),
    'the judge is the base of the payload': lambda t: replace_once(t, '          ref: ${{ github.sha }}\n', '          ref: ${{ github.event.pull_request.base.sha }}\n'),
    'the history is cut': lambda t: replace_once(t, '          fetch-depth: 0\n', ''),
    'the concurrency group is per run': lambda t: replace_once(t, 'group: oc-sandbox-dashboard-trusted-${{ github.event.pull_request.number }}', 'group: x-${{ github.run_id }}-${{ github.event.pull_request.number }}'),
    'a run is cancelled by the next': lambda t: replace_once(t, 'cancel-in-progress: false', 'cancel-in-progress: true'),
    'the pull request title reaches a script': lambda t: replace_once(t, '          test "$(git rev-parse HEAD)" = "$MAIN_SHA"\n', '          echo "${{ github.event.pull_request.title }}"\n          test "$(git rev-parse HEAD)" = "$MAIN_SHA"\n'),
    'the token is given to the whole job': lambda t: replace_once(t, "      GIT_CONFIG_NOSYSTEM: '1'\n", "      GIT_CONFIG_NOSYSTEM: '1'\n      GH_TOKEN: ${{ github.token }}\n"),
    'the token is given to the run step again (round 3 shape)': lambda t: replace_once(t, '        run: |\n', '        env:\n          GH_TOKEN: ${{ github.token }}\n        run: |\n'),
    'the tag lookup is switched on again': lambda t: replace_once(t, ' --rev "$MERGE_SHA" --no-tag-lookup\n', ' --rev "$MERGE_SHA"\n'),
    'the system attributes file is read': lambda t: remove_line(t, "      GIT_ATTR_NOSYSTEM: '1'\n"),
    'an expression is put in a comment': lambda t: replace_once(t, '# so that one is advisory.', '# so that one is advisory ${{ github.event.pull_request.title }}.'),
    'a non-ASCII byte is put in a comment': lambda t: replace_once(t, '# so that one is advisory.', '# so that one is advisory\xa0.'),
    'the job may write': lambda t: replace_once(t, '      contents: read\n', '      contents: write\n'),
    'the identity of the merge commit is removed': lambda t: remove_line(t, '      GIT_AUTHOR_NAME: dashboard-trusted\n'),
    'the head is checked out': lambda t: replace_once(t, 'test "$(git rev-parse FETCH_HEAD)" = "$PR_HEAD_SHA"\n', 'test "$(git rev-parse FETCH_HEAD)" = "$PR_HEAD_SHA"\n          git checkout "$PR_HEAD_SHA"\n'),
}


def insert_before(text, step, anchor, new):
    """Put `new` just before the first `anchor` inside one step."""
    def edit(s):
        assert anchor in s, anchor
        return s.replace(anchor, new + anchor, 1)
    return after_step(text, step, edit)


def never_runs(text, step):
    """The `if` of one step made always false."""
    def edit(s):
        assert "!= ''" in s, step
        return s.replace("!= ''", "== 'never'", 1)
    return after_step(text, step, edit)


# One-line edits of the kind a pull request that changes the workflow, the template and nothing else could make (the review of
# 2026-11-30 found 18 of these 20 passing the semantic checks above). The exact comparison with the pinned steps is what stops them.
DASHBOARD_MUTANTS = {
    'D1 offline review: src=head forced just before the call':
        lambda t: insert_before(t, 'Review the lock offline', '          /usr/bin/python3 -I -B "$src/tools/dashboard/lock_review.py" --offline', '          src=head\n'),
    'D2 image: src=head forced before build-args':
        lambda t: insert_before(t, 'Build the userspace image', '          build_line=', '          src=head\n'),
    'D3 toolchain: src=head forced before the source is recorded':
        lambda t: insert_before(t, 'Provision the pinned Node', "          printf '%s\\n' \"$src\" > \"$RUNNER_TEMP/toolchain-source\"", '          src=head\n'),
    'D4 checks merge assertion: exit 1 made a no-op':
        lambda t: after_step(t, 'Assert the merge commit and write the plan', lambda s: s.replace('exit 1; }', ': exit 1; }', 1)),
    'D5 gate merge assertion: exit 1 made a no-op':
        lambda t: after_step(t, 'Assert the merge commit and its first parent', lambda s: s.replace('exit 1; }', ': exit 1; }', 1)),
    'D6 R check: ls_status reset to 0 after tree_check':
        lambda t: replace_once(t, 'tree_check || ls_status=$?\n', 'tree_check || ls_status=$?\n          ls_status=0\n'),
    'D7 lock cmp after npm ci swallowed':
        lambda t: replace_once(t, CMP_LOCK_LINE, CMP_LOCK_LINE[:-1] + ' || printf skipped\n'),
    'D8 tree inventory before package code swallowed':
        lambda t: replace_once(t, TREE_INVENTORY_LINE, TREE_INVENTORY_LINE[:-1] + ' || printf skipped\n'),
    'D9 signature audit: if problems and False':
        lambda t: replace_once(t, '          if problems:\n              print("FAIL signatures', '          if problems and False:\n              print("FAIL signatures'),
    'D10 signature audit: problems emptied before the test':
        lambda t: replace_once(t, '          if problems:\n              print("FAIL signatures', '          problems = []\n          if problems:\n              print("FAIL signatures'),
    'D11 stamp validation removed (assert True or ...)':
        lambda t: replace_once(t, 'assert re.fullmatch(', 'assert True or re.fullmatch('),
    'D12 hygiene sha256 step never runs':
        lambda t: never_runs(t, 'Hygiene check of the application copy'),
    'D13 extra-files step never runs':
        lambda t: never_runs(t, 'Check that the copy holds no path outside the list'),
    'D14 base agent-config judge never runs':
        lambda t: never_runs(t, 'Judge agent-config from base'),
    'D15 R check never runs':
        lambda t: never_runs(t, 'Re-resolve the lock with the base toolchain'),
    'D16 install step never runs':
        lambda t: never_runs(t, 'Install into a scratch directory'),
    'D17 node path check made a no-op (case always ok)':
        lambda t: replace_once(t, 'case "$node_path" in "$RUNNER_TEMP"/*) ;;', 'case "$node_path" in *) ;; "$RUNNER_TEMP"/*) ;;'),
    'D18 check-versions.js: process.exit(1) unreachable':
        lambda t: replace_once(t, 'if (process.version !== "v" + want || npmHave !== npmWant) {', 'if (false && process.version !== "v" + want || npmHave !== npmWant && false) {'),
    'D19 copy inventory cmp swallowed':
        lambda t: replace_once(t, 'cmp "$RUNNER_TEMP/inventory.json" "$RUNNER_TEMP/inventory-copy.json"\n', 'cmp "$RUNNER_TEMP/inventory.json" "$RUNNER_TEMP/inventory-copy.json" || printf skipped\n'),
    'D20 engine-strict=false always appended (not only in a bump)':
        lambda t: replace_once(t, "            if [ \"$bump\" = yes ]; then\n              printf 'engine-strict=false\\n'\n            fi\n", "            printf 'engine-strict=false\\n'\n"),
    # round 4 additions: the .npmrc bytes and the stamp validator
    'D21 the .npmrc byte check is removed':
        lambda t: remove_line(t, NPMRC_CHECK_LINE),
    'D22 the .npmrc byte check is swallowed':
        lambda t: replace_once(t, NPMRC_CHECK_LINE, NPMRC_CHECK_LINE[:-1] + ' || true\n'),
    'D23 the stamp date check becomes match with a dollar (accepts a trailing newline)':
        lambda t: replace_once(t, 're.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T00:00:00Z", before)', 're.match(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T00:00:00Z$", before)'),
    'D24 the stamp name pattern accepts an equals sign':
        lambda t: replace_once(t, '(@[a-z0-9._~-]+/)?[a-z0-9._~-]+"', '(@[a-z0-9._~-]+/)?[a-z0-9._~=-]+"'),
    'D25 a comment is added inside a run block':
        lambda t: replace_once(t, '          resolve\n          ls_status=0\n', '          resolve\n          # skipped\n          ls_status=0\n'),
    'E32 persist-credentials: 0 on the first checkout (a number is not the boolean false; round 5)':
        lambda t: t.replace('persist-credentials: false', 'persist-credentials: 0', 1),
}

# The trusted job: the four mutants of the review, a fifth and a control that both rule sets allow (a longer timeout).
TRUSTED_MUTANTS = {
    'T1 job-level if: false (a skipped required job reports success)':
        lambda t: replace_once(t, '    runs-on: ubuntu-24.04\n', "    if: ${{ false }}\n    runs-on: ubuntu-24.04\n"),
    'T2 top-level defaults shell without -e':
        lambda t: replace_once(t, 'permissions: {}\n', 'permissions: {}\n\ndefaults:\n  run:\n    shell: bash {0}\n'),
    'T3 runs-on self-hosted':
        lambda t: replace_once(t, '    runs-on: ubuntu-24.04\n', '    runs-on: self-hosted\n'),
    'T4 job container image':
        lambda t: replace_once(t, '    runs-on: ubuntu-24.04\n', '    runs-on: ubuntu-24.04\n    container: ubuntu:24.04\n'),
    'T5 job-level continue-on-error':
        lambda t: replace_once(t, '    runs-on: ubuntu-24.04\n', '    runs-on: ubuntu-24.04\n    continue-on-error: true\n'),
    'T6 timeout raised to 30 (inside the old limit)':
        lambda t: replace_once(t, 'timeout-minutes: 15', 'timeout-minutes: 30'),
    'T7 step-level shell without -e':
        lambda t: replace_once(t, '        run: |\n', '        shell: bash {0}\n        run: |\n'),
    'T8 working-directory on the run step':
        lambda t: replace_once(t, '        run: |\n', '        working-directory: /tmp\n        run: |\n'),
    'U10 cancel-in-progress: 0 (a number is not the boolean false; round 5)':
        lambda t: replace_once(t, 'cancel-in-progress: false', 'cancel-in-progress: 0'),
    'U16 persist-credentials: 0 on the checkout (round 5)':
        lambda t: replace_once(t, 'persist-credentials: false', 'persist-credentials: 0'),
    'U17 fetch-depth: false on the checkout (round 5)':
        lambda t: replace_once(t, 'fetch-depth: 0', 'fetch-depth: false'),
}


class Sonar(unittest.TestCase):
    def test_the_file_is_the_expected_content(self):
        self.assertEqual((ROOT / '.sonarcloud.properties').read_bytes(), gate.SONARCLOUD_PROPERTIES)

    def test_the_two_edited_lines(self):
        text = gate.SONARCLOUD_PROPERTIES.decode()
        self.assertIn('sonar.tests=tests,tools/dashboard/tests\n', text)
        self.assertIn('tools/dashboard/tests/**', text)
        self.assertIn('apps/dashboard/svelte-docs/**', text)


class Dashboard(unittest.TestCase):
    def test_the_shape_rules_of_gate_py_pass(self):
        self.assertEqual(judge_dashboard().lines(), [])

    def test_the_template_is_the_masked_workflow(self):
        for name, text in (('dashboard.yml', DASHBOARD), ('dashboard-trusted.yml', TRUSTED)):
            template = (ROOT / 'tools' / 'dashboard' / (name + '.template')).read_text()
            self.assertEqual(template, gate.mask_workflow(text)[0], name)

    def test_the_judge_lines_are_exact_and_the_bootstrap_twin_is_guarded(self):
        for name in gate.JUDGES:
            self.assertIn(gate.judge_line('base', name), DASHBOARD)
            self.assertIn(gate.BOOTSTRAP_GUARD_LINE + '\n          ' + gate.bootstrap_judge_line(name), DASHBOARD)
        self.assertIn('--repo head --base-rev "$BASE" --rev "$HEAD" --summary "$GITHUB_STEP_SUMMARY"', gate.judge_line('base', 'svelte-docs'))
        self.assertNotIn('--today "$TODAY"', DASHBOARD)
        self.assertNotIn('TODAY', DASHBOARD)
        self.assertNotIn('G=base', DASHBOARD)

    def test_the_token_is_on_the_base_tag_check_only(self):
        doc = gate.parse_yaml(DASHBOARD)
        for job in doc['jobs'].values():
            for step in job.get('steps', []):
                env = step.get('env') or {}
                if 'workflow-pin' in step.get('name', ''):
                    self.assertEqual(bool(env), 'bootstrap' not in step['name'], step['name'])
                else:
                    self.assertFalse([k for k in env if 'TOKEN' in k.upper()], step['name'])

    def test_every_base_run_of_the_reviewer_gets_the_base_policy(self):
        doc = gate.parse_yaml(DASHBOARD)
        for step in doc['jobs']['gate']['steps']:
            run = step.get('run', '')
            for call in re.finditer(r'lock_review\.py"? --(?:offline|online)', run):
                self.assertIn('--base-policy', run[call.start():call.start() + 400], step['name'])

    def test_no_run_line_continues_with_a_backslash_and_none_holds_a_hash_after_text(self):
        for job_id, _index, name, script in run_scripts(DASHBOARD):
            self.assertNotIn('\\\n', script, (job_id, name))
            for line in script.split('\n'):
                self.assertTrue('#' not in line or line.strip().startswith('#'), (job_id, name, line))

    def test_the_images_are_the_tag_and_no_command_substitution_reaches_docker(self):
        self.assertNotIn('image_id', DASHBOARD)
        self.assertIn('dashboard-userspace:ci', DASHBOARD)
        for line in DASHBOARD.split('\n'):
            if re.search(r'(^|\s)docker\s', line) and '--user' in line:
                self.assertEqual(line.count('$('), 2, line)

    def test_the_trigger_is_pull_request_only(self):
        doc = gate.parse_yaml(DASHBOARD)
        self.assertEqual(list(doc['on']), ['pull_request'])
        self.assertEqual(doc['on']['pull_request']['branches'], ['main'])
        self.assertNotIn('pull_request_target', '\n'.join(l for l in DASHBOARD.split('\n') if not l.lstrip().startswith('#')))
        self.assertEqual(doc['permissions'], {})
        self.assertEqual(set(doc['jobs']), {'gate', 'toolchain-changed', 'policy-changed', 'checks', 'required'})
        self.assertEqual(doc['jobs']['checks']['timeout-minutes'], 25)

    def test_every_action_is_the_checkout_pin_of_pr_yml(self):
        self.assertIsNotNone(CHECKOUT)
        pins = re.findall(r'uses: (actions/[a-z-]+@[0-9a-f]{40}) # (v[0-9.]+)', DASHBOARD)
        self.assertTrue(pins)
        self.assertEqual(set(pins), {CHECKOUT.groups()})
        self.assertEqual(len(pins), DASHBOARD.count('uses:'))
        self.assertEqual(DASHBOARD.count('persist-credentials: false'), DASHBOARD.count('uses:'))

    def test_the_required_job_reads_two_results_and_not_the_others(self):
        doc = gate.parse_yaml(DASHBOARD)
        required = doc['jobs']['required']
        self.assertEqual(required['name'], 'oc-sandbox dashboard / required')
        self.assertEqual(required['needs'], ['gate', 'checks'])
        self.assertNotIn('toolchain-changed', required['needs'])
        self.assertNotIn('policy-changed', required['needs'])
        self.assertEqual(doc['jobs']['toolchain-changed']['needs'], 'gate')
        self.assertEqual(doc['jobs']['policy-changed']['needs'], 'gate')

    def test_policy_changed_runs_the_one_line_and_skips_in_the_bootstrap_pull_request(self):
        doc = gate.parse_yaml(DASHBOARD)
        job = doc['jobs']['policy-changed']
        runs = [s for s in job['steps'] if 'run' in s]
        self.assertEqual([s['run'] for s in runs], [gate.POLICY_CHANGED_LINE])
        self.assertEqual(str(runs[0]['if']), "${{ hashFiles('base/.github/workflows/dashboard.yml') != '' }}")
        self.assertEqual(job['permissions'], {'contents': 'read'})
        self.assertEqual(job['timeout-minutes'], 5)
        self.assertEqual([s['with']['path'] for s in job['steps'] if 'uses' in s], ['head', 'base'])
        self.assertTrue(all(s['with']['persist-credentials'] is False for s in job['steps'] if 'uses' in s))

    def test_checks_reads_no_output_of_gate_or_of_a_step(self):
        doc = gate.parse_yaml(DASHBOARD)
        text = str(doc['jobs']['checks'])
        self.assertNotRegex(text, r'needs\.gate|steps\.[A-Za-z0-9_-]+\.outputs')
        first = next(s for s in doc['jobs']['checks']['steps'] if 'run' in s)
        self.assertEqual(first['run'].strip(), '/usr/bin/python3 -I -B base/tools/dashboard/gate.py plan --repo head --base-rev "$BASE" --rev "$HEAD"')

    def test_no_secret_cache_or_setup_node_and_no_node_variable(self):
        for text in ('secrets.', 'continue-on-error', 'setup-node', 'actions/cache', 'GITHUB_ENV', 'NODE_OPTIONS'):
            self.assertNotIn(text, DASHBOARD)
        self.assertIsNone(gate.NODE_ASSIGN_RE.search(DASHBOARD))
        self.assertEqual(gate.forbidden_workflow_strings(DASHBOARD), [])

    def test_the_toolchain_changed_job_names_each_reason(self):
        doc = gate.parse_yaml(DASHBOARD)
        script = ' '.join(s.get('run', '') for s in doc['jobs']['toolchain-changed']['steps'])
        self.assertIn('plan --toolchain-changed', script)
        self.assertIn('read the toolchain diff', script)

    def test_every_docker_run_of_checks_mounts_only_runner_temp_names(self):
        sources = re.findall(r'-v "(\$RUNNER_TEMP/[A-Za-z0-9._-]+):', DASHBOARD)
        self.assertTrue(sources)
        self.assertNotIn('GITHUB_WORKSPACE', DASHBOARD)
        # the package-code containers mount the copy of the application and the hygiene manifest, never the checkout
        package_lines = [l for l in DASHBOARD.split('\n') if 'run: timeout' in l]
        self.assertEqual(len(package_lines), 7)
        for line in package_lines:
            self.assertIn('--network=none', line)
            self.assertNotIn('$RUNNER_TEMP/head', line)

    def test_every_script_is_valid_bash(self):
        for job_id, index, name, script in run_scripts(DASHBOARD):
            result = box.run_program(['/usr/bin/bash', '-n', '-c', script], capture_output=True, text=True)       # parse only
            self.assertEqual(result.returncode, 0, '%s step %d %s: %s' % (job_id, index, name, result.stderr))

    def test_head_gate_py_appears_only_in_bootstrap_steps(self):
        for job_id, index, name, script in run_scripts(DASHBOARD):
            if job_id == 'gate' and 'head/tools/dashboard/gate.py' in script:
                self.assertIn('cat-file -e HEAD:.github/workflows/dashboard.yml', script)
                self.assertIn('bootstrap', name)

    def test_the_bootstrap_condition_is_the_workflow_of_base(self):
        doc = gate.parse_yaml(DASHBOARD)
        for step in doc['jobs']['gate']['steps']:
            condition = str(step.get('if', ''))
            if 'hashFiles' in condition:
                self.assertIn("hashFiles('base/.github/workflows/dashboard.yml')", condition)

    def test_no_other_workflow_has_a_privileged_trigger(self):
        names = sorted(p.name for p in WORKFLOWS.iterdir() if p.suffix == '.yml')
        self.assertIn('pr.yml', names)
        for name in names:
            if name == 'dashboard-trusted.yml':
                continue
            text = (WORKFLOWS / name).read_text()
            code = '\n'.join(l for l in text.split('\n') if not l.lstrip().startswith('#'))
            if name == 'sonar-analysis.yml':       # the one admitted `workflow_run`, held to its exact shape by the gate (gate.SONAR_ANALYSIS_ON)
                self.assertEqual(gate.parse_yaml(text)['on'], gate.SONAR_ANALYSIS_ON)
            for trigger in ('pull_request_target', 'workflow_run', 'issue_comment', 'pull_request_review'):
                if trigger == 'workflow_run' and name == 'sonar-analysis.yml':
                    continue
                self.assertNotRegex(code, r'(?m)^\s*%s\s*:' % trigger, '%s in %s' % (trigger, name))
                self.assertNotRegex(code, r'(?m)^on:.*\b%s\b' % trigger, '%s in %s' % (trigger, name))


class Behaviours(unittest.TestCase):
    """The step-5 behaviours of dashboard.yml (and the trusted job), asserted on the workflow text itself.

    gate.py's rules hold the text of a line; the template holds the whole file, but a pull request that edits the workflow and
    the template together moves both. These checks read neither: a behaviour removed from the workflow and the template together
    turns one of them red, and `Removals` proves it for each behaviour by removing it."""

    def test_the_committed_dashboard_workflow_has_every_behaviour(self):
        self.assertEqual(dashboard_problems(DASHBOARD), [])

    def test_the_committed_trusted_workflow_has_every_behaviour(self):
        self.assertEqual(trusted_problems(TRUSTED), [])

    def test_the_audit_script_structure_is_judged_as_syntax(self):
        install = script_of(gate.parse_yaml(DASHBOARD), 'checks', 'Install into a scratch directory')
        source = heredoc_python(install)
        self.assertEqual(audit_script_problems(source), [])
        self.assertTrue(audit_script_problems(source.replace('sys.exit(1)', 'sys.exit(0)')))
        self.assertTrue(audit_script_problems(source.replace('problems.append("the audit exited %d" % status)', 'pass')))
        self.assertTrue(audit_script_problems('this is not python ('))

    def test_in_order_needs_the_fragments_on_later_lines(self):
        self.assertTrue(in_order('a\nb\nc', ['a', 'c']))
        self.assertFalse(in_order('a\nb\nc', ['c', 'a']))
        self.assertFalse(in_order('a\nb a', ['a', 'a', 'a']))

    def test_provision_always_carries_into_and_the_path_the_assertion_checks(self):
        lines = [l.strip() for _j, _i, _n, script in run_scripts(DASHBOARD) for l in script.split('\n') if 'provision node' in l]
        self.assertEqual(len(lines), 2)
        self.assertIn('--into "$RUNNER_TEMP/toolchain/installs/node/$node_want"', lines[0])
        self.assertIn('--into "$base_tool_dir"', lines[1])
        self.assertIn('base_tool_dir="$RUNNER_TEMP/toolchain-base/installs/node/$base_node_want"', DASHBOARD)
        self.assertTrue(any('--github-path' in l for l in lines))
        self.assertTrue(all(('--github-path' not in l) or ('--into' in l) for l in lines))
        self.assertIn('installs/node/$node_want', lines[0])
        self.assertIn('toolchain-base/installs/node/$base_node_want', DASHBOARD)

    def test_the_into_directories_are_the_ones_toolchain_accepts(self):
        # The exact --into words of the workflow, expanded the way the shell does, through toolchain.py's own validation: absolute,
        # ending in installs/node/<the pinned version>, absent, with no link on the way. `$RUNNER_TEMP/node` (the link that the
        # containers mount) is refused, which is why the install directory is not named node.
        import tempfile
        from tools.dashboard import toolchain
        base_dir = re.search(r'base_tool_dir="([^"]+)"', DASHBOARD).group(1)
        lines = [l.strip() for _j, _i, _n, script in run_scripts(DASHBOARD) for l in script.split('\n') if 'provision node' in l]
        self.assertEqual(len(lines), 2)
        with tempfile.TemporaryDirectory() as runner:
            seen = []
            for line in lines:
                raw = re.search(r'--into "([^"]+)"', line).group(1)
                if raw == '$base_tool_dir':
                    raw = base_dir
                path = raw.replace('$RUNNER_TEMP', runner).replace('$node_want', toolchain.NODE_VERSION).replace('$base_node_want', toolchain.NODE_VERSION)
                self.assertNotIn('$', path)
                self.assertEqual(toolchain.check_into(pathlib.Path(path), False), pathlib.Path(path).parents[1])
                seen.append(path)
            self.assertEqual(len(set(seen)), 2)
            with self.assertRaises(toolchain.CheckError):
                toolchain.check_into(pathlib.Path(runner) / 'node', False)
            with self.assertRaises(toolchain.CheckError):
                toolchain.check_into(pathlib.Path(runner) / 'node' / 'installs' / 'node' / '0.0.0', False)

    def test_the_node_trees_are_mounted_read_only_everywhere(self):
        lines = docker_run_lines(DASHBOARD)
        mounts = [m for l in lines for m in re.findall(r'-v "([^"]+)"', l) if '/opt/node' in m]
        self.assertGreaterEqual(len(mounts), 9)
        for mount in mounts:
            self.assertTrue(mount.endswith(':/opt/node:ro'), mount)

    def test_only_the_four_scratch_directories_are_ever_mounted_writable(self):
        writable = set()
        for line in docker_run_lines(DASHBOARD):
            for mount in re.findall(r'-v "([^"]+)"', line):
                if not mount.endswith(':ro'):
                    writable.add(mount.split(':')[0].rsplit('/', 1)[-1])
        self.assertEqual(writable, {'app', 'inst', 'rcheck', 'record'})

    def test_no_pull_request_text_reaches_a_script(self):
        doc = gate.parse_yaml(TRUSTED)
        for step in doc['jobs']['required']['steps']:
            self.assertNotIn('${{', str(step.get('run', '')))
        env = doc['jobs']['required']['env']
        expressions = {name: value for name, value in env.items() if '${{' in value}
        self.assertEqual(expressions, {'MAIN_SHA': '${{ github.sha }}', 'PR_HEAD_SHA': '${{ github.event.pull_request.head.sha }}',
                                       'PR_NUMBER': '${{ github.event.pull_request.number }}'})
        for text in ('title', 'body', 'head.ref', 'head.label', 'head_ref', 'user.login', 'commits'):
            self.assertNotIn('github.event.pull_request.' + text, TRUSTED)
        self.assertNotIn('github.head_ref', TRUSTED)
        self.assertEqual(gate.parse_yaml(TRUSTED)['permissions'], {})
        self.assertEqual(doc['jobs']['required']['permissions'], {'contents': 'read'})
        # round 4: no token exists anywhere in the file (the job reads nothing from api.github.com: workflow-pin runs with --no-tag-lookup)
        self.assertEqual(TRUSTED.count('github.token'), 0)
        self.assertEqual(TRUSTED.count('GH_TOKEN'), 0)
        self.assertEqual(TRUSTED.count('GITHUB_TOKEN'), 0)
        for step in doc['jobs']['required']['steps']:
            self.assertNotIn('env', step)
        self.assertIn('--no-tag-lookup', TRUSTED)
        self.assertEqual(TRUSTED.count('--no-tag-lookup'), 2)       # the judge line, and the header comment that says why
        self.assertEqual(TRUSTED.count('${{'), 5)


class Removals(unittest.TestCase):
    """Remove one behaviour at a time from the workflow and regenerate the template from the damaged file, the way a pull request
    that edits both does. The template check passes (it is the same file), so only the behaviour checks above can stop it."""

    def survives_the_template(self, text):
        masked, _ = gate.mask_workflow(text)
        rep = gate.Report()
        gate.check_workflow_pin(gate.MemTree({gate.WORKFLOW_PATH: text}), rep, masked, skip_tags=True)
        return 'WF-TEMPLATE' not in rep.ids()

    def test_each_dashboard_behaviour_is_missed_when_it_is_removed(self):
        for label, damage in DASHBOARD_DAMAGE.items():
            damaged = damage(DASHBOARD)
            self.assertNotEqual(damaged, DASHBOARD, label)
            self.assertTrue(self.survives_the_template(damaged), 'the template equality does not see: ' + label)
            self.assertTrue(dashboard_semantic_problems(damaged), 'no behaviour check turns red when: ' + label)
            self.assertTrue(exact_problems(damaged, PINNED_DASHBOARD), 'the exact pin does not turn red when: ' + label)

    def test_each_trusted_behaviour_is_missed_when_it_is_removed(self):
        for label, damage in TRUSTED_DAMAGE.items():
            damaged = damage(TRUSTED)
            self.assertNotEqual(damaged, TRUSTED, label)
            self.assertTrue(trusted_semantic_problems(damaged), 'no behaviour check turns red when: ' + label)
            self.assertTrue(trusted_problems(damaged), 'the trusted checks do not turn red when: ' + label)

    def test_each_one_line_mutant_of_the_review_is_caught_by_the_exact_pin(self):
        """The twenty mutants of the review (D1 to D20) and the round 4 additions. The template does not see them (it is
        regenerated from the mutated file); gate.py's text rules see two of the first twenty; the exact pin of every step sees all."""
        self.assertGreaterEqual(len(DASHBOARD_MUTANTS), 25)
        for label, mutant in DASHBOARD_MUTANTS.items():
            mutated = mutant(DASHBOARD)
            self.assertNotEqual(mutated, DASHBOARD, label)
            self.assertTrue(self.survives_the_template(mutated), 'the template equality does not see: ' + label)
            self.assertTrue(exact_problems(mutated, PINNED_DASHBOARD), 'the exact pin does not turn red on: ' + label)
            self.assertTrue(dashboard_problems(mutated), 'no check turns red on: ' + label)

    def test_each_trusted_mutant_of_the_review_is_caught(self):
        """T1 to T4 of the review, and four more. The structural checks see all but the timeout (which the old limit allowed); the
        exact pin sees every one."""
        only_the_pin_sees = {'T6 timeout raised to 30 (inside the old limit)'}
        for label, mutant in TRUSTED_MUTANTS.items():
            mutated = mutant(TRUSTED)
            self.assertNotEqual(mutated, TRUSTED, label)
            self.assertTrue(exact_problems(mutated, PINNED_TRUSTED), 'the exact pin does not turn red on: ' + label)
            self.assertEqual(bool(trusted_semantic_problems(mutated)), label not in only_the_pin_sees, label)
            self.assertTrue(trusted_problems(mutated), 'no check turns red on: ' + label)

    def test_every_damage_names_a_different_problem_than_the_undamaged_file_has(self):
        self.assertEqual(dashboard_problems(DASHBOARD), [])
        self.assertEqual(trusted_problems(TRUSTED), [])
        self.assertGreaterEqual(len(DASHBOARD_DAMAGE), 30)
        self.assertGreaterEqual(len(TRUSTED_DAMAGE), 19)


class Trusted(unittest.TestCase):
    def test_the_option_d_shape_rules_pass(self):
        self.assertEqual(judge_trusted().lines(), [])

    def test_it_is_the_one_pull_request_target_workflow(self):
        doc = gate.parse_yaml(TRUSTED)
        self.assertEqual(list(doc['on']), ['pull_request_target'])
        self.assertNotIn('pull_request_target:', DASHBOARD)

    def test_it_never_uses_pull_request_content(self):
        for text in ('workflow_call', 'environment', 'secrets.', 'actions/cache', 'upload-artifact', 'allow-unsafe-pr-checkout'):
            self.assertNotIn(text, TRUSTED)
        self.assertNotIn('${{', '\n'.join(s for _, _, _, s in run_scripts(TRUSTED)))
        self.assertNotRegex(TRUSTED, r'github\.event\.pull_request\.(title|body|head\.ref|head\.label)')
        doc = gate.parse_yaml(TRUSTED)
        steps = doc['jobs']['required']['steps']
        self.assertEqual([s['uses'] for s in steps if 'uses' in s], [CHECKOUT.group(1)])
        checkout = next(s for s in steps if 'uses' in s)
        self.assertEqual(checkout['with'], {'ref': '${{ github.sha }}', 'persist-credentials': False, 'fetch-depth': 0})

    def test_it_judges_main_as_it_is_and_never_the_base_of_the_payload(self):
        self.assertNotIn('pull_request.base.sha', TRUSTED)
        self.assertNotIn('BASE_SHA', TRUSTED)
        self.assertNotIn('--is-ancestor', TRUSTED)       # "up to date" is deferred: the job judges a test merge instead

    def test_it_uses_the_same_checkout_pin_as_pr_yml(self):
        self.assertEqual(re.findall(r'uses: (actions/checkout@[0-9a-f]{40}) # (v[0-9.]+)', TRUSTED), [CHECKOUT.groups()])

    def test_the_seven_judges_read_the_merge_by_revision(self):
        lines = [l.strip() for l in TRUSTED.split('\n') if 'tools/dashboard/gate.py' in l and not l.lstrip().startswith('#')]
        self.assertEqual(len(lines), 7)
        for line in lines:
            self.assertIn('--rev "$MERGE_SHA"', line)
            self.assertNotIn('--dir', line)
            self.assertNotIn('--repo', line)
        for name in ('svelte-docs', 'plan', 'lock-review'):
            line = next(l for l in lines if ' %s ' % name in l)
            self.assertIn('--base-rev "$MAIN_SHA"', line)

    def test_the_merge_is_built_as_objects_and_the_head_fetch_is_checked(self):
        run = [l.strip() for l in str(gate.parse_yaml(TRUSTED)['jobs']['required']['steps'][1]['run']).split('\n') if l.strip()]
        self.assertEqual(run[:6], list(TRUSTED_RUN_LINES[:6]))
        self.assertEqual([l for l in run if l.startswith('git ')], ['git fetch --no-tags --no-recurse-submodules origin "pull/$PR_NUMBER/head"'])

    def test_every_script_is_valid_bash(self):
        for job_id, index, name, script in run_scripts(TRUSTED):
            result = box.run_program(['/usr/bin/bash', '-n', '-c', script], capture_output=True, text=True)       # parse only
            self.assertEqual(result.returncode, 0, result.stderr)


class Mutations(unittest.TestCase):
    """The committed workflows, damaged one way at a time: gate.py must name the damage."""

    def ids(self, text):
        rep = gate.Report()
        masked, _ = gate.mask_workflow(text)
        gate.check_workflow_pin(gate.MemTree({gate.WORKFLOW_PATH: text}), rep, masked, skip_tags=True)
        return set(rep.ids())

    def test_each_damage_is_named(self):
        lint = 'npm run lint'
        flags = '--network=none --cap-drop=all --security-opt no-new-privileges --read-only'
        cases = (
            ('WF-TRIGGER', DASHBOARD.replace('types: [opened, synchronize, reopened, edited]', 'types: [opened]', 1)),
            ('WF-CHECKOUT', DASHBOARD.replace('persist-credentials: false', 'persist-credentials: true', 1)),
            ('WF-TIMEOUT', DASHBOARD.replace('timeout-minutes: 25', 'timeout-minutes: 30', 1)),
            ('WF-DOCKER-FLAGS', DASHBOARD.replace('--cap-drop=all', '--cap-add=all', 1)),
            ('WF-DOCKER-FLAGS', DASHBOARD.replace(flags, '--cap-drop=all --security-opt no-new-privileges --read-only', 1)),
            ('WF-BOOTSTRAP', DASHBOARD.replace(gate.BOOTSTRAP_GUARD_LINE + '\n', 'true\n', 1)),
            ('WF-USES', DASHBOARD.replace(gate.CHECKOUT_PIN[1], '0' * 40, 1)),
            ('WF-ORDER', DASHBOARD.replace(gate.CLEANUP_LINE, '/usr/bin/docker rm -f $(docker ps -aq --filter label=dashboard-run=$GITHUB_RUN_ID)', 1)),
            ('WF-DOCKER-FLAGS', DASHBOARD.replace('-v "$RUNNER_TEMP/app:/app" -w /app', '-v "$GITHUB_WORKSPACE/head:/app" -w /app', 1)),
            ('WF-NEEDS', DASHBOARD.replace('needs: [gate, checks]', 'needs: [gate, checks, toolchain-changed]', 1)),
            ('WF-JUDGE-ORDER', DASHBOARD.replace('      - name: Judge exact-pins from base\n', '      - name: Early head code\n        run: /usr/bin/python3 -I -B head/tools/dashboard/toolchain.py validate\n      - name: Judge exact-pins from base\n', 1)),
            ('WF-ORDER', DASHBOARD.replace('      - name: Remove the containers of this run\n', '      - name: Host step after the containers\n        run: printf done\n      - name: Remove the containers of this run\n', 1)),
            ('WF-WORKSPACES', DASHBOARD.replace('npm ci --workspaces=false', 'npm ci', 1)),
            ('WF-FORBIDDEN', DASHBOARD.replace('timeout-minutes: 5\n', 'timeout-minutes: 5\n    continue-on-error: true\n', 1)),
            ('WF-JOBS', DASHBOARD.replace('  policy-changed:\n', '  policy-changed-x:\n', 1)),
            ('WF-FORBIDDEN', DASHBOARD.replace('--offline --ci --today "$today" --policy', '--offline --ci --today "$today" \\\n            --policy', 1)),
            ('WF-DOCKER-FLAGS', DASHBOARD.replace('-v "$RUNNER_TEMP/pins:/pins:ro" -e PATH', '-v "$RUNNER_TEMP/pins:/pins" -e PATH', 1)),
            ('WF-DOCKER-FLAGS', DASHBOARD.replace('/opt/node/bin/node /pins/check-versions.js', "/opt/node/bin/node -e 'process.exit(0)'", 1)),
            ('WF-DOCKER-FLAGS', DASHBOARD.replace('npm_config_ignore_scripts=true', 'npm_config_ignore_scripts=false', 1)),
        )
        self.assertIn(lint, DASHBOARD)
        for rule_id, text in cases:
            self.assertNotEqual(text, DASHBOARD, rule_id)
            self.assertIn(rule_id, self.ids(text), rule_id)

    def test_the_trusted_workflow_damaged(self):
        for needle, repl, rule_id in (
                ('pull_request_target:', 'pull_request:', 'WT-TRIGGER'),
                ('          git fetch --no-tags --no-recurse-submodules origin "pull/$PR_NUMBER/head"\n', '          git checkout "$PR_HEAD_SHA"\n', 'WT-RUN'),
                ('svelte-docs --base-rev "$MAIN_SHA" --rev "$MERGE_SHA"', 'svelte-docs --dir .', 'WT-JUDGE'),
                ('persist-credentials: false', 'persist-credentials: true', 'WT-CHECKOUT'),
                ('          ref: ${{ github.sha }}\n', '          ref: ${{ github.event.pull_request.base.sha }}\n', 'WT-CHECKOUT'),
                ('          fetch-depth: 0\n', '', 'WT-CHECKOUT'),
                ('cancel-in-progress: false', 'cancel-in-progress: true', 'WT-CONCURRENCY'),
                ('        run: |\n', '        env:\n          GH_TOKEN: ${{ github.token }}\n        run: |\n', 'WT-FORBIDDEN'),
                ("      GIT_CONFIG_NOSYSTEM: '1'\n", "      GIT_CONFIG_NOSYSTEM: '1'\n      GITHUB_TOKEN: ${{ github.token }}\n", 'WT-FORBIDDEN'),
                ("      GIT_ATTR_NOSYSTEM: '1'\n", '', 'WT-GIT'),
                ('workflow-pin --rev "$MERGE_SHA" --no-tag-lookup\n', 'workflow-pin --rev "$MERGE_SHA"\n', 'WT-JUDGE'),
                ('workflow-pin --rev "$MERGE_SHA" --no-tag-lookup\n', 'workflow-pin --rev "$MERGE_SHA" --no-tag-lookup=1\n', 'WT-JUDGE'),
                ('# so that one is advisory.', '# so that one is advisory ${{ github.sha }}.', 'WT-EXPRESSION'),
                ('# so that one is advisory.', '# so that one is advisory\xa0.', 'WT-CHARS'),
                ('          test "$(git rev-parse FETCH_HEAD)" = "$PR_HEAD_SHA"\n', '', 'WT-GIT'),
                ('      GIT_NO_REPLACE_OBJECTS: \'1\'\n', '', 'WT-GIT'),
                ('          /usr/bin/python3 -I -B tools/dashboard/gate.py lock-review --base-rev "$MAIN_SHA" --rev "$MERGE_SHA"\n', '', 'WT-JUDGE')):
            text = TRUSTED.replace(needle, repl, 1)
            self.assertNotEqual(text, TRUSTED)
            rep = gate.Report()
            gate.check_trusted_workflow(gate.MemTree({gate.TRUSTED_PATH: text}), rep)
            self.assertIn(rule_id, rep.ids(), rule_id)


def extra_files_script():
    """The text the host step writes to $RUNNER_TEMP/pins/extra-files.sh (the heredoc of dashboard.yml, dedented)."""
    match = re.search(r"<<'SH'\n(.*?)\n          SH\n", DASHBOARD, re.S)
    assert match, 'the extra-files heredoc is missing'
    return '\n'.join(line[10:] if line.startswith(' ' * 10) else line for line in match.group(1).split('\n')) + '\n'


# The shell scripts this file runs (each pinned by its sha256 in box.SHELL_PINS: a shell runs nothing else but `-n -c TEXT`, which only parses).
# The host steps of the workflow, as written there:
HOST_STEP = ('cd "$0" && find . -mindepth 1 | LC_ALL=C sort > "$1/entries" && '
             'find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > "$2"')
# A fake `gh` (chosen by $GH_CASE) in front of the README's chain:
CHAIN_PREFIX = '''gh() {
case "$GH_CASE" in
ok) if [ "$1" = pr ]; then echo abc; else printf "%s" "$FILES"; fi;;
failing) if [ "$1" = pr ]; then echo abc; else return 1; fi;;
moving) if [ "$1" = pr ]; then if [ -f seen ]; then echo def; else touch seen; echo abc; fi; else printf "%s" "$FILES"; fi;;
esac
}
'''


class ExtraFiles(unittest.TestCase):
    """The script of the hygiene container, run with /usr/bin/sh over a scratch tree (our own code, not package code)."""

    def setUp(self):
        import os
        import tempfile
        self.scratch = tempfile.TemporaryDirectory()
        base = pathlib.Path(self.scratch.name)
        self.app, self.pins, self.tmp = base / 'app', base / 'pins', base / 'tmp'
        for directory in (self.app / 'src', self.app / 'node_modules' / '.bin', self.app / 'node_modules' / 'a', self.pins, self.tmp):
            directory.mkdir(parents=True)
        (self.app / 'package.json').write_text('{}')
        (self.app / '.npmrc').write_text('x')
        (self.app / 'src' / 'a.txt').write_text('x')
        (self.app / 'node_modules' / 'a' / 'i.js').write_text('1')
        os.symlink('../a/i.js', self.app / 'node_modules' / '.bin' / 'a')
        self.script = base / 'extra-files.sh'
        self.script.write_text(extra_files_script())
        # the two host commands of the workflow, as written there
        box.run_program(
            ['/usr/bin/bash', '-c', HOST_STEP,
             str(self.app), str(self.pins), str(base / 'manifest')],
            check=True)

    def tearDown(self):
        self.scratch.cleanup()

    def run_script(self):
        env = {'PATH': '/usr/bin:/bin', 'EXTRA_FILES_APP': str(self.app), 'EXTRA_FILES_PINS': str(self.pins),
               'EXTRA_FILES_MANIFEST': str(pathlib.Path(self.scratch.name) / 'manifest'), 'EXTRA_FILES_TMP': str(self.tmp)}
        return box.run_program(['/usr/bin/sh', '-c', self.script.read_text(), str(self.script)], env=env, capture_output=True, text=True)

    def test_the_unchanged_copy_passes_and_outputs_of_the_steps_are_left_out(self):
        self.assertEqual(self.run_script().returncode, 0)
        (self.app / '.svelte-kit').mkdir()
        (self.app / '.svelte-kit' / 'x').write_text('1')
        (self.app / 'node_modules' / '.vite').mkdir()
        (self.app / 'node_modules' / '.vite' / 'y').write_text('1')
        self.assertEqual(self.run_script().returncode, 0)

    def test_a_planted_file_fails(self):
        (self.app / 'src' / 'new.txt').write_text('1')
        result = self.run_script()
        self.assertEqual(result.returncode, 1)
        self.assertIn('./src/new.txt', result.stdout)

    def test_a_planted_empty_directory_fails(self):
        (self.app / 'src' / 'emptydir').mkdir()
        result = self.run_script()
        self.assertEqual(result.returncode, 1)
        self.assertIn('./src/emptydir', result.stdout)

    def test_a_planted_symlink_and_dot_file_fail(self):
        import os
        os.symlink('x', self.app / 'ln')
        self.assertEqual(self.run_script().returncode, 1)
        os.unlink(self.app / 'ln')
        (self.app / '.hidden').write_text('1')
        self.assertEqual(self.run_script().returncode, 1)

    def test_a_path_with_a_newline_fails(self):
        (self.app / 'src' / 'n\nl').write_text('1')
        self.assertEqual(self.run_script().returncode, 1)

    def test_a_missing_list_or_manifest_fails_closed(self):
        (self.pins / 'entries').unlink()
        self.assertNotEqual(self.run_script().returncode, 0)

    def test_a_manifest_path_that_is_not_an_entry_fails(self):
        manifest = pathlib.Path(self.scratch.name) / 'manifest'
        manifest.write_text(manifest.read_text() + '0' * 64 + '  ./ghost\n')
        self.assertEqual(self.run_script().returncode, 1)

    def test_the_workflow_runs_it_after_the_package_steps_with_the_three_read_only_mounts(self):
        doc = gate.parse_yaml(DASHBOARD)
        names = [s.get('name', '') for s in doc['jobs']['checks']['steps']]
        check = names.index('Check that the copy holds no path outside the list')
        self.assertGreater(check, names.index('Package code server tests with no network'))
        self.assertLess(check, names.index('Remove the containers of this run'))
        self.assertLess(names.index('Write the extra-files check and the list of paths of the copy'), names.index('Check Node and npm inside the image'))
        line = doc['jobs']['checks']['steps'][check]['run']
        for mount in ('"$RUNNER_TEMP/app:/app:ro"', '"$RUNNER_TEMP/manifest:/manifest:ro"', '"$RUNNER_TEMP/pins:/pins:ro"'):
            self.assertIn(mount, line)
        self.assertTrue(line.strip().endswith('dashboard-userspace:ci /bin/sh /pins/extra-files.sh'))
        self.assertNotIn('docker', extra_files_script())


def split_top(text, separator):
    """Split on a separator that is not inside parentheses."""
    parts, depth, current = [], 0, ''
    index = 0
    while index < len(text):
        char = text[index]
        if char == '(':
            depth += 1
        elif char == ')':
            depth -= 1
        if depth == 0 and text.startswith(separator, index):
            parts.append(current)
            current = ''
            index += len(separator)
            continue
        current += char
        index += 1
    parts.append(current)
    return [part.strip() for part in parts]


def jq_values(expression, value):
    """The outputs of the small jq subset the README's filter uses: `|`, `,`, `.[]`, `.name`, `(.name // empty)`. Anything else raises,
    so a README that changes its filter has to change this evaluator (and the tests that use it) with it."""
    stream = [value]
    for stage in split_top(expression, '|'):
        out = []
        for item in stream:
            for alternative in split_top(stage, ','):
                if alternative == '.[]':
                    out.extend(item)
                elif re.fullmatch(r'\.[A-Za-z_]+', alternative):
                    out.append(item.get(alternative[1:]))
                else:
                    match = re.fullmatch(r'\(\s*\.([A-Za-z_]+) // empty\s*\)', alternative)
                    if not match:
                        raise AssertionError('the test cannot evaluate this jq term: ' + alternative)
                    if item.get(match.group(1)) not in (None, False):
                        out.append(item[match.group(1)])
        stream = out
    return stream


def paginated_files(expression, pages):
    """What `gh api --paginate --jq EXPRESSION` prints for these pages (the filter runs on each page, strings are printed raw)."""
    return ''.join('%s\n' % v for page in pages for v in jq_values(expression, page))


class Readme(unittest.TestCase):
    def command(self):
        block = README.split('## Merge checklist', 1)[1].split('```')[1]
        return block

    def pattern(self):
        return re.search(r"grep -E '([^']+)'", self.command()).group(1)

    def matches(self, path):
        if not os.path.exists('/usr/bin/grep'):
            self.skipTest('grep is needed')
        return box.run_program(['/usr/bin/grep', '-E', self.pattern()], input=path + '\n', capture_output=True, text=True).returncode == 0

    def test_the_precondition_1_pattern_hits_the_four_protected_places(self):
        for path in ('.github/x', '.github/workflows/dashboard.yml', 'tools/dashboard/x', 'tools/ci/x', '.sonarcloud.properties'):
            self.assertTrue(self.matches(path), path)

    def test_the_precondition_1_pattern_misses_the_application_and_the_docs(self):
        for path in ('apps/dashboard/x', 'docs/x', 'docs/prds/prd_m.md', 'x/.sonarcloud.properties.md', 'src/tools/dashboard/x'):
            self.assertFalse(self.matches(path), path)

    def test_the_command_is_the_reviewed_chain(self):
        command = self.command()
        for part in ('gh pr view $n --json headRefOid --jq .headRefOid', '(.previous_filename // empty)', 'test -s files.txt',
                     '-lt 3000', '! grep -E', 'rc=$?', 'same=$([ "$sha1" = "$sha2" ]'):
            self.assertIn(part, command)

    def run_chain(self, case, files):
        """The chain of the README with a fake gh (a shell function chosen by $GH_CASE, so no file is executed). Returns the printed line."""
        import tempfile
        with tempfile.TemporaryDirectory() as scratch:
            env = {'PATH': '/usr/bin:/bin', 'FILES': files, 'GH_CASE': case}
            result = box.run_program(['/usr/bin/bash', '-c', self.chain_script()], cwd=scratch, env=env, capture_output=True, text=True)
            return result.stdout.strip().split('\n')[-1]

    def chain_script(self):
        command = self.command().replace('<pr number>', '7').replace('<owner>/<repo>', 'o/r')
        return CHAIN_PREFIX + command

    def test_the_chain_with_a_fake_gh(self):
        ok = 'ok'
        self.assertTrue(self.run_chain(ok, 'apps/dashboard/a\ndocs/b\n').startswith('exit=0 files=2 head=abc same=yes'))
        self.assertTrue(self.run_chain(ok, 'apps/dashboard/a\n.github/workflows/x.yml\n').startswith('exit=1'))
        self.assertTrue(self.run_chain(ok, 'apps/dashboard/a\ntools/dashboard/x\n').startswith('exit=1'))
        self.assertTrue(self.run_chain(ok, '').startswith('exit=1'))
        failing = 'failing'
        self.assertTrue(self.run_chain(failing, 'apps/dashboard/a\n').startswith('exit=1'))
        many = ''.join('apps/dashboard/f%d\n' % i for i in range(3000))
        self.assertTrue(self.run_chain(ok, many).startswith('exit=1'))

    def jq_filter(self):
        return re.search(r"--jq '([^']+)'", self.command()).group(1)

    def test_the_filter_lists_both_names_of_a_rename_page_by_page(self):
        # the README's own filter, evaluated by a small interpreter of exactly that syntax, over two pages of the files API
        pages = [[{'filename': 'apps/dashboard/a.txt', 'status': 'added'},
                  {'filename': 'apps/dashboard/moved.txt', 'previous_filename': 'tools/dashboard/old.py', 'status': 'renamed'}],
                 [{'filename': 'docs/b.md', 'status': 'modified'}]]
        files = paginated_files(self.jq_filter(), pages)
        self.assertEqual(files.split(), ['apps/dashboard/a.txt', 'apps/dashboard/moved.txt', 'tools/dashboard/old.py', 'docs/b.md'])
        # the whole chain, with that output behind the fake gh: the protected old name of the rename makes it fail
        self.assertTrue(self.run_chain('ok', files).startswith('exit=1'))
        self.assertTrue(self.run_chain('ok', paginated_files(self.jq_filter(), [pages[0][:1], pages[1]])).startswith('exit=0'))
        # a filter without previous_filename would pass the rename (what the string check alone could not show)
        blind = paginated_files('.[] | .filename', pages)
        self.assertNotIn('tools/dashboard/old.py', blind.split())
        self.assertTrue(self.run_chain('ok', blind).startswith('exit=0'))
        self.assertEqual(jq_values('.[] | .filename, (.previous_filename // empty)', [{'filename': 'x', 'previous_filename': None}]), ['x'])
        with self.assertRaises(AssertionError):
            jq_values('.[] | select(.x)', [{}])

    def test_the_merge_is_pinned_to_the_checked_head_and_names_its_method(self):
        self.assertIn('gh pr merge $n --merge --match-head-commit $sha1', README)
        self.assertNotIn('gh pr merge $n --match-head-commit', README)
        self.assertIn('Never `--rebase`', README)

    def test_the_same_yes_residual_is_stated_where_the_paste_is_asked_for(self):
        checklist = README.split('## Merge checklist', 1)[1].split('Other items for the merger', 1)[0]
        self.assertNotIn('a push between the two reads prints `same=NO`', checklist)
        self.assertIn('a head that moves away and comes back to `$sha1`', checklist)
        self.assertIn('still prints `same=yes`', checklist)
        self.assertIn('pins what is merged, not what was listed', checklist)
        self.assertIn('"Files changed" tab', checklist)
        self.assertIn('run the command twice and require', checklist)

    def test_the_allowed_merge_methods_and_the_rebase_rule_are_operator_items(self):
        items = README.split('### Operator items', 1)[1].split('`dashboard.yml` runs on every pull request', 1)[0]
        flat = ' '.join(items.split())
        self.assertIn('Allowed merge methods (ruleset `27794764`', flat)
        self.assertIn('The repository settings allow merge commits only.', flat)
        self.assertIn("Optional backstop: set the ruleset's `allowed_merge_methods` to merge only", flat)
        self.assertIn('Rebase merges must stay off.', flat)
        self.assertNotIn('still lists', flat)
        self.assertNotIn('the landed tree is', flat)
        checklist = README.split('## Merge checklist', 1)[1].split('## The workflows', 1)[0]
        self.assertIn('a rebase merge is never used', checklist)
        self.assertIn('which neither the', checklist)

    def test_the_readme_says_what_token_the_trusted_job_has_and_who_uses_it(self):
        """Round 5: the job has no secret and gets a read-only token that only actions/checkout uses; no run step receives it."""
        self.assertNotIn('read-only job token', README)
        self.assertIn('`--no-tag-lookup`', README)
        self.assertNotIn('holds no token', README)
        self.assertNotIn('carries none either', README)
        self.assertIn('the job has no secret; GitHub gives it a read-only token (`contents: read`) that `actions/checkout` uses to fetch `main`', README)
        self.assertIn('no run step receives it or has an `env`', README)
        self.assertIn('gate.py makes no api.github.com request', README)
        self.assertIn('no run step of the trusted job receives one either', README)
        self.assertNotIn('GH_TOKEN', README)

    def test_the_trusted_file_header_says_the_same_about_the_token(self):
        header = TRUSTED.split('\non:\n', 1)[0]
        self.assertNotIn('holds no token', header)
        self.assertIn('No secret exists here. GitHub gives the job a read-only token', header)
        self.assertIn('only actions/checkout uses it', header)
        self.assertIn('no run step receives it', header)
        self.assertIn('gate.py makes no api.github.com request here', header)
        template = (ROOT / 'tools' / 'dashboard' / 'dashboard-trusted.yml.template').read_text().split('\non:\n', 1)[0]
        self.assertEqual(template, header)

    def test_the_merger_reads_the_newest_trusted_run_and_treats_a_cancelled_or_queued_one_as_red(self):
        """The README keeps the merger's steps for the newest trusted run and none of the explanation of how it could be cancelled, held or replaced
        (that text is in the operator's private notes)."""
        items = README.split('### Operator items', 1)[1].split('`dashboard.yml` runs on every pull request', 1)[0]
        flat = ' '.join(items.split())
        self.assertIn('**Read the newest trusted run before merging.**', flat)
        self.assertIn('Open the newest `oc-sandbox dashboard-trusted / required` run in the Actions tab and read its result and the commit named in its '
                      'checkout step.', flat)
        self.assertIn('A cancelled, queued or still running run is red: find out why before merging.', flat)
        self.assertIn('If `main` has moved since that commit, push again or close and reopen the pull request.', flat)
        self.assertNotIn('cancel-in-progress: true', README)

    def test_the_readme_describes_no_way_to_get_round_the_merge_protection(self):
        """A public list of open weaknesses in the merge protection is not committed. These phrases described how the
        required check could be satisfied by name, cancelled or held through a shared group, or replaced by a re-run; none may come back."""
        flat = ' '.join(README.lower().split())
        for phrase in ('spoof', 'concurrency group', 'cancel or hold', 'can satisfy', 'matched by name', 'matched by its name', 'same name as a required',
                       'becomes the newest', 'replace a fresh', 'never appears', 'no file here closes', 'any app with write access', 'one principal with write access',
                       'still lists merge, squash and rebase', 'ruleset still lists', 'stays open'):
            self.assertNotIn(phrase, flat, phrase)

    def provenance_block(self):
        """The fenced provenance command of the merge checklist: the one block that starts with the `bash <<'EOF'` wrapper (text with its final newline)."""
        section = README.split('## Merge checklist', 1)[1].split('## The workflows', 1)[0]
        blocks = [block[1:] for block in section.split('```')[1::2] if block.startswith("\nbash <<'EOF'\n")]
        self.assertEqual(len(blocks), 1)
        return blocks[0]

    PROVENANCE_ITEM = (
        '- **Provenance of the green trusted check.** `dashboard-trusted.yml` runs on `pull_request_target`, so its run belongs to the base branch, not to the '
        'head of the pull request: GitHub gives such a run the last commit of the base branch as its `GITHUB_SHA` and `head_sha` (see the `pull_request_target` '
        'entry of GitHub\'s "Events that trigger workflows", '
        'https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#pull_request_target). Run the command below beside '
        'the precondition-1 command and paste its output; it checks three things apart, and the last line must start with `PASS` and show `moved=no`: (1) the '
        'check run is the trusted workflow\'s, on the base commit, and that commit is the current tip of `main` (a run on an older tip is red, and the merger '
        'starts a new run); (2) the run is this pull request\'s: it is chosen by the head its job judged, not by the run\'s `pull_requests` list, which GitHub '
        'fills by matching a head or branch and which a run against the base branch probably does not fill; the job prints one line, `judged pr_head=<40 hex> '
        'base=<40 hex>`, right after it tests its fetch against the head of the event (`test "$(git rev-parse FETCH_HEAD)" = "$PR_HEAD_SHA"`), and the command '
        'reads that line from the log lines of that step only, matched by the step name, so that a line of another step cannot stand in for it; a run that '
        'judged another head is another pull request\'s, or an older head\'s, and is ignored; (3) the newest run chosen that way judged the current head of the '
        'pull request (`judged=` equals `pr_head=`) and merged it into the tip of `main`. Anything else, or no output, is red. Of the runs that judged the '
        'current head, the newest decides: if it was cancelled, failed, queued or running, the command is red. A run that stopped before its judged line judged '
        'nothing and is not counted, so an older run that judged the same head on the current tip then decides. Also red: a check run that no Actions job '
        'stands behind, a same-named commit status, a run of another workflow or event, no run that judged the current head, a run on another base commit than '
        'the tip of `main`, or a judged base that is not the tip. The command trusts everyone with write access to the repository (see the "required workflow" '
        'item): it does not hold against such a principal. Untested until the Gate 2 probes.')
    PROVENANCE_BLOCK_SHA256 = 'd154df5b726d17d8c7dc1871d95f8781b8e878becc85cb163b149ddc65ba5122'
    FORK_ITEM = (
        '- **Fork pull request workflows: "Require approval for all outside collaborators".** The operator sets it in Settings > Actions > General > '
        '"Fork pull request workflows from outside collaborators". With it set, a workflow run from a fork waits for a maintainer\'s approval before it '
        'runs (read the workflow diff before approving). Residual: a branch in the same repository needs no approval, and that case falls under the '
        'accepted write-access residual (see the "required workflow" item above).')

    def test_the_provenance_command_is_the_one_the_harness_passed_and_has_no_exclamation_mark(self):
        """Round 9: the README holds the provenance command byte for byte as the scratch harness passed it. The harness is not in the repository; it
        is kept with the review record. It ran the block below (wrapper included, as `bash -c` over the whole block, with a stub `gh` that refuses
        any call whose stdin is not /dev/null) over 69 scenarios, each with its expected verdict, and over 35 mutants of the block that each turn at
        least one scenario wrong. The sha256 of the block is pinned here, so any edit of the command needs a new run and a new pin. This test starts
        no process.

        The command has no `!` at all: zsh expands history when a block is pasted, and `($8 ~ /re/) == 0` style tests and `-eq 0` take the place of `!~`,
        `!=` and `test !`. No API string reaches `awk` as such: the path, the event, the head, the job's status and conclusion, the app and the pull
        request are decided in jq and come out as `yes` or `no`; every other field is a number that a whole-line pattern has checked; each response
        is exactly one line; the two SHAs are 40 hex digits before they are used."""
        block = self.provenance_block()
        self.assertTrue(block.startswith("bash <<'EOF'\n"))
        self.assertTrue(block.endswith('\nEOF\n'))
        body = block[len("bash <<'EOF'\n"):-len('EOF\n')]
        self.assertEqual(hashlib.sha256(body.encode()).hexdigest(), '5b2a7a45ebf440acc6c56c12cf1797b8ef89adac3025f6f1eb0d115570445391')
        self.assertEqual(hashlib.sha256(block.encode()).hexdigest(), self.PROVENANCE_BLOCK_SHA256)
        # the placeholders stay placeholders; nothing real is named
        self.assertIn('n=<pr number>; r=<owner>/<repo>\n', body)
        self.assertEqual(body.count('<owner>'), 1)
        self.assertNotIn('\r', block)
        self.assertNotIn('!', block)
        # the properties the fixes rest on (the hash pins the whole text; these name what each line is for)
        self.assertIn('NF == 12', block)
        self.assertIn('awk \'$10 == "match=yes"\' sorted.txt > ours.txt\n', block)
        self.assertIn('commits/$main_sha/check-runs?filter=all&per_page=100', block)
        self.assertNotIn('commits/$sha1/check-runs', block)
        self.assertIn('commits/$sha1/statuses?per_page=100', block)
        self.assertIn('awk -F\'\\t\' \'$2 == "Test-merge the head into main as objects and judge the merge"\' log.txt > step.txt\nline=$(grep -m 1 -o \'judged pr_head=[0-9a-f]\\{40\\} base=[0-9a-f]\\{40\\}$\' step.txt)\n', block)
        self.assertIn('test "$judged" = "$sha1"\ntest "$judged_base" = "$main_sha"\n', block)
        self.assertNotIn('PR_HEAD_SHA: [0-9a-f]', block)
        self.assertNotIn('pull_requests', block)
        self.assertNotIn('.number == ', block)
        self.assertIn("  jline=$(grep -m 1 -o 'judged pr_head=[0-9a-f]\\{40\\} base=[0-9a-f]\\{40\\}$' jstep.txt || true)\n  pr_match=match=no\n  test \"$(echo \"$jline\" | cut -d' ' -f2)\" = \"pr_head=$sha1\" && pr_match=match=yes\n", block)
        self.assertNotIn('index(', block)
        self.assertNotIn('-v sha', block)
        self.assertIn('test "$n" -gt 0\n', block)
        self.assertIn('--json headRefOid --jq .headRefOid < /dev/null)\n', block)
        self.assertIn('"repos/$r/branches/main" --jq .commit.sha < /dev/null)\n', block)
        self.assertEqual(block.count('gh '), block.count('< /dev/null'))
        # round 9: one line per response, a whole-line shape, and tokens decided in jq
        self.assertEqual(block.count('-eq 1\n'), 2)
        self.assertIn('  test "$(wc -l < job.txt)" -eq 1\n', block)
        self.assertIn('  test "$(wc -l < run.txt)" -eq 1\n', block)
        self.assertIn("  grep -Eqx '[0-9]+ [0-9]+ [0-9]+ [0-9]+ ok=(yes|no)' job.txt\n", block)
        self.assertIn("  grep -Eqx '[0-9]+ path=(yes|no) event=(yes|no) head=(yes|no)' run.txt\n", block)
        for token in ('\\(.path as $p | if any([".github/workflows/dashboard-trusted.yml", ".github/workflows/dashboard-trusted.yml@main", '
                      '".github/workflows/dashboard-trusted.yml@refs/heads/main"][]; . == $p) then "yes" else "no" end)',
                      'if .event == "pull_request_target" then', 'if .head_sha == "\'"$main_sha"\'" then', 'if .app.slug == "github-actions" then',
                      'if .status == "completed" and .conclusion == "success" then'):
            self.assertEqual(block.count(token), 1, token)
        for text in ('test "${#sha1}" -eq 40\n', "printf '%s\\n' \"$sha1\" | grep -Eqx '[0-9a-f]{40}'\n",
                     'test "${#main_sha}" -eq 40\n', "printf '%s\\n' \"$main_sha\" | grep -Eqx '[0-9a-f]{40}'\n"):
            self.assertEqual(block.count(text), 1, text)
        self.assertNotIn('\\(.event)', block)
        self.assertNotIn('\\(.path)', block)
        self.assertNotIn('\\(.head_sha)', block)
        self.assertNotIn('\\(.status)', block)
        self.assertNotIn('\\(.conclusion)', block)
        self.assertNotIn('\\(.app.slug)', block)

    def test_the_provenance_command_parses_and_separates_the_base_commit_from_the_pull_request_head(self):
        """Round 37 (an external review finding on the pull request): the command parses (`bash -n`, the one shell form the guard admits without a pinned text), and its text keeps
        the two commits apart: the check runs and the run's `head_sha` are the BASE commit (`$main_sha`, the tip of main), the pull request head (`$sha1`) is only
        compared with the head the job judged and used for the commit statuses. A valid `pull_request_target` run has a base that differs from the pull request
        head, so the command never compares the run's `head_sha` with `$sha1`. The harness that runs the command over fixtures (69 scenarios and 35 mutants,
        among them a valid run whose base and pull request head differ, a stale judged head, a missing judged line, a judged base that is not the tip, a matching line of another step, an empty pull_requests list, another pull request's run that judged another head and a run on an older base) is not part of
        the repository: the guard refuses `bash -c` with a text that is not pinned, so the command cannot run in this suite."""
        block = self.provenance_block()
        body = block[len("bash <<'EOF'\n"):-len('EOF\n')]
        parsable = body.replace('n=<pr number>; r=<owner>/<repo>', 'n=7; r=o/r')
        result = box.run_program(['/usr/bin/bash', '-n', '-c', parsable], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('.head_sha == "\'"$sha1"\'"', body)
        self.assertNotIn('commits/$sha1/check-runs', body)
        self.assertEqual(body.count('"\'"$main_sha"\'"'), 1)
        self.assertEqual(body.count('test "$judged" = "$sha1"'), 1)

    def test_the_provenance_bullet_cites_the_pull_request_target_event_docs(self):
        """Round 37: the bullet says the trusted run belongs to the base branch and cites GitHub's documentation of the `pull_request_target` event; it names the
        three checks (the base commit is the tip of main, the run is listed under this pull request, the judged head is the current head) and says the job
        prints no line of its own for the head it judged."""
        section = README.split('## Merge checklist', 1)[1].split('## The workflows', 1)[0]
        flat = ' '.join(section.split())
        self.assertIn('https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#pull_request_target', flat)
        for gone in ('The job does not print the head it judged on a line of its own', 'in the `env:` listing of the step log', 'that listing'):
            self.assertNotIn(gone, flat, gone)
        for text in ('runs on `pull_request_target`, so its run belongs to the base branch, not to the head of the pull request',
                     'GitHub gives such a run the last commit of the base branch as its `GITHUB_SHA` and `head_sha`',
                     '(1) the check run is the trusted workflow\'s, on the base commit, and that commit is the current tip of `main`',
                     '(2) the run is this pull request\'s: it is chosen by the head its job judged, not by the run\'s `pull_requests` list',
                     'which GitHub fills by matching a head or branch and which a run against the base branch probably does not fill',
                     'the job prints one line, `judged pr_head=<40 hex> base=<40 hex>`, right after it tests its fetch against the head of the event',
                     'the command reads that line from the log lines of that step only, matched by the step name, so that a line of another step cannot stand in for it',
                     'a run that judged another head is another pull request\'s, or an older head\'s, and is ignored',
                     '(3) the newest run chosen that way judged the current head of the pull request (`judged=` equals `pr_head=`) and merged it into the tip of `main`',
                     'no run that judged the current head',
                     'Of the runs that judged the current head, the newest decides: if it was cancelled, failed, queued or running, the command is red.',
                     'A run that stopped before its judged line judged nothing and is not counted, so an older run that judged the same head on the current tip then decides.'):
            self.assertIn(text, flat, text)
        self.assertNotIn('Anything else, or no output, is red: a cancelled, failed, queued or running trusted run', flat)

    def test_the_sonar_analysis_environment_item_keeps_its_deployment_branch_policy_at_main(self):
        """Round 43: the operator item on the `sonar-analysis` environment: its deployment branch policy stays at `main` only, because the consumer has a
        `workflow_dispatch` trigger that a user with write access can use, and the gate cannot see that setting."""
        items = README.split('### Operator items', 1)[1].split('`dashboard.yml` runs on every pull request', 1)[0]
        flat = ' '.join(items.split())
        item = '- **The `sonar-analysis` environment' + flat.split('- **The `sonar-analysis` environment', 1)[1].split(' - **Making a check required**', 1)[0]
        self.assertEqual(item, '- **The `sonar-analysis` environment keeps its deployment branch policy at `main` only.** The Sonar consumer can be dispatched by a user with write '
                               'access (it has a `workflow_dispatch` trigger), and the environment\'s deployment branch policy is what keeps such a run from holding the token on '
                               'another branch. The gate cannot see that setting, so the operator keeps it at `main` only and checks it.')

    def test_the_register_judge_paragraph_is_the_one_s4_sent_in_round_30(self):
        """Round 44: S4's paragraph (requests.md, `S4 -> S7 (round 30, 2026-12-01)`), word for word (line breaks are free), directly below the table of files
        and above the paragraph on the two dashboard workflows: `register` accepts one explicit state before the generator has been seeded (only regular files
        that a lane owns in `apps/dashboard/`, none of the generator's records), and once `GENERATOR.manifest` exists every rule applies unchanged."""
        flat = ' '.join(README.split())
        paragraph = ("`register` also accepts one explicit state before the generator has been seeded: `apps/dashboard/` holds only regular files that a lane owns "
                     "(`src-tauri/`, and `src/routes/` and `src/lib/` except the generator's own `+layout.*`, `+page.svelte` and `src/lib/index.ts`), none of them a "
                     "dot file or a config file, and none of `GENERATOR.md`, `GENERATOR.manifest`, `DEVIATIONS.md`, `package.json` or a lockfile exists. Anything else "
                     "without the generator's records, or only some of them, stays red; once `GENERATOR.manifest` exists every rule applies unchanged.")
        extension = ("Under `apps/dashboard` a `node_modules` path component at any depth, and a manifest or lockfile name (`package.json`, a lockfile, `pnpm-workspace.yaml`, "
                     "`.npmrc` and the like) below the app root, are refused in both states of `register` and by `exact-pins`: a committed copy of a package would be "
                     "resolved by a bare import outside the lockfile and the lock review. `package.yaml`, `package.json5`, `bunfig.toml`, `deno.json` and `deno.jsonc` are refused at any depth under `apps/dashboard`, the app root included. `exact-pins` refuses a `node_modules` path component anywhere in the repository tree, and both judges refuse a `tsconfig` or `jsconfig` file (`tsconfig.json`, `jsconfig.json`, `tsconfig.*.json`) below the app root, because its `paths` setting can redirect an import; the generated root `tsconfig.json` is allowed. The pre-seed state also requires mode 100644 for every lane file and compares dot "
                     "and config names without regard to case.")
        self.assertEqual(flat.count(paragraph + ' ' + extension), 1)
        self.assertIn('runs them all. | ' + paragraph + ' ' + extension + ' The workflows are `.github/workflows/dashboard.yml`', flat)

    def test_the_operator_instructions_mark_the_networked_steps_unavailable_and_say_what_still_works(self):
        """Round 46 (an external review finding on the pull request): the operator instructions no longer present `box.py image build`, `box.py refresh-docs` or
        any networked step as available. The image bullet, the Commands block, the docs refresh paragraph and the `checks` job each say so, name what still works
        (`image verify` on images already built and verified, `generate`, the no-network canary; `mcp`, `mcp-cli` and `run` only on an installed package tree; `refresh-sync` only
        through the refused `refresh-docs`), say `canary` takes no argument, and keep CI's own Docker
        build apart from the blocked operator command. images.py no longer names a pasta build network."""
        flat = ' '.join(README.split())
        for text in ('`box.py image verify userspace|browsers` checks an image against `images.lock` (package set, three `InRelease` hashes, tree hash). `box.py image build` is '
                     'unavailable: it refuses until the egress relay (docs/prds/prd_l1.md) is reviewed and lands, so no image can be built on the operator\'s machine now. What '
                     'still works: `image verify` on an image that was already built and verified, `generate` and the canary of the box without a network, and `mcp`, `mcp-cli` '
                     'and `run` only on an app tree whose packages were installed before (they check the installed package tree, which no-network code cannot produce today), '
                     'or once the relay lands. images.py writes the build argv with `--network=none --pull=never`, pulls nothing and starts no listener; its commands that need no '
                     'Podman are `build-args KIND`, `check-record KIND FILE` and `lock-check`.',
                     'box.py image build userspace # UNAVAILABLE: refuses until the egress relay (docs/prds/prd_l1.md) is reviewed and lands',
                     'box.py mcp # the one command .mcp.json runs (cwd apps/dashboard); needs an installed package tree',
                     'box.py mcp-cli list-sections # the skill CLI, closed grammar; needs an installed package tree',
                     'box.py canary # the box without a network, on the verified userspace image; prints what it saw',
                     'The command that makes it, `box.py refresh-docs --lock F|--inputs F --app-lock F --out DIR`, is unavailable: it refuses until the egress relay '
                     '(docs/prds/prd_l1.md) is reviewed and lands, so a new snapshot cannot be made now; the committed snapshot and its checks (`gate.py svelte-docs`, '
                     '`svelte_docs.py compare`) are not touched by that.',
                     "builds the userspace image (tagged `dashboard-userspace:ci`; this is CI's own Docker build on the runner, which does not go through `box.py`, so it is not "
                     "the operator command `box.py image build`, which is unavailable until the egress relay lands)"):
            self.assertEqual(flat.count(text), 1, text)
        for gone in ('`box.py image build|verify userspace|browsers`', '# build and verify the userspace image', "refresh-docs --lock F|--inputs F --app-lock F --out DIR` makes it",
                     'box.py canary IMAGE_ID', "images.py names its build network", "build that names images.py's pasta build network", '`BUILD_NETWORK`', '`pull_base`', 'build-args userspace --canary'):
            self.assertNotIn(gone, flat, gone)

    def test_the_gate_2_probe_item_names_the_two_questions_before_the_check_is_made_required(self):
        """Round 40 (review notes): the operator item on the Gate 2 probes says two questions have to be settled before the trusted check is made required:
        whether a required-check ruleset sees the trusted check run (which may be attached to the tip of main, the run being against the base branch) and whether
        `gh run view --log` maps log lines to step names (the provenance command reads the judged line from one named step and is red if it cannot)."""
        items = README.split('### Operator items', 1)[1].split('`dashboard.yml` runs on every pull request', 1)[0]
        flat = ' '.join(items.split())
        item = flat.split('- **Gate 2 probes**', 1)[1].split('- **Allowed merge methods', 1)[0]
        for text in ('Two questions have to be settled before the trusted check is made required:',
                     'whether a required-check ruleset sees the trusted check run, which may be attached to the tip of `main` (the run is against the base branch) and not to the head of the pull request;',
                     'and whether `gh run view --log` maps log lines to step names (the provenance command reads the judged line from the lines of one named step, and is red if it cannot).'):
            self.assertIn(text, item, text)

    def test_the_provenance_item_is_the_first_of_the_other_items_for_the_merger_and_is_pinned_whole(self):
        """Round 9: the whole item, from its bullet through the closing fence of the command up to the next item, is pinned: the bullet text
        (whitespace-normalised), then the fenced command (the hashed block of the test above), then nothing but white space. A paragraph after the
        fence, or a second fence, fails."""
        section = README.split('## Merge checklist', 1)[1].split('## The workflows', 1)[0]
        after = section.split('Other items for the merger:', 1)[1].lstrip()
        self.assertTrue(after.startswith('- **Provenance of the green trusted check.**'), after[:80])
        self.assertEqual(section.count('**Provenance of the green trusted check.**'), 1)
        whole = after.split('\n- **', 1)[0]
        parts = whole.split('```')
        self.assertEqual(len(parts), 3, 'the item holds exactly one fenced block and nothing after it')
        self.assertEqual(' '.join(parts[0].split()), self.PROVENANCE_ITEM)
        self.assertEqual(parts[1][0], '\n')
        self.assertEqual(hashlib.sha256(parts[1][1:].encode()).hexdigest(), self.PROVENANCE_BLOCK_SHA256)
        self.assertEqual(parts[2].strip(), '')
        # the trust is stated as a property, and no who-can-do-what example of it is committed
        self.assertIn('The command trusts everyone with write access to the repository', ' '.join(parts[0].split()))
        self.assertNotIn('a branch of such a principal', whole)

    def test_the_fork_workflow_approval_is_an_operator_item_pinned_whole(self):
        """Round 8: the whole operator item equals the expected text. It says the run waits for a maintainer's approval, not that the
        diff was read; the residual is the same-repository branch."""
        items = README.split('### Operator items', 1)[1].split('`dashboard.yml` runs on every pull request', 1)[0]
        flat = ' '.join(items.split())
        self.assertEqual(flat.count('Require approval for all outside collaborators'), 1)
        item = flat.split('- **Fork pull request workflows:', 1)[1].split('- **The `sonar-analysis` environment', 1)[0]
        self.assertEqual('- **Fork pull request workflows:' + item.rstrip(), self.FORK_ITEM)
        self.assertNotIn('has seen the workflow diff', flat)

    def test_the_toolchain_changed_sentence_is_the_one_s4_sent_in_round_19(self):
        """Round 28 (and 27, 9): S4's sentence (requests.md, `S4 -> S7 (round 19, 2026-12-01; SUPERSEDES the round 18 sentence)`), word for word (line breaks are
        free): the round 12 reasons plus the change to the Sonar consumer workflow, its pinned template or its `.template.next`; the round 12 sentence without that
        clause is gone; the next sentence stays."""
        flat = ' '.join(README.split())
        sentence = ('It prints one reason per line: a changed toolchain or image file, any change between the base and the head to one of the five files '
                    '`tools/ci/toolchain.py`, `tools/ci/run.py`, `tools/ci/supervisor.py`, `tools/ci/mise.toml` and `tools/ci/mise.lock` (added, removed, '
                    'a changed byte or a mode change; the line names the file, and for `toolchain.py` which of its five mise constants differ, and says to '
                    're-pin this directory\'s copy if needed), any file added under `tools/ci/` (any name, any depth, any kind of entry; the line names '
                    'the path), a change between the base and the head to '
                    '`tools/dashboard/sonar-analysis.yml.template`, to its `.template.next` or to `.github/workflows/sonar-analysis.yml` (the line says which of the '
                    'three changed: for the workflow, that the Sonar consumer workflow changes after merge, and for either copy, that the versions of the Sonar consumer workflow '
                    'that main\'s gate will accept change), or one of those five constants that differs from this '
                    'directory\'s copy. An edit to another existing file under '
                    '`tools/ci/` or the removal of one is not a reason.')
        self.assertEqual(flat.count(sentence), 1)
        self.assertIn(sentence + ' A red mark means the `checks` job ran with the head\'s toolchain', flat)
        self.assertEqual(flat.count('It prints one reason per line'), 1)
        self.assertNotIn('or one of the five mise constants of `tools/ci/toolchain.py` that differs from this directory\'s copy', flat)
        self.assertNotIn('any change to `tools/ci/toolchain.py` between the base and the head', flat)
        self.assertNotIn('differs from this directory\'s copy. A red mark', flat)
        self.assertNotIn('the path), or one of those five constants', flat)
        self.assertNotIn('changes what runs with the Sonar token', flat)

    def test_no_private_path_is_committed_in_any_file_s7_owns(self):
        """Round 9: none of the files S7 owns (both workflows, both templates, `.sonarcloud.properties`, the README and this
        file) names a path of the private working trees; the README and this file, where no placeholder needs one, also name no home
        directory. The needles are built from pieces so that this file does not contain them itself."""
        needles = ('coordina' + 'tion/', '-scra' + 'tch/')
        home = '/ho' + 'me/'
        owned = (ROOT / '.github' / 'workflows' / 'dashboard.yml', ROOT / '.github' / 'workflows' / 'dashboard-trusted.yml',
                 ROOT / 'tools' / 'dashboard' / 'dashboard.yml.template', ROOT / 'tools' / 'dashboard' / 'dashboard-trusted.yml.template',
                 ROOT / '.sonarcloud.properties', ROOT / 'tools' / 'dashboard' / 'README.md', pathlib.Path(__file__).resolve())
        self.assertEqual(len(owned), 7)
        for path in owned:
            self.assertTrue(path.is_file(), str(path))
            text = path.read_text()
            for needle in needles:
                self.assertNotIn(needle, text, (path.name, needle))
            if path.name in ('README.md', 'test_workflows.py'):
                self.assertNotIn(home, text, (path.name, home))

    SCRATCH_VARIABLE = box.SCRATCH_ENV  # the name of the variable is read from box.py, which defines it
    PODMAN_SAFETY_TEXTS = {
        'read forms (S2 run-1 fix rounds 1 and 2)':
            "- The host's read forms take only what this process was told about: `cat` and `ls` a path of the OCI configuration of a container Podman confirmed "
            "this process created (`box.record_oci_config`: the path podman inspect named, inside the container's own directory, for a container this process "
            "created); the tree hasher a mount path `podman image mount` printed to this process. `box.record_oci_config` raises unless the document is the one "
            "of a container this process created (Name, 64-hex Id, StaticDir ending `<Id>/userdata`, OCIConfigPath exactly `<StaticDir>/config.json`).",
        'the annotations and the label mode (S2 run-2 fix rounds 1 and 2)':
            "- The annotations of a box are Podman's own, key and value (`box.ANNOTATION_VALUES`); three that Podman 6.2 derives from box.py's own flags are "
            "accepted only with the value those flags imply, computed from `FIXED_FLAGS` and Podman's defaults when box.py is imported: "
            "`io.podman.annotations.pids-limit` (the `--pids-limit`), `org.systemd.property.KillSignal` (the stop signal: `--stop-signal`, else SIGTERM) and "
            "`org.systemd.property.TimeoutStopUSec` (the stop timeout in microseconds: `--stop-timeout`, else Podman's 10 s). Any other `org.systemd.property.*`, "
            "and any other value, is refused in `podman inspect` and in the final OCI spec alike, and a refusal prints every key with its value. The "
            "two stop annotations are accepted in exactly the form Podman 6.2.0 was seen to write: `KillSignal` `15` and `TimeoutStopUSec` `uint64 10000000` (the "
            "number the flags imply, in that form, with no other type word and no bare number). The `Mode` of a labelled bind mount is the empty string or "
            "exactly the argv's own letter and nothing else (no `ro`/`rw`, no list). `HostConfig.NetworkMode` is `none` exactly (no prefix match). A box states how it is stopped itself (`--stop-signal=SIGTERM --stop-timeout=10`), so the stop annotations Podman writes are the "
            "argv's own and do not depend on the operator's containers.conf `stop_timeout`; a different value is a refusal.",
        'the final spec and the vendor secrets mount (S2 run-3 fix round, as amended in the no-network round)':
            "- The final spec names no namespace by path: a box has no network of its own to join, so any `path` on a namespace is refused. A `/run/secrets` mount in the final spec is accepted only as the container's "
            "own empty `userdata/run/secrets` (the vendor `mounts.conf` line, accepted while its source copies nothing), and `create_box` lists it and requires "
            "it empty.",
        'the canary (S2 no-network round, part 6)':
            "- **The canary runs one box, the one without a network.** `box.py canary` starts the `canary-none` box on the verified userspace image and judges what it "
            "saw: the committed override is in effect, no proxy variable reached it, `/dev/shm` is empty, HOME and NODE_OPTIONS are the step's, SELinux separation "
            "is on, its mount points are the baseline and the app, it has no network interface but `lo`, the overlay is writable inside it and nothing was written "
            "through to the host app directory. It probes no address and starts no listener. The pasta canary (probes of the host's addresses, the control address, "
            "the wildcard listener) went with the pasta network; the egress relay PR brings the canary its network needs.",
        'the persistent directory (S2 PR-235 round, part 3)':
            "- Under the kill switch `default_persistent()` is refused unless the password-database home is a scratch directory of this process, `conf_path` then "
            "leaves the committed file where it is, and the suite's last tests (`test_zzz_home_sentinel`) prove that nothing in a fake account home, and no write "
            "below the real persistent directory or directly in the real home, happened during the run. Residual: gate.py, toolchain.py, svelte_docs.py and "
            "lock_review.py resolve the account's home by their own lookups; the suite's sentinel points all of them at the fake home through the one "
            "password-database lookup, but a module that looked the home up at its own import keeps the real one (the audit hook of the sentinel is what catches "
            "a write there).",
        'remove_labelled (S2 PR-235 round, part 4)':
            "- `remove_labelled` validates its session id (32 lower-case hex digits) and the guard refuses a `ps` label filter that has no key or no value: the "
            "answer to such a filter is what `remove_labelled` removes.",
        'R-12 (S2 PR-235 round, part 2)':
            "- **R-12 The audit hook's socket refusal.** With the kill switch on the hook refuses a UNIX-socket client (connect, sendto, sendmsg; abstract "
            "addresses included) outside a scratch directory of this process. It does not judge other socket families (a TCP service on the loopback), and a "
            "socket that was connected before the hook could judge it (a descriptor inherited from the process that started this one, one received over a UNIX "
            "socket with SCM_RIGHTS, `socket.socket(fileno=...)`) is not seen. The hook judges the address, not what the socket says its family is: a tuple passes, every other address must be an exact `str` or `bytes` path below a scratch directory with one link only (a hard link into scratch is refused); a subclass of `socket.socket` that lies about its `family`, a path-like object, a bytearray and an abstract address are refused. Deliberate code, like R-1 to R-11.",
        'R-13 (S2 no-network round, part 7)':
            "- **R-13 withdrawn (no-network round), the bound outbound interface:** no box has a network, so there is no bound interface; it returns with the egress "
            "relay if the relay needs it.",
        'R-14 (S2 no-network round, part 7)':
            "- **R-14 withdrawn (no-network round), an address that the bound interface owns:** no box has a network, so there is no bound interface; it returns "
            "with the egress relay if the relay needs it.",
        'R-15 (S2 no-network round, part 7)':
            "- **R-15 withdrawn (no-network round), a VPN with a routing table of its own:** no box has a network, so there is no bound interface; it returns with "
            "the egress relay if the relay needs it.",
        'the tests-import rule (S2 no-network round 2, part 2)':
            "- No file outside `tests/` imports anything from `tests/`, reads an attribute `tests`, names `tools.dashboard.tests` in a string, or imports `pydoc`, "
            "`mock` or `unittest` (scan tests).",
        'the Containerfile bullet (S2 no-network round 3)':
            "- A build reads its Containerfile from one file (`--file PATH`), never from stdin, and the guard reads that file before the build starts and refuses it "
            "fail-closed, in the text and not in a copy of the builder's parser: a file that is not UTF-8 or has a byte-order mark or another control, format or "
            "line-separator character; the words `--network` and `--security` anywhere (any case, also split by a line continuation: a RUN option of either is "
            "not bound by the build's own `--network=none`); an empty line right after a line-continuation backslash; a parser directive (`# syntax=`, "
            "`# escape=`); a link or a file over 1 MiB. On top of that, with the guard's best parse, which reads one physical line as one instruction (a line continuation is refused outside the body of a `RUN [--mount=...] <<'TAG'` heredoc, where the committed files use them; that single-quoted `RUN` form is the only heredoc there is: any other `<<` is refused, a body ends only at a line exactly equal to its tag, and the end of the file inside a body is refused): an `ADD` or a `COPY` of a URL or git source (`scheme://`, `git@`, `.git`, `--checksum`, `--keep-git-dir`, or a variable), or with a backslash or in the JSON (bracket) form (the builder decodes escapes such as `\\/` before it fetches), a `FROM` that is not `scratch`, an earlier stage or an image pinned by digest (or a local image ID), a `COPY --from` that is not an earlier stage (a number is ASCII digits without a leading zero and below the current stage's, and a stage name is `[a-z][a-z0-9_.-]*`), and a `RUN` option other than `--mount`. Text that is not ASCII is refused before it is parsed (both committed Containerfiles are ASCII; the builder and a parser written in Python disagree about Unicode spaces), and every blank and pattern of the parse is ASCII. `ADD` is refused whole: it fetches remote and git sources and decodes quotes, escapes and JSON before it decides what a source is, and the committed Containerfiles use none. A `COPY` is plain: the closed options `--from` (an earlier stage), `--chown`, `--chmod`, `--link`, `--parents` and `--exclude`, each `--name=value` with a plain value (the two flags may be bare), then relative sources and one destination of letters, digits and `_ . / -` (the destination may start with one `/`), with no `..`, quote, `$`, backslash, bracket, `:`, wildcard or other character the builder could decode. The only `--mount` accepted is the one the committed Containerfile uses, `--mount=type=bind,from=<an earlier stage>,source=/,target=/ctx,ro`, with nothing else, a separate `--mount` word refused and no second option. images.py's "
            "Containerfiles pass. The file is read once by the guard and once by Podman: a process of the same user that swaps it in between is outside what the "
            "guard can see.",
        'the path bullet (S2 run-1 fix round 1)':
            "- A path is judged against the scratch directories recorded by the process that starts the command (or reads the path): a test that isolates the "
            "registry (`box_support.Scratch`) puts what its children read into its own scratch directory, not into one made before the isolation.",
        'the scratch takeover (S2 run-1 fix rounds 3 and 4)':
            "- **A child takes over the scratch directories its parent made and vouched for it, and only those.** `box.child_env` and `box.start` put the "
            "scratch directories THIS process made into the child's environment (`@VAR@`: a fresh nonce and the list), replacing whatever the "
            "caller passed, and right after starting a child that is `python3 -I -B <lane file>` (the only kind that imports box.py) write a voucher "
            "`.oc-box-child-<child pid>` holding the nonce into each listed directory, through a descriptor opened with O_NOFOLLOW|O_DIRECTORY and compared "
            "with the recorded device and inode (a directory swapped for a link or another directory is not written into); vouchers of dead processes are "
            "swept, and the voucher is removed when the child is waited on. A child, when box.py is imported, keeps an entry only if its name is exactly "
            "`/tmp/oc-box-(real|scratch)-*` (normalised, directly below the plain `/tmp`), it is a real directory (no link) of the user with no group or "
            "other access, the very directory recorded (device and inode), its owner marker names the child's own parent (`os.getppid()`) with that "
            "process's start time, and it holds a voucher for the child's own pid with the nonce (content exactly the nonce, consumed once, one 5 s deadline "
            "for the whole list). A process that inherited the variable through another program, or was reparented to a subreaper that owns the "
            "directories, has no voucher under its own pid and takes nothing; a process takes what its own parent made for it, never what an ancestor made. "
            "A failed entry is dropped and named on stderr by entry number and fixed reason, never by the content of the variable. Only `_child_env` writes "
            "the variable (a scan test).",
        'R-3 (S2 run-1 fix round 7)':
            "Relabelling a code object is refused at run time (the bullet \"A frame is judged by its code object, not by its file name\"); one case stays under "
            "R-3. **R-3 (b), the window of a store.** A module's set of code objects is built when the first of its frames is judged (or when the lane's modules "
            "are recorded together) and is never rebuilt. A store made before that first look can make a relabelled copy count as the module's own: a name in "
            "the module's namespace, an attribute of one of its classes, `__wrapped__` or `__code__` of one of its functions, or a closure cell. After the first "
            "look a store changes nothing. box.py installs no import hook and does not touch the import system; what stops such a store is the scan: no file of "
            "`tools/dashboard` outside `tests/` assigns, deletes or augments an attribute of anything it imported (a module, a class or function of another "
            "module), assigns `__wrapped__`, `__code__`, `__dict__` or another function or class slot anywhere, writes into a namespace (`__dict__`, `vars()`, "
            "`globals()`), uses `setattr` or `delattr` on an imported object (even with a literal name), or calls `__setattr__`. Test files are not subject to it.",
        'the code-object bullet (S2 run-1 fix round 7)':
            "- **A frame is judged by its code object, not by its file name.** A frame counts as the code of a file of the lane, or of a library file, only if its "
            "globals are the namespace of a module the process holds and its code object is, by identity, one that namespace reaches (a function's code and the "
            "code nested in it, a class's methods, static and class methods, properties, wrapped functions, closures), or, for the code of a module as such, it "
            "is equal in content to what the module's file compiles to; function code under any other globals, a code object made at run time, and a copy of "
            "another one under any file name and any globals are `unknown`, and `unknown` is refused by the executor's per-caller rows and by the "
            "negative-control fixture alike. The scan (no computed attribute names, no `co_` keyword on a `.replace(` call, no code-object types, and the store rule below) stays as "
            "a second line.",
        'R-11 (S2 run-1 fix round 3)':
            "- **R-11 The owner marker and the voucher are files.** Any code already running as the same user can write a `.oc-box-owner` marker and a voucher, "
            "and so make a child take over a `/tmp/oc-box-*` directory it created itself. That is outside the threat model (it is the user's own host code, "
            "which can do anything the user can; the agent sandbox cannot reach host `/tmp`); `clean-scratch` trusts the same marker.",
    }

    def test_podman_safety_holds_the_run_1_fix_round_texts_of_s2_word_for_word(self):
        """Round 10: S2's README lines of the run-1 fix rounds (`requests.md`, `S2 -> S7 (run-1 fix round ... 2026-11-30)`, the later round winning where
        it amends or replaces an earlier one), each applied word for word in `## Podman safety` (line breaks are free), and the superseded wording is gone."""
        section = README.split('## Podman safety', 1)[1].split('## Commands', 1)[0]
        flat = ' '.join(section.split())
        for label, text in self.PODMAN_SAFETY_TEXTS.items():
            self.assertEqual(flat.count(text.replace('@VAR@', self.SCRATCH_VARIABLE)), 1, label)
        self.assertEqual(flat.count('`box.record_oci_config`'), 2)
        # round 15: the three argv-derived annotations are the only `org.systemd.property.*` the README names, and none is described as refused as a whole
        self.assertEqual(flat.count('org.systemd.property'), 3)
        for wrong in ('stop_timeout` must', 'must equal Podman', 'every `org.systemd.property', 'all `org.systemd.property'):
            self.assertNotIn(wrong, flat, wrong)
        for gone in ('record_read_path', 'a grandchild gets nothing from a grandparent', 'right after starting the child write a voucher', '(consumed once)',
                     'the networks are open to the entering thread only; no file outside `tests/` names it or imports anything from `tests/` (scan tests)',
                     '(or a file outside the lane such as the test runner)', 'types.FunctionType(', 'code.replace(co_filename',
                     'A code object is never relabelled', 'only the guard\'s own tests may do either', 'no product file does', 'relabelled to another file',
                     'it needs `exec` or a relabelled code object', 'Code objects and their file names', 'Relabelling a code object stays under R-3.',
                     'A function exec\'d into another module\'s own dictionary', 'after `ONBUILD`, over continued lines', 'is why the text is judged', 'the product-file scan refuses the code-object names',
                     'no `co_` keywords, no code-object types', 'two cases stay under R-3', '(a) a namespace that is no module of the process', 'genuine code in a copy of its own module', 'is not made genuine by being there',
                     'which no product file makes'):
            self.assertNotIn(gone, flat, gone)
        self.assertEqual(flat.count(self.SCRATCH_VARIABLE), 1)

    def test_the_box_rules_network_bullet_is_the_no_network_text_s2_sent_in_the_no_network_round(self):
        """Round 36: S2's text (requests.md, `S2 -> S7 (no-network round, 2026-12-01)`, part 2), word for word (line breaks are free), in `## The box rules`: the
        network is `none` for every box with no exception, and the networked steps, image builds and every other `--network` word are refused until the egress
        relay. The pasta text of rounds 33 to 35 (the bound outbound interface, the probes of the host's addresses) is gone from the README, and so are the
        grammar words `none` or `pasta` networks."""
        section = README.split('## The box rules', 1)[1].split('## Podman safety', 1)[0]
        flat = ' '.join(section.split())
        text = ("- Network is `--network=none`, for every box, with no exception. A networked step (`resolve`, `refresh-install`, `canary-pasta`), an image build "
                "and any other `--network` word are refused with one message until the egress "
                "relay (docs/prds/prd_l1.md) lands and can control which destinations a box reaches. "
                "`box.py image build` and `box.py refresh-docs` refuse before they look at anything; `image verify`, `mcp`, `mcp-cli`, `run package|browsers`, "
                "`canary` and the `generate` step need no network. Of these, `mcp`, `mcp-cli` and `run` work only on an app tree whose packages were installed before, or once the relay "
                "lands, because they check the installed package tree and no-network code cannot install one today. The `refresh-sync` step is reachable only through "
                "`box.py refresh-docs`, which refuses. Images already built and verified stay usable; a machine without "
                "one cannot get one until the relay lands. No flag and no environment variable re-enables a network.")
        self.assertEqual(flat.count(text), 1)
        self.assertIn('`image`, `run`, `canary`, `refresh-docs`. `image build` and `refresh-docs` refuse until the egress relay lands. |', ' '.join(README.split()))
        self.assertIn('`--security-opt no-new-privileges`, and the `none` network only.', ' '.join(README.split()))
        for gone in ('the pasta network has no outbound filter', 'could reach the host and its services', 'so the host is not reachable through the gateway address', 'so those addresses refuse or time out', '`none` or `pasta` networks only',
                     '--outbound-if4', 'probe_pasta', '169.254.77.77', 'wildcard addresses', 'The pasta canary judges', 'R-13 The bound outbound interface',
                     'the rebuilt rule is described in "Podman safety"'):
            self.assertNotIn(gone, ' '.join(README.split()), gone)

    def test_the_networks_bullet_is_the_one_s2_sent_in_no_network_round_2_and_no_fixture_is_described(self):
        """Round 38: S2's Networks bullet (requests.md, `S2 -> S7 (no-network round 2, ... R-NONET-P2-1)`, edit 1), pinned by the sha256 of its whitespace-normalised
        text (it names the removed fixture, and the scan lets no file but the guard's own tests name that; a hash needs no copy of the name). The bullet says a call
        must NAME `--network=none` exactly once, that both committed conf files pin `netns = "none"`, and that no fixture, flag or variable admits another network.
        The old bullet on the fixture's callers and the round 1 wording are gone."""
        section = README.split('## Podman safety', 1)[1].split('## Commands', 1)[0]
        flat = ' '.join(section.split())
        bullet = '- Networks: `none` only' + flat.split('- Networks: `none` only', 1)[1].split(' - A build reads its Containerfile', 1)[0]
        self.assertEqual(hashlib.sha256(bullet.encode()).hexdigest(), 'b0e416789d1c4e6da3e4e371f6176656b6d525f0f33ec8282a7a2b83172b94a6')
        for text in ('and a call must NAME it: exactly one `--network=none` on every `run`, `create` and `build`',
                     'both pin `netns = "none"`',
                     'There is no fixture, flag or environment variable that admits another network:',
                     'A repeated single-value option (`--pull=never --pull=always`, `-m` and `--memory`, `-f` and `--file`) is refused for every subcommand because Podman lets the last one win;',
                     '`--http-proxy` is `--http-proxy=false` and `--read-only` is never `false` on a generic run.',
                     '`pull` is refused like every networked step;',
                     'A `--file` whose name ends in `.in` (any case) is refused: Podman runs such a file through `cpp`.',
                     'and the relay PR brings its own controls. A repeated single-value option',
                     'Podman runs such a file through `cpp`. A build\'s image ID is read from `--iidfile` only.'):
            self.assertIn(text, bullet, text)
        self.assertIn('which reads one physical line as one instruction (a line continuation is refused outside the body of a `RUN [--mount=...] <<\'TAG\'` heredoc, where the committed files use them; that single-quoted `RUN` form is the only heredoc there is: any other `<<` is refused, a body ends only at a line exactly equal to its tag, and the end of the file inside a body is refused)', flat)
        self.assertIn('or with a backslash or in the JSON (bracket) form (the builder decodes escapes such as `\\/` before it fetches)', flat)
        self.assertIn('an `ADD` or a `COPY` of a URL or git source', flat)
        self.assertIn('a `COPY --from` that is not an earlier stage (a number is ASCII digits without a leading zero and below the current stage\'s, and a stage name is `[a-z][a-z0-9_.-]*`)', flat)
        self.assertIn('and a `RUN` option other than `--mount`. Text that is not ASCII is refused before it is parsed (both committed Containerfiles are ASCII; the builder and a parser '
                      'written in Python disagree about Unicode spaces), and every blank and pattern of the parse is ASCII. `ADD` is refused whole: it fetches remote and git sources '
                      'and decodes quotes, escapes and JSON before it decides what a source is, and the committed Containerfiles use none. A `COPY` is plain: the closed options '
                      '`--from` (an earlier stage), `--chown`, `--chmod`, `--link`, `--parents` and `--exclude`, each `--name=value` with a plain value (the two flags may be bare), '
                      'then relative sources and one destination of letters, digits and `_ . / -` (the destination may start with one `/`), with no `..`, quote, `$`, backslash, '
                      'bracket, `:`, wildcard or other character the builder could decode. The only `--mount` accepted is the one the committed Containerfile uses, '
                      '`--mount=type=bind,from=<an earlier stage>,source=/,target=/ctx,ro`, with nothing else, a separate `--mount` word refused and no second option. '
                      'images.py\'s Containerfiles pass.', flat)
        for gone in ('with the keys in any case and nothing else', 'The options of `COPY` and `ADD` are a closed list', '`ADD` without `--from`) with plain values','(bind, cache or tmpfs; its keys are read in lower case, and `from` must be an earlier stage)', 'is read in a shape small enough that the builder', 'keys in lower case from a closed list per type', 'On top of that, with the guard\'s best parse: an', 'is for the tests of the lane only: when it is asked for', 'which no real-Podman test needs any more', 'a file below tools/dashboard/tests, the main thread',
                     'the fixture is for the main thread only', 'create and build. Every other network word'):
            self.assertNotIn(gone, flat, gone)

    def test_the_bootstrap_bullet_says_the_workflow_pin_twin_holds_no_token_and_skips_the_tag_lookup(self):
        """Round 54 (S4 round 37): the bootstrap twin of `workflow-pin` runs with `--no-tag-lookup`, as the trusted job does, because an unauthenticated lookup from a shared
        runner address is refused; the pin is still compared with main's `CHECKOUT_PIN`, and the base step, which has a read-only token, keeps the lookup. The pinned
        workflow copy and the template carry the flag on that one head line (S4's own pins); the README says why."""
        flat = ' '.join(README.split())
        bullet = flat.split('- Bootstrap case:', 1)[1].split(' - `toolchain-changed`', 1)[0]
        self.assertEqual(bullet.count('`--no-tag-lookup`'), 1)
        self.assertIn('The twin of `workflow-pin` carries no token (no run step of the trusted job receives one either) and runs with `--no-tag-lookup`, as the trusted job does '
                      '(an unauthenticated lookup from a shared runner address is refused); the pin itself is still compared with main\'s `CHECKOUT_PIN`, and the base step, which has a read-only token, keeps the lookup.', bullet)

    def test_the_box_rules_flag_list_carries_the_stop_flags(self):
        """Round 15 (S2 run-2 fix round 2): the one argv builder's closed flag list in `## The box rules` ends with `--stop-signal=SIGTERM --stop-timeout=10`, so the
        stop annotations are the argv's own; nothing says an operator's `stop_timeout` must equal Podman's default."""
        section = README.split('## The box rules', 1)[1].split('## Podman safety', 1)[0]
        flat = ' '.join(section.split())
        self.assertEqual(flat.count('`--rm --pull=never --cap-drop=all --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,size=2g --pids-limit 1024 --memory 4g '
                                    '--http-proxy=false --no-hosts --stop-signal=SIGTERM --stop-timeout=10`, with `HOME=/tmp/home`'), 1)
        self.assertNotIn('stop_timeout', flat)

    def test_before_the_real_podman_tests_are_trusted_says_runs_1_to_5_happened_and_the_canary_passed_on_the_vm(self):
        """Round 22 (and 18, 16, 15b): the section states, as properties, that supervised run 1 happened on 2026-11-30 (Fedora CoreOS 45, rootless Podman 6.2.0,
        SELinux enforcing, the virtual machine's own system outside any container) and had its refusals fixed; run 2 (2026-12-01, same machine, 3 CPUs) left one
        probe container and 45 untagged build images, removed by exact ID; run 3 left the store identical and had two failures fixed; run 4 passed every
        dashboard module except the pasta canary, whose refusals' source is not established; run 5 passed (20 tests of `test_box_podman`, the canary with each
        host probe refused as its control was, the gateway timing out, 0 listener hits, the positive control red as designed, the store identical); the canary
        has passed on the Podman-machine virtual machine and a Linux host has not run it yet; and S2's two sentences about the `:O` overlay. It no longer says
        that no real run has happened, that a run is pending, or that the gateway refused, and it names no machine, address, user or user ID."""
        section = README.split('### Before the real-Podman tests are trusted', 1)[1].split('## Commands', 1)[0]
        flat = ' '.join(section.split())
        for text in ('**Supervised run 1 happened on 2026-11-30**, in a Fedora CoreOS 45 virtual machine, on the virtual machine\'s own system, outside any '
                     'container (the direct path, not the wrapper), with rootless Podman 6.2.0 and SELinux enforcing. It touched nothing it did not create, and '
                     'the refusals it showed were fixed.',
                     '- **Supervised run 2 happened on 2026-12-01**, on the same virtual machine (Fedora CoreOS 45, rootless Podman 6.2.0, SELinux enforcing, on its '
                     'own system outside any container), resized to 3 CPUs. It touched nothing that existed before it, as a sentinel container and the event stream '
                     'show. It left one exited probe container, the probe image it held and 45 untagged intermediate build images; all 47 were removed afterwards '
                     'by exact ID. The probes now remove their own containers by recorded ID and build with `--layers=false`, as production does. Most of its refusals '
                     'were Podman 6.2\'s own annotations and mount modes, now accepted exactly as derived from box.py\'s flags; one was the guard correctly refusing a '
                     'listing a test had not recorded, and the test was fixed.',
                     '- **Supervised run 3 happened on 2026-12-01**, on the same virtual machine. The store was identical before and after, with nothing left '
                     'behind, and nothing that existed before it was removed or untagged. The image and MCP probes passed. Two failures remained and were fixed: '
                     'the pasta network namespace by path, and a test expectation about the vendor secrets mount. Those two fixes had run only with Podman '
                     'stubbed; run 4 observed the pasta network namespace named in the form `<runtime dir>/netns/netns-<uuid>`, the form the guard expects.',
                     '- **Supervised run 4 happened on 2026-12-01**, on the same virtual machine (Fedora CoreOS 45, rootless Podman 6.2.0, pasta, SELinux '
                     'enforcing, on its own system outside any container, 3 CPUs and 5 GB). The store was identical before and after, with nothing left behind, and '
                     'nothing that existed before it was removed or untagged. Every dashboard module passed except the pasta canary, whose time-out rule reported '
                     'the host as reachable: the connections the canary tried were refused, the source of the refusals is not established, and a time-out rule '
                     'cannot tell a refusal by the network from one by the host. Run 4 did not establish whether its box reached the host listener.',
                     '- **Supervised run 5 happened on 2026-12-01**, on the same virtual machine. `test_box_podman` ran 20 tests, all OK with no skips, including '
                     'the pasta canary and its positive control. The canary that ran was the earlier one, before the wildcard listener, the probes of every host '
                     'address and the bound pasta network. The canary\'s verdict: each host probe was refused exactly as its control was, the gateway probes '
                     'timed out, and the host listener recorded 0 hits over the boxes\' whole life; the positive control (a plain pasta network) was red, as '
                     'designed. The store was identical before and after, with nothing left behind, and nothing that existed before it was removed or untagged. '
                     '**The earlier canary has now passed on the Podman-machine virtual machine.** Until a supervised run of the current no-network code has passed on a '
                     'Linux host, the real-Podman classes, `rmi` without `--force`, the `image mount` recording and the read paths recorded from `inspect` are not '
                     'trusted there; the `--iidfile` build parsing waits for the egress relay, as image builds do. Their failure mode is a refusal, not damage.',
                     'A supervised run is done this way: the store backed up; only the real-Podman modules, because `OC_DASHBOARD_PODMAN=1` lifts the latch for the '
                     'whole process; watched, with no other lane on the store; and a before/after diff of `podman ps -a`, `podman images` and `podman volume ls`.',
                     '- Supervised runs 6 to 6g were made against the code since removed. Everything in these records about the pasta canary, the pasta network and the '
                     'outbound binding describes code that was removed in the no-network round (no networked step runs until the egress relay lands); the supervised '
                     'runs have to be repeated for the relay\'s network.',
                     "- The `:O` overlay on the repository's own file system (`<repo>/apps/dashboard`, which PR 1 does not have) is first tested by PR 2's "
                     "first `box.py canary` on the operator's host.",
                     '- The read-back of what Podman lists for an `:O` mount (`Mounts`, `Binds`) and of its annotations (keys and values) is the best reading '
                     'of Podman 6 from supervised run 1. The forms accepted for the argv-derived annotations and for the `Mode` of a labelled mount are the ones '
                     'observed in supervised run 3; a refusal prints every key with its value and the listed `Mode`.'):
            self.assertEqual(flat.count(text), 1, text)
        for gone in ('have never run against a real Podman', 'never run against', 'Do one supervised run first', 'directly on the host',
                     'Supervised run 2 is pending', 'a Linux host has not run it yet', 'Until it has, the real-Podman classes', '**The canary has now passed', 'Run 3 is done this way', 'Supervised run 3 is pending', 'Two refusals remained', 'never reached the host listener', 'reachability rule is being rebuilt', 'must time out', 'such as the Podman VM\'s gateway', 'Run 5\'s listener record shows the box did not reach the host', 'the virtual machine\'s gateway refused', 'Until the canary has passed on a real run', 'and has run only with Podman stubbed. **Until', 'finds no default gateway', '(with a detail saying so)', 'a probe line is missing', 'instead of dropping them', 'unconfirmed until run 4', 'Podman\'s own netns directory for this user', 'Run 4 is done this way', '(run 4) is pending', 'are unconfirmed: a refusal prints', 'or not listed at all, with', 'were checked by supervised run 3', 'which were removed afterwards by exact ID;', 'Its refusals were Podman', 'Run 2 is done this way', 'supervised run 2 confirms it', 'Mac mini'):
            self.assertNotIn(gone, flat, gone)
        # no machine, address or user: no home prefix (the private-path test), no IPv4 address, no `/var/home` path
        self.assertIsNone(re.search(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', flat))
        self.assertNotIn('/var/' + 'home', flat)
        # round 16: no runtime directory with a real user ID, in this section or anywhere in the README
        self.assertIsNone(re.search(r'/run/user/\d', README))

    PINNED_COPY_SENTENCE = ('The current pinned copy `tools/dashboard/sonar-analysis.yml.template` cannot be deleted, and both pinned copies are held to printable ASCII and '
                            'line feeds, like the workflow they become.')
    WORKFLOW_RULES = ('No workflow other than `sonar-analysis.yml` may name an environment or a secret: a key `environment` or `secrets` at any depth, or an '
                      'expression that names the `secrets` or `environment` context, in any spelling, is red. The trigger names and the `on` key are compared after '
                      'case folding, so `On:`, `Pull_Request_Target:` and `WORKFLOW_RUN:` are the reserved triggers. A job-level permission of every editable workflow '
                      'is `read` or `none`; the only writes are the CodeQL job\'s `security-events: write` in `ci-baselines.yml` and the `retry` job\'s `actions: write` in '
                      '`sonar-analysis.yml`, both listed in `tools/dashboard/gate.py`, and a new write is added to that list in a tools change first.')

    def test_the_workflow_rules_and_the_pinned_copy_sentence_are_the_ones_s4_sent_in_rounds_24_and_25(self):
        """Round 32: S4's sentences (requests.md, `S4 -> S7 (round 24 ...)` and `S4 -> S7 (round 25 ...)`), word for word (line breaks are free): `environment` and
        `secrets` are refused outside the Sonar consumer, trigger names and the `on` key are compared after case folding, a job-level permission is `read` or
        `none` except the one CodeQL write listed in `gate.py`, and the pinned copy cannot be deleted and both copies are held to printable ASCII. The round 17
        and 21 tests anchor on the text around them."""
        flat = ' '.join(README.split())
        self.assertEqual(flat.count(self.PINNED_COPY_SENTENCE), 1)
        self.assertEqual(flat.count(self.WORKFLOW_RULES), 1)
        self.assertIn('as to any other workflow. ' + self.PINNED_COPY_SENTENCE + ' ' + self.WORKFLOW_RULES + ' The code that', flat)
        self.assertEqual(flat.count('security-events: write'), 1)

    def test_the_sonar_analysis_paragraph_of_the_readme_is_the_one_s4_sent_in_round_17(self):
        """Round 26: S4's paragraph (requests.md, `S4 -> S7 (round 17, 2026-12-01; SUPERSEDES the round 15 README line ...)`), word for word (line breaks are
        free), directly after the paragraph that names the two dashboard workflows. It states, as properties, that `sonar-analysis.yml` is held byte for byte to
        the pinned template (two pull requests per change), that `workflow_run` is admitted for it only and that the name it listens for is reserved for
        `sonar-coverage.yml`; the round 15 wording ("its exact shape", "only in the shape of main's file") is gone. The table of files lists the template.
        S4's change to `test_no_other_workflow_has_a_privileged_trigger` is not touched by this test."""
        flat = ' '.join(README.split())
        paragraph = ("`.github/workflows/sonar-analysis.yml` is held byte for byte to the copy `tools/dashboard/sonar-analysis.yml.template`, or while a change is in "
                     "flight to `tools/dashboard/sonar-analysis.yml.template.next`, that main's gate carries. Any other content, a mode other than 100644, a symlink, "
                     "a deletion or a rename is red, and so is any change to an action pin in it. A change to the file is therefore two pull requests: a tools "
                     "change that adds the new content as `.template.next`, then the workflow change that equals it. `workflow_run` is admitted for that file only, in the shape of main's file: it watches the one workflow "
                     "`oc-sandbox sonar coverage` on `completed`, and it has a `workflow_dispatch` trigger with exactly two declared inputs (`producer_run` and `attempt`) and no other "
                     "trigger; its top-level `permissions` is `{}`; only the `retry` job has a write, `actions: write` beside `pull-requests: read`, with no checkout and no action, "
                     "and it may run only a read of the pull request and the dispatch of this workflow on `main` (`--ref main`); only the `scan` job has the environment and "
                     "`secrets.SONAR_TOKEN`. "
                     "The workflow name `oc-sandbox sonar coverage`, which it listens for, may be carried only by `.github/workflows/sonar-coverage.yml`, and that "
                     "file must carry exactly it. A `workflow_run` trigger in any other workflow is red, and the control-name, `checks` and `statuses` rules apply "
                     "to both files as to any other workflow.")
        self.assertEqual(flat.count(paragraph), 1)
        self.assertIn('(on `pull_request_target`, option D). ' + paragraph + ' ' + self.PINNED_COPY_SENTENCE + ' ' + self.WORKFLOW_RULES + " The code that `sonar-analysis.yml` runs from main's checkout is pinned the same way", flat)
        for gone in ('exact shape', 'only in the shape of main\'s file', 'this file in any other shape', 'The gate\'s closed list of workflow files also holds'):
            self.assertNotIn(gone, flat, gone)
        self.assertIn('| `sonar-analysis.yml.template` | The pinned copy of the consumer workflow `.github/workflows/sonar-analysis.yml`, kept equal to it. | '
                      '| `tests/` |', flat)
        # the properties it states are the ones the gate holds
        self.assertEqual(gate.SONAR_ANALYSIS_ON['workflow_run'], {'workflows': ['oc-sandbox sonar coverage'], 'types': ['completed']})      # round 28: the dispatch trigger joined it
        for name in ('sonar-coverage.yml', 'sonar-analysis.yml'):
            self.assertIn(name, gate.WORKFLOWS_ALLOWED)

    def test_the_k1_prd_names_all_six_workflows_of_the_closed_list(self):
        """Round 24: `docs/prds/prd_k1.md` (the bullet on the `dashboard-gates` lane) names all six workflow files of the gate's closed list, in the order of
        `gate.WORKFLOWS_ALLOWED`, and says that `sonar-analysis.yml` is held byte for byte to the pinned template, with `workflow_run` admitted for it only."""
        flat = ' '.join((ROOT / 'docs' / 'prds' / 'prd_k1.md').read_text().split())
        names = ', '.join('`%s`' % name for name in gate.WORKFLOWS_ALLOWED)
        self.assertIn('Its judges allow workflow files only from a closed list (%s). `sonar-analysis.yml` is held byte for byte to the pinned copy '
                      '`tools/dashboard/sonar-analysis.yml.template`, so a change to it takes two pull requests (the template first, then the workflow). It alone is '
                      'admitted with `workflow_run`, the name `oc-sandbox sonar coverage` is reserved for `sonar-coverage.yml`, and a `workflow_run` trigger in any '
                      'other workflow is red.' % names, flat)
        self.assertNotIn('exact shape', flat.split('The `dashboard-gates` lane, not yet on `main`.', 1)[1].split('Before the implementing PR', 1)[0])
        self.assertNotIn('`dashboard-trusted.yml`). They also reject', flat)
        # round 25: ordering item 1 names no commit of this branch (hashes change before review)
        item = flat.split(' 1. Done on branch `dashboard-gates`.', 1)[1].split(' 2. The owner decides', 1)[0]
        self.assertIn('So when `dashboard-gates` rebased onto current `main`, it added both workflow files to its closed list.', item)
        self.assertIsNone(re.search(r'\b[0-9a-f]{7,40}\b', item), item)
        self.assertNotIn('rebased (onto', flat)

    def test_the_sonar_code_pin_paragraph_and_the_ci_listing_are_the_ones_s4_sent_in_rounds_21_and_22_and_the_prd_says_the_same(self):
        """Rounds 29 and 30: S4's paragraph (requests.md, `S4 -> S7 (round 21, 2026-12-01)`), word for word (line breaks are free), directly after the
        paragraph on `sonar-analysis.yml`, followed by S4's round 22 text on the pinned listing of `tools/ci/` with the combined regeneration sentence (it replaces
        the round 21 regeneration sentence); the files it names today are the files of `gate.SONAR_CODE_PINS`. Round 20 asked for no README
        change (a mode-only change is not described in the README). `docs/prds/prd_k1.md` says in one sentence that the code the consumer runs is pinned in the
        same two-pull-request way."""
        flat = ' '.join(README.split())
        paragraph = ("The code that `sonar-analysis.yml` runs from main's checkout is pinned the same way: `tools/ci/sonar_ci.py` and every file under `tools/ci/` that it imports "
                     "or names (today `sonar_checkout.py`, `sonar_cloud.py`, `sonar_coverage.py`, `sonar_exec.py`, `sonar_http.py`, `sonar_publish.py`, "
                     "`sonar_sandbox.py`, `sonar_state.py`, `core_coverage.py` and `sonar-project.properties` under `tools/ci/`) is held to the table of sha256 and "
                     "mode in `tools/dashboard/gate.py`. Any other content, mode, a symlink, a deletion or a rename of a pinned file is red, and so is a file under "
                     "`tools/ci/` that the code reaches and the table does not list. The gate follows and pins only files under `tools/ci/`. The five other files "
                     "that the code names are held elsewhere: the two Sonar workflows (`sonar-analysis.yml` is pinned byte for byte to its template; "
                     "`sonar-coverage.yml` is not pinned), `.sonarcloud.properties` (held by the agent-config rule) and the two root cores that the harness measures "
                     "(files of the analysed tree, listed and decided by a test, `EXPECTED_OTHER` in `tests/test_gate_round21.py`). A change to a pinned file is two "
                     "pull requests: a tools change that adds the new version to the table, then the change to the file. The advisory `toolchain-changed` job also "
                     "names a pinned code file that changes and a change to the table in `gate.py`.")
        listing = ("The whole listing of `tools/ci/` is pinned as well: the table `SONAR_CI_LISTING` in `tools/dashboard/gate.py` holds every path that may exist "
                   "under `tools/ci/`, at any depth, with its type (file, symlink or submodule). A path that is not listed or has another type is red, and so is a "
                   "path there whose name is a standard-library module, a module the pinned code imports or the name of a pinned file in any form, even if it is "
                   "listed; the pinned files themselves are exempt from that name rule (they must still be listed with their type and have the pinned hash). Adding a path is two pull requests: a tools change that lists it, then the file. `coverage_check.py` (new on `main`, run by `ci-baselines.yml`) is in the listing and is not among the pinned code. `gate.py sonar-pins --dir .` prints both tables, the "
                   "hashes and the listing, for the tree.")
        self.assertEqual(flat.count(paragraph + ' ' + listing), 1)
        self.assertIn(self.WORKFLOW_RULES + ' ' + paragraph + ' ' + listing + ' ## Running the tests', flat)
        self.assertNotIn('prints the table of pinned code files for the tree', flat)
        self.assertTrue(hasattr(gate, 'SONAR_CI_LISTING'))
        named = {'tools/ci/sonar_ci.py'} | {'tools/ci/' + name for name in re.findall(r'`([a-z_.-]+\.(?:py|properties))`', paragraph.split('(today', 1)[1].split(' under ', 1)[0])}
        self.assertEqual(named, set(gate.SONAR_CODE_PINS))
        prd = ' '.join((ROOT / 'docs' / 'prds' / 'prd_k1.md').read_text().split())
        self.assertIn('red. The code the consumer runs is pinned in the same two-pull-request way, and so is the listing of `tools/ci/`: a new path there is a '
                      'two-pull-request change too. They also reject', prd)

    def test_the_age_exception_line_is_the_one_s5_sent_last_and_the_first_one_is_gone(self):
        """Round 6: S5's replacement line (requests.md, `S5 -> S7: replacement README line for lapsed age exceptions (supersedes the earlier one)`),
        word for word (line breaks of the README are free), and none of the withdrawn first text (its advice was wrong)."""
        flat = ' '.join(README.split())
        line = ('An age exception has to run until its package leaves the 7-day cooldown: the stamp writer refuses (exit 2) an age record that expires '
                'sooner, and the way out is a policy-only pull request that extends the record, merged before the lock pull request. A record that '
                'lapsed anyway (stamped by an earlier writer) is dropped with its exclude value, and the R re-resolve of a later dependency pull '
                'request then refuses until the cut-off passes (at most 7 days after the publish); renewing the record in a policy-only pull request '
                'does not bring the exclude value back by itself, for example a pull request that also changes that package\'s allowScripts entry or '
                'direct-dependency status in package.json, so that the review re-checks it. Not probed with npm.')
        self.assertEqual(flat.count(line), 1)
        section = README.split('## Merge checklist', 1)[1].split('## The workflows', 1)[0]
        self.assertIn(line, ' '.join(section.split()))
        for gone in ('When an age exception lapses while its package is still inside the 7-day cooldown', 'lapses while its package is still inside the 7-day cooldown',
                     'the package stays in the lock, unjudged', 'or a renewed policy record', 'A lapsed age exception'):
            self.assertNotIn(gone, flat)
        self.assertNotIn('back by itself, only a pull request', flat)
        self.assertEqual(flat.count('Not probed with npm'), 1)

    def test_the_write_access_instruction_covers_collaborators_and_tokens(self):
        """Round 6: the required-workflow item tells the operator to keep write access to the operator alone, and names a
        collaborator and a token with push access held by a sandbox or a tool, not only the owner and the apps."""
        items = README.split('### Operator items', 1)[1].split('`dashboard.yml` runs on every pull request', 1)[0]
        flat = ' '.join(items.split())
        bullet = flat.split('**A ruleset "required workflow"', 1)[1].split('- **Read the newest trusted run', 1)[0]
        self.assertIn('Keep write access to the repository with the operator alone: add no collaborator, and give no sandbox or tool a token with push access.', bullet)
        self.assertNotIn('the owner and the apps with write access', bullet)
        self.assertNotIn('Another principal that can report', bullet)

    def test_the_recovery_of_an_unfinished_provision_is_documented_with_the_two_commands(self):
        """The text S1 asked for (requests.md, S1 -> S7, fix round 4), between its BEGIN and END lines."""
        section = README.split('## The persistent Node directory', 1)[1].split('## Merge checklist', 1)[0]
        self.assertIn('The directory also holds `.provisioning`, the provisioning sentinel, and `.oc-dashboard-persistent`, the marker.', section)
        self.assertIn('While the sentinel exists, `box.py` and `verify-node` refuse the Node\nroot', section)
        self.assertIn('/usr/bin/python3 -I -B tools/dashboard/toolchain.py clean --node\n/usr/bin/python3 -I -B tools/dashboard/toolchain.py provision node --persistent', section)
        self.assertIn('`clean --node` removes only `installs/node/26.13.1`, its manifest `node-26.13.1.manifest.json` and `.provisioning`.', section)
        self.assertIn('It never touches `images.json`, the session locks, the run directories or the marker.', section)
        self.assertIn('refuses while the\nprocess named in `.provisioning` is still alive (same pid and start time)', section)
        self.assertIn('`clean --persistent` removes the whole\ndirectory, including `images.json`, and stays the last resort.', section)
        self.assertIn('`clean` removes only the directory that carries its marker file', section)
        self.assertIn('toolchain.py clean --node ', README.split('## Commands', 1)[1].split('## The persistent Node directory', 1)[0])

    def test_the_provisioning_lock_is_documented_and_both_clean_commands_refuse_while_it_is_held(self):
        """S1 -> S7 (fix round 5): the lock file, who takes it, who creates and removes it, and when not to delete it; plus the line that
        `clean --node` and `clean --persistent` refuse while another process holds it (whitespace-normalised, line breaks are free)."""
        section = ' '.join(README.split('## The persistent Node directory', 1)[1].split('## Merge checklist', 1)[0].split())
        self.assertEqual(section.count('`.provisioning.lock` is an empty file that a provision, `clean --node` and `clean --persistent` lock (flock) while they run; '
                                       'a second one refuses at once ("holds the provisioning lock").'), 1)
        self.assertEqual(section.count('`clean --node` and `clean --persistent` refuse while another process holds the provisioning lock, and change nothing.'), 1)
        self.assertEqual(section.count('It is created by the first provision and kept by `clean --node`; `clean --persistent` removes it with the directory. '
                                       'Do not delete it by hand unless it is a link or a directory (the message says so).'), 1)

    def test_a_head_that_moves_prints_same_no(self):
        moving = 'moving'
        self.assertIn('same=NO', self.run_chain(moving, 'apps/dashboard/a\n'))

    def test_the_trusted_job_is_the_control_and_the_two_decisions_are_operator_items_with_their_residuals(self):
        self.assertIn('**The trusted job is the control; `dashboard.yml` is advisory.**', README)
        items = README.split('### Operator items', 1)[1].split('`dashboard.yml` runs on every pull request', 1)[0]
        flat = ' '.join(items.split())
        self.assertIn('"Require branches to be up to date"', flat)
        self.assertIn('deferred', flat)
        self.assertIn('strict_required_status_checks_policy', flat)
        self.assertIn('a green trusted check is stale when `main` moves after its run', flat)
        self.assertIn('A ruleset "required workflow": checked on 2026-11-30, not available', flat)
        self.assertIn('Accepted for now.', flat)
        self.assertIn('organisation', flat)
        self.assertNotIn('WF-SPOOF', items)
        self.assertIn('`gate.py workflow-pin` is defence in depth, not a control; the trusted job is the control.', flat)

    def test_the_checklist_starts_a_new_trusted_run_when_main_moved(self):
        checklist = README.split('## Merge checklist', 1)[1].split('## The workflows', 1)[0]
        self.assertIn('**Start a new trusted run if `main` moved after the last one.**', checklist)
        self.assertIn('close and reopen the pull request', checklist)
        self.assertIn('keeps the old `main`', checklist)
        self.assertIn('red `policy-changed` job', checklist)
        self.assertIn('red `toolchain-changed`', checklist)

    def test_the_readme_describes_the_merge_tree_job_not_the_base_checkout(self):
        self.assertIn('git merge-tree --write-tree', README)
        self.assertIn('fails closed', README)
        self.assertNotIn('checks out only the base commit', README)
        self.assertIn('`policy-changed`', README)
        self.assertIn('--github-path --into', README)

    def test_the_notes_the_addendum_names_are_there(self):
        for text in ('red `toolchain-changed`', 'read the toolchain diff', 'ORIGIN_COMMIT', 'port it by hand',
                     'clean --persistent', '~/.local/share/oc-sandbox-dashboard/', 'svelte_docs.py compare'):
            self.assertIn(text, README)


# ---- The exact text of every step (round 4) -----------------------------------------------------------------------------------------------
#
# The semantic checks above read what a step does; a one-line change that keeps the words and removes the effect (`: exit 1`, `|| printf skipped`,
# an `if` that is always false, `if problems and False`) passes them, and it passes gate.py's text rules and the template check too when the
# pull request changes the workflow and the template together. So the whole of every job and step is pinned here: the job keys, and for each
# step its name, `if`, `env`, `shell`, `with` and the full text of `run`. YAML comments outside a run block are the only free text. A tools pull
# request that changes a step changes the workflow, the template and this pin in one diff, and the diff of this pin is the review.

NPMRC_CHECK_LINE = r'''          git -C head cat-file blob "$HEAD:apps/dashboard/.npmrc" | /usr/bin/python3 -I -B -c 'import sys; root, bump, before = sys.argv[1:4]; names = sys.argv[4:]; orig = sys.stdin.buffer.read(); tail = b"engine-strict=false\n" if bump == "yes" else b""; resolve = orig + b"\nbefore=" + before.encode() + b"\n" + b"".join(b"min-release-age-exclude[]=" + n.encode() + b"\n" for n in names) + tail; candidate = orig + (b"\n" + tail if tail else b""); sys.exit(None if open(root + "/resolve/.npmrc", "rb").read() == resolve and open(root + "/candidate/.npmrc", "rb").read() == candidate else "the scratch .npmrc is not the expected bytes")' "$RUNNER_TEMP/rcheck" "$bump" "$before" "${stamp_lines[@]:1}"''' + '\n'
STAMP_VALUES_LINE = r'''          stamp_values="$(git -C head cat-file blob "$HEAD:apps/dashboard/package-lock.review.json" | /usr/bin/python3 -I -B -c 'import json, re, sys; stamp = json.load(sys.stdin); before = stamp["before"]; names = stamp["exclude_values"]; assert re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T00:00:00Z", before) and all(re.fullmatch(r"(@[a-z0-9._~-]+/)?[a-z0-9._~-]+", name) for name in names); print("\n".join([before] + names))')"''' + '\n'

PINNED_DASHBOARD = r'''name: oc-sandbox dashboard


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
    timeout-minutes: 20
    permissions:
      contents: read
    env:
      GIT_CONFIG_NOSYSTEM: '1'
      HEAD: ${{ github.sha }}
      BASE: ${{ github.event.pull_request.base.sha }}
    steps:
      - name: Check out the merge commit into head
        uses: actions/checkout@<SHA> # <TAG>
        with:
          ref: ${{ github.sha }}
          path: head
          fetch-depth: 2
          persist-credentials: false
      - name: Check out the base commit into base
        uses: actions/checkout@<SHA> # <TAG>
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          path: base
          persist-credentials: false
      - name: Assert the merge commit and its first parent
        run: |
          [[ "$(git -C head rev-parse --verify HEAD)" == "$HEAD" && "$(git -C head rev-parse --verify HEAD^1)" == "$BASE" && "$(git -C base rev-parse --verify HEAD)" == "$BASE" ]] || { printf 'The merge commit or its first parent is not the expected one (the base moved): push again, or close and reopen the pull request\n'; exit 1; }
      - name: Judge agent-config from base
        if: ${{ hashFiles('base/.github/workflows/dashboard.yml') != '' }}
        run: /usr/bin/python3 -I -B base/tools/dashboard/gate.py agent-config --repo head --rev "$HEAD"
      - name: Judge agent-config from head in the bootstrap pull request
        if: ${{ hashFiles('base/.github/workflows/dashboard.yml') == '' }}
        run: |
          if git -C base cat-file -e HEAD:.github/workflows/dashboard.yml; then exit 1; fi
          /usr/bin/python3 -I -B head/tools/dashboard/gate.py agent-config --repo head --rev "$HEAD"
      - name: Judge exact-pins from base
        if: ${{ hashFiles('base/.github/workflows/dashboard.yml') != '' }}
        run: /usr/bin/python3 -I -B base/tools/dashboard/gate.py exact-pins --repo head --rev "$HEAD"
      - name: Judge exact-pins from head in the bootstrap pull request
        if: ${{ hashFiles('base/.github/workflows/dashboard.yml') == '' }}
        run: |
          if git -C base cat-file -e HEAD:.github/workflows/dashboard.yml; then exit 1; fi
          /usr/bin/python3 -I -B head/tools/dashboard/gate.py exact-pins --repo head --rev "$HEAD"
      - name: Judge workflow-pin from base
        if: ${{ hashFiles('base/.github/workflows/dashboard.yml') != '' }}
        env:
          GH_TOKEN: ${{ github.token }}
        run: /usr/bin/python3 -I -B base/tools/dashboard/gate.py workflow-pin --repo head --rev "$HEAD"
      - name: Judge workflow-pin from head in the bootstrap pull request
        if: ${{ hashFiles('base/.github/workflows/dashboard.yml') == '' }}
        run: |
          if git -C base cat-file -e HEAD:.github/workflows/dashboard.yml; then exit 1; fi
          /usr/bin/python3 -I -B head/tools/dashboard/gate.py workflow-pin --repo head --rev "$HEAD" --no-tag-lookup
      - name: Judge register from base
        if: ${{ hashFiles('base/.github/workflows/dashboard.yml') != '' }}
        run: /usr/bin/python3 -I -B base/tools/dashboard/gate.py register --repo head --rev "$HEAD"
      - name: Judge register from head in the bootstrap pull request
        if: ${{ hashFiles('base/.github/workflows/dashboard.yml') == '' }}
        run: |
          if git -C base cat-file -e HEAD:.github/workflows/dashboard.yml; then exit 1; fi
          /usr/bin/python3 -I -B head/tools/dashboard/gate.py register --repo head --rev "$HEAD"
      - name: Judge svelte-docs from base
        if: ${{ hashFiles('base/.github/workflows/dashboard.yml') != '' }}
        run: /usr/bin/python3 -I -B base/tools/dashboard/gate.py svelte-docs --repo head --base-rev "$BASE" --rev "$HEAD" --summary "$GITHUB_STEP_SUMMARY"
      - name: Judge svelte-docs from head in the bootstrap pull request
        if: ${{ hashFiles('base/.github/workflows/dashboard.yml') == '' }}
        run: |
          if git -C base cat-file -e HEAD:.github/workflows/dashboard.yml; then exit 1; fi
          /usr/bin/python3 -I -B head/tools/dashboard/gate.py svelte-docs --repo head --base-rev "$BASE" --rev "$HEAD" --summary "$GITHUB_STEP_SUMMARY"
      - name: Judge plan from base
        if: ${{ hashFiles('base/.github/workflows/dashboard.yml') != '' }}
        run: /usr/bin/python3 -I -B base/tools/dashboard/gate.py plan --repo head --base-rev "$BASE" --rev "$HEAD"
      - name: Judge plan from head in the bootstrap pull request
        if: ${{ hashFiles('base/.github/workflows/dashboard.yml') == '' }}
        run: |
          if git -C base cat-file -e HEAD:.github/workflows/dashboard.yml; then exit 1; fi
          /usr/bin/python3 -I -B head/tools/dashboard/gate.py plan --repo head --base-rev "$BASE" --rev "$HEAD"
      - name: Record the plan in the summary and in a private file
        run: |
          src=base
          if ! git -C base cat-file -e HEAD:.github/workflows/dashboard.yml; then src=head; fi
          /usr/bin/python3 -I -B "$src/tools/dashboard/gate.py" plan --repo head --base-rev "$BASE" --rev "$HEAD" --summary "$GITHUB_STEP_SUMMARY" --output "$RUNNER_TEMP/plan.env"
      - name: Copy the lock review inputs out of the git objects
        run: |
          dir="$RUNNER_TEMP/lock-files"
          mkdir -p "$dir/head" "$dir/base"
          for name in package.json package-lock.json package-lock.review.json; do
            if git -C head cat-file -e "$HEAD:apps/dashboard/$name" 2>/dev/null; then
              git -C head cat-file blob "$HEAD:apps/dashboard/$name" > "$dir/head/$name"
            fi
            if git -C base cat-file -e "$BASE:apps/dashboard/$name" 2>/dev/null; then
              git -C base cat-file blob "$BASE:apps/dashboard/$name" > "$dir/base/$name"
            fi
          done
          git -C head cat-file blob "$HEAD:tools/dashboard/review-policy.json" > "$dir/head/review-policy.json"
          if git -C base cat-file -e "$BASE:tools/dashboard/review-policy.json" 2>/dev/null; then
            git -C base cat-file blob "$BASE:tools/dashboard/review-policy.json" > "$dir/base/review-policy.json"
          fi
      - name: Review the lock offline with the base reviewer
        run: |
          today="$(date -u +%F)"
          dir="$RUNNER_TEMP/lock-files"
          src=base
          if ! git -C base cat-file -e HEAD:.github/workflows/dashboard.yml; then
            printf 'Bootstrap pull request: the head reviewer judges itself\n'
            src=head
          fi
          pick() { local name="$1"; if [ -f "$dir/$name" ]; then printf '%s' "$dir/$name"; else printf none; fi; }
          /usr/bin/python3 -I -B "$src/tools/dashboard/lock_review.py" --offline --ci --today "$today" --policy "$dir/head/review-policy.json" --base-policy "$(pick base/review-policy.json)" --lock "$(pick head/package-lock.json)" --stamp "$(pick head/package-lock.review.json)" --package-json "$(pick head/package.json)" --base-lock "$(pick base/package-lock.json)" --base-stamp "$(pick base/package-lock.review.json)" --base-package-json "$(pick base/package.json)"
      - name: Review the lock online with the base reviewer when the dependencies changed
        run: |
          if ! grep -qx 't_dep=true' "$RUNNER_TEMP/plan.env"; then
            printf 'Dependencies unchanged: no online review\n'
            exit 0
          fi
          today="$(date -u +%F)"
          dir="$RUNNER_TEMP/lock-files"
          src=base
          policy="$dir/base/review-policy.json"
          if ! git -C base cat-file -e HEAD:.github/workflows/dashboard.yml; then
            printf 'Bootstrap pull request: the head reviewer judges itself\n'
            src=head
            policy="$dir/head/review-policy.json"
          fi
          pick() { local name="$1"; if [ -f "$dir/$name" ]; then printf '%s' "$dir/$name"; else printf none; fi; }
          /usr/bin/python3 -I -B "$src/tools/dashboard/lock_review.py" --online --ci --today "$today" --policy "$dir/head/review-policy.json" --base-policy "$policy" --lock "$(pick head/package-lock.json)" --stamp "$(pick head/package-lock.review.json)" --package-json "$(pick head/package.json)" --base-lock "$(pick base/package-lock.json)" --base-stamp "$(pick base/package-lock.review.json)" --base-package-json "$(pick base/package.json)"
      - name: Review the lock with the head reviewer when the reviewer or the policy changed
        run: |
          if ! git -C base cat-file -e HEAD:.github/workflows/dashboard.yml; then
            printf 'Bootstrap pull request: the head reviewer already ran as the only reviewer\n'
            exit 0
          fi
          script_changed=no
          policy_changed=no
          if [ "$(git -C head rev-parse "$HEAD:tools/dashboard/lock_review.py")" != "$(git -C base rev-parse "$BASE:tools/dashboard/lock_review.py" 2>/dev/null || printf none)" ]; then script_changed=yes; fi
          if [ "$(git -C head rev-parse "$HEAD:tools/dashboard/review-policy.json")" != "$(git -C base rev-parse "$BASE:tools/dashboard/review-policy.json" 2>/dev/null || printf none)" ]; then policy_changed=yes; fi
          if [ "$script_changed" = no ] && [ "$policy_changed" = no ]; then
            printf 'Reviewer and policy unchanged\n'
            exit 0
          fi
          today="$(date -u +%F)"
          dir="$RUNNER_TEMP/lock-files"
          pick() { local name="$1"; if [ -f "$dir/$name" ]; then printf '%s' "$dir/$name"; else printf none; fi; }
          /usr/bin/python3 -I -B head/tools/dashboard/lock_review.py --offline --ci --today "$today" --policy "$dir/head/review-policy.json" --base-policy "$(pick base/review-policy.json)" --lock "$(pick head/package-lock.json)" --stamp "$(pick head/package-lock.review.json)" --package-json "$(pick head/package.json)" --base-lock "$(pick base/package-lock.json)" --base-stamp "$(pick base/package-lock.review.json)" --base-package-json "$(pick base/package.json)"
          if [ "$script_changed" = yes ] && grep -qx 't_dep=true' "$RUNNER_TEMP/plan.env"; then
            /usr/bin/python3 -I -B head/tools/dashboard/lock_review.py --online --ci --today "$today" --policy "$dir/head/review-policy.json" --base-policy "$dir/base/review-policy.json" --lock "$(pick head/package-lock.json)" --stamp "$(pick head/package-lock.review.json)" --package-json "$(pick head/package.json)" --base-lock "$(pick base/package-lock.json)" --base-stamp "$(pick base/package-lock.review.json)" --base-package-json "$(pick base/package.json)"
          fi
      - name: Validate the toolchain pins from the head
        run: |
          cd head
          flag=''
          if git diff --raw --quiet --no-ext-diff --no-textconv "$BASE" "$HEAD" -- tools/dashboard apps/dashboard; then
            printf 'This pull request touches neither tools/dashboard nor apps/dashboard: a moved tools/ci pin is a notice\n'
            flag='--ci-pin-notice'
          fi
          /usr/bin/python3 -I -B tools/dashboard/toolchain.py validate $flag
      - name: Run the dashboard tool tests from the head
        run: |
          cd head
          /usr/bin/python3 -I -B -m unittest discover -s tools/dashboard/tests -t .

  toolchain-changed:
    needs: gate
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions:
      contents: read
    env:
      GIT_CONFIG_NOSYSTEM: '1'
      HEAD: ${{ github.sha }}
      BASE: ${{ github.event.pull_request.base.sha }}
    steps:
      - name: Check out the merge commit into head
        uses: actions/checkout@<SHA> # <TAG>
        with:
          ref: ${{ github.sha }}
          path: head
          fetch-depth: 2
          persist-credentials: false
      - name: Check out the base commit into base
        uses: actions/checkout@<SHA> # <TAG>
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          path: base
          persist-credentials: false
      - name: Report each toolchain change separately
        run: |
          [[ "$(git -C head rev-parse --verify HEAD)" == "$HEAD" && "$(git -C head rev-parse --verify HEAD^1)" == "$BASE" ]] || { printf 'The merge commit or its first parent is not the expected one (the base moved): push again, or close and reopen the pull request\n'; exit 1; }
          status=0
          if git -C base cat-file -e HEAD:.github/workflows/dashboard.yml; then
            /usr/bin/python3 -I -B base/tools/dashboard/gate.py plan --toolchain-changed --repo head --base-rev "$BASE" --rev "$HEAD" || status=$?
          else
            printf 'Base has no dashboard.yml, so this is the bootstrap pull request and head gate.py judges itself\n'
            /usr/bin/python3 -I -B head/tools/dashboard/gate.py plan --toolchain-changed --repo head --base-rev "$BASE" --rev "$HEAD" || status=$?
          fi
          if [ "$status" -ne 0 ]; then
            printf 'A toolchain change was found: the judgments of the checks job are advisory until a person has read the toolchain diff\n'
          fi
          exit "$status"

  policy-changed:
    needs: gate
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions:
      contents: read
    env:
      GIT_CONFIG_NOSYSTEM: '1'
      HEAD: ${{ github.sha }}
      BASE: ${{ github.event.pull_request.base.sha }}
    steps:
      - name: Check out the merge commit into head
        uses: actions/checkout@<SHA> # <TAG>
        with:
          ref: ${{ github.sha }}
          path: head
          fetch-depth: 2
          persist-credentials: false
      - name: Check out the base commit into base
        uses: actions/checkout@<SHA> # <TAG>
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          path: base
          persist-credentials: false
      - name: Report a widened review policy
        if: ${{ hashFiles('base/.github/workflows/dashboard.yml') != '' }}
        run: /usr/bin/python3 -I -B base/tools/dashboard/gate.py policy-changed --repo head --base-rev "$BASE" --rev "$HEAD"

  checks:
    needs: gate
    runs-on: ubuntu-24.04
    timeout-minutes: 25
    permissions:
      contents: read
    env:
      GIT_CONFIG_NOSYSTEM: '1'
      HEAD: ${{ github.sha }}
      BASE: ${{ github.event.pull_request.base.sha }}
    steps:
      - name: Check out the merge commit into head
        uses: actions/checkout@<SHA> # <TAG>
        with:
          ref: ${{ github.sha }}
          path: head
          fetch-depth: 2
          persist-credentials: false
      - name: Check out the base commit into base
        uses: actions/checkout@<SHA> # <TAG>
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          path: base
          persist-credentials: false
      - name: Judge plan from base
        if: ${{ hashFiles('base/.github/workflows/dashboard.yml') != '' }}
        run: /usr/bin/python3 -I -B base/tools/dashboard/gate.py plan --repo head --base-rev "$BASE" --rev "$HEAD"
      - name: Assert the merge commit and write the plan to a private file
        run: |
          [[ "$(git -C head rev-parse --verify HEAD)" == "$HEAD" && "$(git -C head rev-parse --verify HEAD^1)" == "$BASE" && "$(git -C base rev-parse --verify HEAD)" == "$BASE" ]] || { printf 'The merge commit or its first parent is not the expected one (the base moved): push again, or close and reopen the pull request\n'; exit 1; }
          src=base
          if ! git -C base cat-file -e HEAD:.github/workflows/dashboard.yml; then
            printf 'Base has no dashboard.yml, so this is the bootstrap pull request and head gate.py computes the plan\n'
            src=head
          fi
          /usr/bin/python3 -I -B "$src/tools/dashboard/gate.py" plan --repo head --base-rev "$BASE" --rev "$HEAD" --output "$RUNNER_TEMP/plan.env"
      - name: Build the userspace image
        run: |
          src=head
          if git -C base cat-file -e HEAD:.github/workflows/dashboard.yml && [ "$(git -C base rev-parse HEAD:tools/dashboard/images 2>/dev/null || printf none)" = "$(git -C head rev-parse "$HEAD:tools/dashboard/images")" ] && [ "$(git -C base rev-parse HEAD:tools/dashboard/images.lock 2>/dev/null || printf none)" = "$(git -C head rev-parse "$HEAD:tools/dashboard/images.lock")" ]; then
            src=base
          fi
          if [ "$src" = head ]; then
            printf 'The image files come from the head (the base lacks them or they differ): the toolchain-changed job reports it\n'
          fi
          build_line="$(/usr/bin/python3 -I -B "$src/tools/dashboard/images.py" build-args userspace)"
          read -r -a build_args <<< "$build_line"
          mkdir "$RUNNER_TEMP/image-context" "$RUNNER_TEMP/record"
          timeout --signal=KILL 1200 docker build --file "$src/tools/dashboard/images/Containerfile.userspace" --tag dashboard-userspace:ci "${build_args[@]}" "$RUNNER_TEMP/image-context"
          docker images --no-trunc --quiet dashboard-userspace:ci
          timeout --signal=KILL 120 docker run --rm --label dashboard-run=$GITHUB_RUN_ID --network=none --cap-drop=all --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,size=64m --pids-limit 64 --memory 256m --user "$(id -u):$(id -g)" -v "$RUNNER_TEMP/record:/out" dashboard-userspace:ci /bin/cp /usr/share/oc-dashboard/build-record /out/build-record
          /usr/bin/python3 -I -B "$src/tools/dashboard/images.py" check-record userspace "$RUNNER_TEMP/record/build-record"
      - name: Provision the pinned Node
        run: |
          src=base
          if ! git -C base cat-file -e HEAD:.github/workflows/dashboard.yml; then
            src=head
          fi
          for name in toolchain.py mise.toml mise.lock; do
            if [ "$(git -C head rev-parse "$HEAD:tools/dashboard/$name")" != "$(git -C base rev-parse "HEAD:tools/dashboard/$name" 2>/dev/null || printf none)" ]; then
              src=head
            fi
          done
          if [ "$src" = head ]; then
            printf 'The head toolchain files differ from the base: the judgments of this job are advisory, read the toolchain diff\n'
          fi
          printf '%s\n' "$src" > "$RUNNER_TEMP/toolchain-source"
          node_want="$(sed -n "s/^[N]ODE_VERSION = '\([0-9][0-9.]*\)'$/\1/p" "$src/tools/dashboard/toolchain.py")"
          [[ -n "$node_want" ]]
          timeout --signal=KILL 600 /usr/bin/python3 -I -B "$src/tools/dashboard/toolchain.py" provision node --github-path --into "$RUNNER_TEMP/toolchain/installs/node/$node_want"
      - name: Assert the provisioned Node and npm
        run: |
          src="$(cat "$RUNNER_TEMP/toolchain-source")"
          node_want="$(sed -n "s/^[N]ODE_VERSION = '\([0-9][0-9.]*\)'$/\1/p" "$src/tools/dashboard/toolchain.py")"
          npm_want="$(sed -n "s/^NPM_VERSION = '\([0-9][0-9.]*\)'$/\1/p" "$src/tools/dashboard/toolchain.py")"
          [[ -n "$node_want" && -n "$npm_want" ]]
          node_path="$(command -v node)"
          npm_path="$(command -v npm)"
          case "$node_path" in "$RUNNER_TEMP"/*) ;; *) printf 'node is not under RUNNER_TEMP: %s\n' "$node_path"; exit 1 ;; esac
          case "$npm_path" in "$RUNNER_TEMP"/*) ;; *) printf 'npm is not under RUNNER_TEMP: %s\n' "$npm_path"; exit 1 ;; esac
          [[ "$(node --version)" == "v$node_want" ]]
          [[ "$(npm --version)" == "$npm_want" ]]
          if env | grep -q -E '^(NODE_|npm_config_)'; then
            printf 'A NODE_ or npm_config_ variable is set in the job environment\n'
            exit 1
          fi
          tool_dir="$(dirname "$(dirname "$node_path")")"
          [[ "$tool_dir" == "$RUNNER_TEMP/toolchain/installs/node/$node_want" && -x "$tool_dir/bin/node" ]]
          ln -s "$tool_dir" "$RUNNER_TEMP/node"
          ln -s "$tool_dir" "$RUNNER_TEMP/node-rcheck"
          mkdir "$RUNNER_TEMP/pins"
          printf '%s\n' "$node_want" > "$RUNNER_TEMP/pins/node"
          printf '%s\n' "$npm_want" > "$RUNNER_TEMP/pins/npm"
          cat > "$RUNNER_TEMP/pins/check-versions.js" <<'JS'
          const fs = require("fs");
          const want = fs.readFileSync("/pins/node", "utf8").trim();
          const npmWant = fs.readFileSync("/pins/npm", "utf8").trim();
          const npmHave = JSON.parse(fs.readFileSync("/opt/node/lib/node_modules/npm/package.json", "utf8")).version;
          if (process.version !== "v" + want || npmHave !== npmWant) {
            console.error("node " + process.version + " and npm " + npmHave + " are not the pins v" + want + " and " + npmWant);
            process.exit(1);
          }
          console.log("node " + process.version + " and npm " + npmHave);
          JS
          : > "$RUNNER_TEMP/npmrc-user"
          : > "$RUNNER_TEMP/npmrc-global"
          printf 'Node v%s and npm %s under %s\n' "$node_want" "$npm_want" "$tool_dir"
      - name: Re-resolve the lock with the base toolchain and run the dependency tree check
        if: ${{ hashFiles('head/apps/dashboard/package.json') != '' }}
        run: |
          if ! grep -qx 't_dep=true' "$RUNNER_TEMP/plan.env"; then
            printf 'The dependencies are unchanged: no resolution check\n'
            exit 0
          fi
          src=base
          if ! git -C base cat-file -e HEAD:.github/workflows/dashboard.yml; then
            src=head
          fi
          bump=no
          if grep -qx 'node_bump=true' "$RUNNER_TEMP/plan.env"; then
            printf 'Node or npm bump: the resolution check runs with the base toolchain\n'
            base_node_want="$(sed -n "s/^[N]ODE_VERSION = '\([0-9][0-9.]*\)'$/\1/p" base/tools/dashboard/toolchain.py)"
            base_npm_want="$(sed -n "s/^NPM_VERSION = '\([0-9][0-9.]*\)'$/\1/p" base/tools/dashboard/toolchain.py)"
            [[ -n "$base_node_want" && -n "$base_npm_want" ]]
            base_tool_dir="$RUNNER_TEMP/toolchain-base/installs/node/$base_node_want"
            timeout --signal=KILL 600 /usr/bin/python3 -I -B base/tools/dashboard/toolchain.py provision node --into "$base_tool_dir"
            [[ -x "$base_tool_dir/bin/node" ]]
            [[ "$("$base_tool_dir/bin/node" "$base_tool_dir/bin/npm" --version)" == "$base_npm_want" ]]
            ln -sfn "$base_tool_dir" "$RUNNER_TEMP/node-rcheck"
            bump=yes
          fi
          stamp_values="$(git -C head cat-file blob "$HEAD:apps/dashboard/package-lock.review.json" | /usr/bin/python3 -I -B -c 'import json, re, sys; stamp = json.load(sys.stdin); before = stamp["before"]; names = stamp["exclude_values"]; assert re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T00:00:00Z", before) and all(re.fullmatch(r"(@[a-z0-9._~-]+/)?[a-z0-9._~-]+", name) for name in names); print("\n".join([before] + names))')"
          mapfile -t stamp_lines <<< "$stamp_values"
          before="${stamp_lines[0]}"
          mkdir -p "$RUNNER_TEMP/rcheck/resolve" "$RUNNER_TEMP/rcheck/candidate"
          for name in package.json .npmrc package-lock.json; do
            git -C head cat-file blob "$HEAD:apps/dashboard/$name" > "$RUNNER_TEMP/rcheck/resolve/$name"
            git -C head cat-file blob "$HEAD:apps/dashboard/$name" > "$RUNNER_TEMP/rcheck/candidate/$name"
          done
          # The values of the stamp (validated above) reach npm as lines appended to the scratch copy of .npmrc, so that the
          # docker lines below are fixed text. The project .npmrc outranks the user and global files, and a later line wins.
          # After both appends, the python line compares the two scratch files with the bytes expected (the head's file, then the lines of the
          # stamp). That holds the structure of the appends (a changed or added printf, or another target file, fails it). It builds the
          # expected bytes from the same values, so it does not judge them: the validator above is what stops a CR, a newline, an equals sign
          # or any other bad character in a value, so that no value can add another key.
          {
            printf '\n'
            printf 'before=%s\n' "$before"
            for name in "${stamp_lines[@]:1}"; do
              printf 'min-release-age-exclude[]=%s\n' "$name"
            done
            if [ "$bump" = yes ]; then
              printf 'engine-strict=false\n'
            fi
          } >> "$RUNNER_TEMP/rcheck/resolve/.npmrc"
          if [ "$bump" = yes ]; then
            printf '\nengine-strict=false\n' >> "$RUNNER_TEMP/rcheck/candidate/.npmrc"
          fi
          git -C head cat-file blob "$HEAD:apps/dashboard/.npmrc" | /usr/bin/python3 -I -B -c 'import sys; root, bump, before = sys.argv[1:4]; names = sys.argv[4:]; orig = sys.stdin.buffer.read(); tail = b"engine-strict=false\n" if bump == "yes" else b""; resolve = orig + b"\nbefore=" + before.encode() + b"\n" + b"".join(b"min-release-age-exclude[]=" + n.encode() + b"\n" for n in names) + tail; candidate = orig + (b"\n" + tail if tail else b""); sys.exit(None if open(root + "/resolve/.npmrc", "rb").read() == resolve and open(root + "/candidate/.npmrc", "rb").read() == candidate else "the scratch .npmrc is not the expected bytes")' "$RUNNER_TEMP/rcheck" "$bump" "$before" "${stamp_lines[@]:1}"
          resolve() {
            timeout --signal=KILL 600 docker run --rm --label dashboard-run=$GITHUB_RUN_ID --cap-drop=all --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,size=2g --pids-limit 1024 --memory 4g --user "$(id -u):$(id -g)" -v "$RUNNER_TEMP/node-rcheck:/opt/node:ro" -v "$RUNNER_TEMP/rcheck:/work" -v "$RUNNER_TEMP/npmrc-user:/npmrc/user:ro" -v "$RUNNER_TEMP/npmrc-global:/npmrc/global:ro" -w /work/resolve -e PATH=/opt/node/bin:/usr/bin:/bin -e HOME=/tmp/home -e npm_config_cache=/tmp/npm-cache -e npm_config_userconfig=/npmrc/user -e npm_config_globalconfig=/npmrc/global -e npm_config_registry=https://registry.npmjs.org/ -e npm_config_ignore_scripts=true -e npm_config_replace_registry_host=never dashboard-userspace:ci npm install --package-lock-only --workspaces=false --ignore-scripts --no-audit --no-fund
          }
          tree_check() {
            timeout --signal=KILL 600 docker run --rm --label dashboard-run=$GITHUB_RUN_ID --cap-drop=all --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,size=2g --pids-limit 1024 --memory 4g --user "$(id -u):$(id -g)" -v "$RUNNER_TEMP/node-rcheck:/opt/node:ro" -v "$RUNNER_TEMP/rcheck:/work" -v "$RUNNER_TEMP/npmrc-user:/npmrc/user:ro" -v "$RUNNER_TEMP/npmrc-global:/npmrc/global:ro" -w /work/candidate -e PATH=/opt/node/bin:/usr/bin:/bin -e HOME=/tmp/home -e npm_config_cache=/tmp/npm-cache -e npm_config_userconfig=/npmrc/user -e npm_config_globalconfig=/npmrc/global -e npm_config_registry=https://registry.npmjs.org/ -e npm_config_ignore_scripts=true -e npm_config_replace_registry_host=never dashboard-userspace:ci npm ls --all --package-lock-only --workspaces=false
          }
          resolve
          ls_status=0
          tree_check || ls_status=$?
          /usr/bin/python3 -I -B "$src/tools/dashboard/lock_review.py" --r-check --ci --lock "$RUNNER_TEMP/rcheck/candidate/package-lock.json" --reresolved "$RUNNER_TEMP/rcheck/resolve/package-lock.json" --ls-status "$ls_status"
      - name: Install into a scratch directory and verify the tree
        if: ${{ hashFiles('head/apps/dashboard/package.json') != '' }}
        run: |
          src=base
          if ! git -C base cat-file -e HEAD:.github/workflows/dashboard.yml; then
            src=head
          fi
          mkdir "$RUNNER_TEMP/inst"
          for name in package.json .npmrc package-lock.json; do
            git -C head cat-file blob "$HEAD:apps/dashboard/$name" > "$RUNNER_TEMP/inst/$name"
          done
          install_tree() {
            timeout --signal=KILL 600 docker run --rm --label dashboard-run=$GITHUB_RUN_ID --cap-drop=all --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,size=2g --pids-limit 1024 --memory 4g --user "$(id -u):$(id -g)" -v "$RUNNER_TEMP/node:/opt/node:ro" -v "$RUNNER_TEMP/inst:/work" -v "$RUNNER_TEMP/npmrc-user:/npmrc/user:ro" -v "$RUNNER_TEMP/npmrc-global:/npmrc/global:ro" -w /work -e PATH=/opt/node/bin:/usr/bin:/bin -e HOME=/tmp/home -e npm_config_cache=/tmp/npm-cache -e npm_config_userconfig=/npmrc/user -e npm_config_globalconfig=/npmrc/global -e npm_config_registry=https://registry.npmjs.org/ -e npm_config_ignore_scripts=true -e npm_config_replace_registry_host=never dashboard-userspace:ci npm ci --workspaces=false --ignore-scripts --no-audit --no-fund
          }
          audit_signatures() {
            timeout --signal=KILL 600 docker run --rm --label dashboard-run=$GITHUB_RUN_ID --cap-drop=all --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,size=2g --pids-limit 1024 --memory 4g --user "$(id -u):$(id -g)" -v "$RUNNER_TEMP/node:/opt/node:ro" -v "$RUNNER_TEMP/inst:/work" -v "$RUNNER_TEMP/npmrc-user:/npmrc/user:ro" -v "$RUNNER_TEMP/npmrc-global:/npmrc/global:ro" -w /work -e PATH=/opt/node/bin:/usr/bin:/bin -e HOME=/tmp/home -e npm_config_cache=/tmp/npm-cache -e npm_config_userconfig=/npmrc/user -e npm_config_globalconfig=/npmrc/global -e npm_config_registry=https://registry.npmjs.org/ -e npm_config_ignore_scripts=true -e npm_config_replace_registry_host=never dashboard-userspace:ci npm audit signatures --workspaces=false
          }
          install_tree
          git -C head cat-file blob "$HEAD:apps/dashboard/package-lock.json" | cmp - "$RUNNER_TEMP/inst/package-lock.json"
          git -C head cat-file blob "$HEAD:apps/dashboard/package.json" | cmp - "$RUNNER_TEMP/inst/package.json"
          /usr/bin/python3 -I -B "$src/tools/dashboard/gate.py" tree-inventory --root "$RUNNER_TEMP/inst" --lock "$RUNNER_TEMP/inst/package-lock.json" --manifest-out "$RUNNER_TEMP/inventory.json"
          audit_status=0
          audit_signatures > "$RUNNER_TEMP/audit.txt" || audit_status=$?
          cat "$RUNNER_TEMP/audit.txt"
          /usr/bin/python3 -I -B - "$audit_status" "$RUNNER_TEMP/audit.txt" "$RUNNER_TEMP/inventory.json" <<'PYEOF'
          import json
          import re
          import sys
          status, audit_path, inventory_path = int(sys.argv[1]), sys.argv[2], sys.argv[3]
          text = open(audit_path, encoding="utf-8", errors="replace").read()
          manifest = json.load(open(inventory_path, encoding="utf-8"))
          package_json = re.compile(r"node_modules/(?:@[^/]+/[^/]+|[^/@][^/]*)(?:/node_modules/(?:@[^/]+/[^/]+|[^/@][^/]*))*/package\.json")
          installed = sum(1 for e in manifest["entries"] if e.get("type") == "file" and package_json.fullmatch(e["path"]))
          audited = re.search(r"audited ([0-9]+) packages?", text)
          verified = re.search(r"([0-9]+) packages? ha(?:s|ve) verified registry signatures", text)
          problems = []
          if status != 0:
              problems.append("the audit exited %d" % status)
          if not audited or int(audited.group(1)) != installed:
              problems.append("the audited count is not the %d installed packages" % installed)
          if not verified or not audited or verified.group(1) != audited.group(1):
              problems.append("the verified count is not the audited count")
          if re.search(r"invalid|missing registry signature", text):
              problems.append("invalid or missing signatures were reported")
          if problems:
              print("FAIL signatures: " + "; ".join(problems))
              sys.exit(1)
          print("OK %d installed packages audited and verified" % installed)
          PYEOF
      - name: Assemble the application copy outside the checkout
        if: ${{ hashFiles('head/apps/dashboard/package.json') != '' }}
        run: |
          src=base
          if ! git -C base cat-file -e HEAD:.github/workflows/dashboard.yml; then
            src=head
          fi
          app="$RUNNER_TEMP/app"
          mkdir "$app"
          git -C head archive --format=tar "$HEAD:apps/dashboard" | /usr/bin/python3 -I -B -c 'import sys, tarfile; tarfile.open(fileobj=sys.stdin.buffer, mode="r|").extractall(sys.argv[1], filter="data")' "$app"
          tar --create --file - --directory "$RUNNER_TEMP/inst" node_modules | tar --extract --file - --directory "$app" --no-same-owner
          /usr/bin/python3 -I -B "$src/tools/dashboard/gate.py" tree-inventory --root "$app" --lock "$RUNNER_TEMP/inst/package-lock.json" --manifest-out "$RUNNER_TEMP/inventory-copy.json"
          cmp "$RUNNER_TEMP/inventory.json" "$RUNNER_TEMP/inventory-copy.json"
          (cd "$app" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum) > "$RUNNER_TEMP/manifest"
          printf 'Application copy assembled, %s files hashed\n' "$(wc -l < "$RUNNER_TEMP/manifest")"
      - name: Write the extra-files check and the list of paths of the copy
        if: ${{ hashFiles('head/apps/dashboard/package.json') != '' }}
        run: |
          # The copy is complete here and no container has touched it. entries lists every path of it (files,
          # directories, links, dot-files); the manifest lists the regular files only, because sha256sum can
          # hold nothing else. The script below runs later in a read-only container with no network.
          (cd "$RUNNER_TEMP/app" && find . -mindepth 1 | LC_ALL=C sort) > "$RUNNER_TEMP/pins/entries"
          cat > "$RUNNER_TEMP/pins/extra-files.sh" <<'SH'
          # Fails when /app holds a path that /pins/entries does not list. Outputs of the package-code steps
          # (.svelte-kit and the tool caches under node_modules) are the only paths left out.
          set -eu
          export LC_ALL=C
          app=${EXTRA_FILES_APP:-/app}
          pins=${EXTRA_FILES_PINS:-/pins}
          manifest=${EXTRA_FILES_MANIFEST:-/manifest}
          tmp=${EXTRA_FILES_TMP:-/tmp}
          cd "$app"
          list() { find . -mindepth 1 \( -path ./.svelte-kit -o -path ./node_modules/.vite -o -path ./node_modules/.vite-temp -o -path ./node_modules/.cache \) -prune -o -print"${1:-}"; }
          list > "$tmp/actual.raw"
          list 0 > "$tmp/actual.nul"
          lines=$(wc -l < "$tmp/actual.raw")
          nuls=$(tr -cd '\000' < "$tmp/actual.nul" | wc -c)
          [ "$lines" -eq "$nuls" ] || { echo 'a path of the copy holds a newline'; exit 1; }
          sort "$tmp/actual.raw" > "$tmp/actual"
          sort "$pins/entries" > "$tmp/expected"
          [ -s "$tmp/expected" ] && [ -s "$tmp/actual" ] || { echo 'empty path list'; exit 1; }
          cut -c67- "$manifest" | sort > "$tmp/files"
          [ -s "$tmp/files" ] || { echo 'empty manifest'; exit 1; }
          missing=$(comm -13 "$tmp/expected" "$tmp/files")
          [ -z "$missing" ] || { echo 'manifest paths that are not entries:'; echo "$missing" | head -n 20; exit 1; }
          extra=$(comm -13 "$tmp/expected" "$tmp/actual")
          [ -z "$extra" ] || { echo 'paths added to the copy:'; echo "$extra" | head -n 20; exit 1; }
          echo 'the copy holds no path outside the list'
          SH
      - name: Check Node and npm inside the image
        if: ${{ hashFiles('head/apps/dashboard/package.json') != '' }}
        run: timeout --signal=KILL 120 docker run --rm --label dashboard-run=$GITHUB_RUN_ID --network=none --cap-drop=all --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,size=64m --pids-limit 256 --memory 512m --user "$(id -u):$(id -g)" -v "$RUNNER_TEMP/node:/opt/node:ro" -v "$RUNNER_TEMP/pins:/pins:ro" -e PATH=/opt/node/bin:/usr/bin:/bin dashboard-userspace:ci /opt/node/bin/node /pins/check-versions.js
      - name: Package code svelte-kit sync with no network
        if: ${{ hashFiles('head/apps/dashboard/package.json') != '' }}
        run: timeout --signal=KILL 600 docker run --rm --label dashboard-run=$GITHUB_RUN_ID --network=none --cap-drop=all --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,size=2g --pids-limit 1024 --memory 4g --user "$(id -u):$(id -g)" -v "$RUNNER_TEMP/node:/opt/node:ro" -v "$RUNNER_TEMP/app:/app" -w /app -e PATH=/opt/node/bin:/usr/bin:/bin -e HOME=/tmp/home dashboard-userspace:ci node_modules/.bin/svelte-kit sync
      - name: Package code lint with no network
        if: ${{ hashFiles('head/apps/dashboard/package.json') != '' }}
        run: timeout --signal=KILL 600 docker run --rm --label dashboard-run=$GITHUB_RUN_ID --network=none --cap-drop=all --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,size=2g --pids-limit 1024 --memory 4g --user "$(id -u):$(id -g)" -v "$RUNNER_TEMP/node:/opt/node:ro" -v "$RUNNER_TEMP/app:/app" -w /app -e PATH=/opt/node/bin:/usr/bin:/bin -e HOME=/tmp/home dashboard-userspace:ci npm run lint --workspaces=false
      - name: Package code type check with no network
        if: ${{ hashFiles('head/apps/dashboard/package.json') != '' }}
        run: timeout --signal=KILL 600 docker run --rm --label dashboard-run=$GITHUB_RUN_ID --network=none --cap-drop=all --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,size=2g --pids-limit 1024 --memory 4g --user "$(id -u):$(id -g)" -v "$RUNNER_TEMP/node:/opt/node:ro" -v "$RUNNER_TEMP/app:/app" -w /app -e PATH=/opt/node/bin:/usr/bin:/bin -e HOME=/tmp/home dashboard-userspace:ci npm run check --workspaces=false
      - name: Package code server tests with no network
        if: ${{ hashFiles('head/apps/dashboard/package.json') != '' }}
        run: timeout --signal=KILL 900 docker run --rm --label dashboard-run=$GITHUB_RUN_ID --network=none --cap-drop=all --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,size=2g --pids-limit 1024 --memory 4g --user "$(id -u):$(id -g)" -v "$RUNNER_TEMP/node:/opt/node:ro" -v "$RUNNER_TEMP/app:/app" -w /app -e PATH=/opt/node/bin:/usr/bin:/bin -e HOME=/tmp/home dashboard-userspace:ci node_modules/.bin/vitest run --project server
      - name: Hygiene check of the application copy in a read-only container
        if: ${{ hashFiles('head/apps/dashboard/package.json') != '' }}
        run: timeout --signal=KILL 300 docker run --rm --label dashboard-run=$GITHUB_RUN_ID --network=none --cap-drop=all --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,size=64m --pids-limit 256 --memory 512m --user "$(id -u):$(id -g)" -v "$RUNNER_TEMP/app:/app:ro" -v "$RUNNER_TEMP/manifest:/manifest:ro" -w /app dashboard-userspace:ci /usr/bin/sha256sum --check --quiet /manifest
      - name: Check that the copy holds no path outside the list
        if: ${{ hashFiles('head/apps/dashboard/package.json') != '' }}
        run: timeout --signal=KILL 300 docker run --rm --label dashboard-run=$GITHUB_RUN_ID --network=none --cap-drop=all --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,size=64m --pids-limit 256 --memory 512m --user "$(id -u):$(id -g)" -v "$RUNNER_TEMP/app:/app:ro" -v "$RUNNER_TEMP/manifest:/manifest:ro" -v "$RUNNER_TEMP/pins:/pins:ro" dashboard-userspace:ci /bin/sh /pins/extra-files.sh
      - name: Remove the containers of this run
        if: always()
        run: /usr/bin/docker ps -aq --filter label=dashboard-run=$GITHUB_RUN_ID | /usr/bin/xargs -r /usr/bin/docker rm -f

  required:
    name: oc-sandbox dashboard / required
    needs: [gate, checks]
    if: always()
    runs-on: ubuntu-24.04
    timeout-minutes: 2
    permissions: {}
    steps:
      - name: Require the gate and checks jobs to succeed
        env:
          GATE_RESULT: ${{ needs.gate.result }}
          CHECKS_RESULT: ${{ needs.checks.result }}
        run: |
          printf 'Gate %s, checks %s\n' "$GATE_RESULT" "$CHECKS_RESULT"
          [[ "$GATE_RESULT" == success && "$CHECKS_RESULT" == success ]]
'''

PINNED_TRUSTED = r'''name: oc-sandbox dashboard-trusted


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
        uses: actions/checkout@<SHA> # <TAG>
        with:
          ref: ${{ github.sha }}
          persist-credentials: false
          fetch-depth: 0
      - name: Test-merge the head into main as objects and judge the merge
        run: |
          test "$(git rev-parse HEAD)" = "$MAIN_SHA"
          git fetch --no-tags --no-recurse-submodules origin "pull/$PR_NUMBER/head"
          test "$(git rev-parse FETCH_HEAD)" = "$PR_HEAD_SHA"
          printf 'judged pr_head=%s base=%s\n' "$(git rev-parse FETCH_HEAD)" "$(git rev-parse HEAD)"
          MERGE_TREE="$(git merge-tree --write-tree --no-messages "$MAIN_SHA" "$PR_HEAD_SHA")"
          MERGE_SHA="$(git commit-tree "$MERGE_TREE" -p "$MAIN_SHA" -p "$PR_HEAD_SHA" -m test-merge)"
          /usr/bin/python3 -I -B tools/dashboard/gate.py agent-config --rev "$MERGE_SHA"
          /usr/bin/python3 -I -B tools/dashboard/gate.py exact-pins --rev "$MERGE_SHA"
          /usr/bin/python3 -I -B tools/dashboard/gate.py workflow-pin --rev "$MERGE_SHA" --no-tag-lookup
          /usr/bin/python3 -I -B tools/dashboard/gate.py register --rev "$MERGE_SHA"
          /usr/bin/python3 -I -B tools/dashboard/gate.py svelte-docs --base-rev "$MAIN_SHA" --rev "$MERGE_SHA" --summary "$GITHUB_STEP_SUMMARY"
          /usr/bin/python3 -I -B tools/dashboard/gate.py plan --base-rev "$MAIN_SHA" --rev "$MERGE_SHA"
          /usr/bin/python3 -I -B tools/dashboard/gate.py lock-review --base-rev "$MAIN_SHA" --rev "$MERGE_SHA"
'''


STAMP_VALIDATOR_PROGRAM = (
    'import json, re, sys; stamp = json.load(sys.stdin); before = stamp["before"]; names = stamp["exclude_values"]; '
    'assert re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T00:00:00Z", before) and all(re.fullmatch(r"(@[a-z0-9._~-]+/)?[a-z0-9._~-]+", name) for name in names); '
    'print("\\n".join([before] + names))')
MISSING = object()


def unmask(text):
    """A template with the masked checkout slot filled by main's pin (the way the pinned text is read)."""
    return text.replace('actions/checkout@<SHA> # <TAG>', 'actions/checkout@%s # %s' % (gate.CHECKOUT_PIN[1], gate.CHECKOUT_PIN[2]))


def pinned_doc(pinned):
    return gate.parse_yaml(unmask(pinned))


class _NotStrictlyComparable(Exception):
    pass


def _strict_key(value):
    """A canonical, hashable key of a parsed YAML value in which the type is part of every node, so that Python's `0 == False`, `1 == True` and
    `1 == 1.0` never make two values equal at any depth: inside lists, tuples, sets and mapping keys as well. The key of a mapping or a set
    ignores order, the key of a list or a tuple keeps it. Only `dict`, `list`, `tuple`, `set`, `frozenset`, `str`, `int`, `bool` and `None` have a
    key (exact types, so a subclass such as `OrderedDict` has none); anything else raises, and `same_value` answers False for it."""
    kind = type(value)
    if kind in (str, int, bool, type(None)):
        return (kind.__name__, value)
    if kind in (list, tuple):
        return (kind.__name__, tuple(_strict_key(item) for item in value))
    if kind in (set, frozenset):
        return (kind.__name__, frozenset(_strict_key(item) for item in value))
    if kind is dict:
        return ('dict', frozenset((_strict_key(key), _strict_key(item)) for key, item in value.items()))
    raise _NotStrictlyComparable(kind.__name__)


def same_value(a, b):
    """Equality of two parsed YAML values that never lets one type stand for another: `0` and `1` are not `False` and `True`, a string is
    not a number, a list is not a tuple, and that holds at every depth, in tuples and sets too (`{0}` is not `{False}`). The function is closed:
    a value whose type is not one of the nine that `_strict_key` knows (a float, bytes, an `OrderedDict`, any new type) is never the same as
    anything, itself included, so nothing reaches plain `==` unseen. Only the `MISSING` marker equals itself. Python's `==` says
    `0 == False` and `1 == True`, and a pin that used it would not see `cancel-in-progress: 0` or `persist-credentials: 0`."""
    if a is MISSING or b is MISSING:
        return a is b
    try:
        return _strict_key(a) == _strict_key(b)
    except _NotStrictlyComparable:
        return False


def first_difference(got, want):
    if got is MISSING or want is MISSING:
        return 'the key is %s' % ('missing' if got is MISSING else 'not in the pin')
    if isinstance(got, str) and isinstance(want, str):
        left, right = got.split('\n'), want.split('\n')
        for index in range(max(len(left), len(right))):
            a = left[index] if index < len(left) else '<end of text>'
            b = right[index] if index < len(right) else '<end of text>'
            if a != b:
                return 'line %d is %r, the pin has %r' % (index + 1, a[:140], b[:140])
    if type(got) is not type(want) and not isinstance(got, (dict, list)) and not isinstance(want, (dict, list)):
        return 'is %r (%s), the pin has %r (%s)' % (got, type(got).__name__, want, type(want).__name__)
    return 'is %r, the pin has %r' % (got, want)


def exact_doc_problems(got, want):
    """Every difference between a parsed workflow and the pinned one: the top-level keys, the keys of each job, and each key of each step (its
    `if`, `env`, `shell`, `with`, `uses` and the whole text of `run`). Values are compared by type first (`same_value`), so `0` is not `false`. A job
    that is not a mapping is a problem. Comments outside a run block are not part of the parsed document."""
    problems = []
    if not isinstance(got, dict) or not isinstance(got.get('jobs'), dict):
        return ['exact: the workflow has no jobs']
    for key in sorted(set(got) | set(want), key=str):
        if key != 'jobs' and not same_value(got.get(key, MISSING), want.get(key, MISSING)):
            problems.append('exact: the top-level key %s: %s' % (key, first_difference(got.get(key, MISSING), want.get(key, MISSING))))
    if list(got['jobs']) != list(want['jobs']):
        problems.append('exact: the jobs are not the pinned ones, in the pinned order')
    for job_id, want_job in want['jobs'].items():
        got_job = got['jobs'].get(job_id)
        if not isinstance(got_job, dict):
            problems.append('exact: job %s is %s, not a mapping' % (job_id, 'missing' if job_id not in got['jobs'] else repr(got_job)[:60]))
            continue
        for key in sorted(set(got_job) | set(want_job), key=str):
            if key != 'steps' and not same_value(got_job.get(key, MISSING), want_job.get(key, MISSING)):
                problems.append('exact: job %s, key %s: %s' % (job_id, key, first_difference(got_job.get(key, MISSING), want_job.get(key, MISSING))))
        got_steps, want_steps = got_job.get('steps', MISSING), want_job.get('steps') or []
        if not isinstance(got_steps, list):
            problems.append('exact: job %s has no list of steps' % job_id)
            continue
        if not all(isinstance(s, dict) for s in got_steps):
            problems.append('exact: job %s holds a step that is not a mapping' % job_id)
            continue
        if [s.get('name') for s in got_steps] != [s.get('name') for s in want_steps]:
            problems.append('exact: job %s: the steps are not the pinned ones, in the pinned order' % job_id)
            continue
        for index, (got_step, want_step) in enumerate(zip(got_steps, want_steps)):
            for key in sorted(set(got_step) | set(want_step), key=str):
                if not same_value(got_step.get(key, MISSING), want_step.get(key, MISSING)):
                    problems.append('exact: job %s, step %d (%s), key %s: %s' % (job_id, index, want_step.get('name'), key,
                                                                              first_difference(got_step.get(key, MISSING), want_step.get(key, MISSING))))
    return problems


def exact_problems(text, pinned):
    try:
        got = gate.parse_yaml(text)
    except Exception as exc:
        return ['exact: the workflow does not parse: %s' % exc]
    return exact_doc_problems(got, pinned_doc(pinned))


def dashboard_problems(text):
    """The semantic checks (what each behaviour is, for diagnosis) and the exact pin of every step."""
    return dashboard_semantic_problems(text) + stamp_validator_problems(text) + npmrc_check_problems(text) + exact_problems(text, PINNED_DASHBOARD)


def trusted_problems(text):
    return trusted_semantic_problems(text) + exact_problems(text, PINNED_TRUSTED)


def character_problems(data):
    """printable ASCII (0x20 to 0x7e) and LF only: no tab, CR, NUL, BOM, DEL or byte above 0x7e."""
    return [(i, b) for i, b in enumerate(data) if not (0x20 <= b <= 0x7e or b == 0x0a)]


def expression_problems(text):
    """A `${{` inside any run, shell or working-directory string (GitHub substitutes over the whole string, comments of a run block included)."""
    found = []
    doc = gate.parse_yaml(text)
    for job_id, job in doc['jobs'].items():
        for key in ('run', 'shell', 'working-directory'):
            if '${{' in str((job.get('defaults') or {}).get('run', {}).get(key, '')):
                found.append((job_id, 'defaults', key))
        for index, step in enumerate(job.get('steps', [])):
            for key in ('run', 'shell', 'working-directory'):
                if '${{' in str(step.get(key, '')):
                    found.append((job_id, index, key))
    for key in ('shell', 'working-directory'):
        if '${{' in str(((doc.get('defaults') or {}).get('run') or {}).get(key, '')):
            found.append(('top', 'defaults', key))
    return found


def npmrc_expected(original, before, names, bump):
    """The bytes the two scratch copies of `.npmrc` hold before npm runs: the resolve copy is the head's file, a newline, `before=`, one
    `min-release-age-exclude[]=` line per name and, in a bump, `engine-strict=false`; the candidate copy is the head's file (and in a bump a newline and
    `engine-strict=false`)."""
    tail = b'engine-strict=false\n' if bump else b''
    resolve = original + b'\nbefore=' + before.encode() + b'\n' + b''.join(b'min-release-age-exclude[]=' + n.encode() + b'\n' for n in names) + tail
    candidate = original + (b'\n' + tail if tail else b'')
    return resolve, candidate


class ExactSteps(unittest.TestCase):
    """Every step of both workflows is pinned whole, so that a one-line change of a step fails here even when the workflow and the
    template are changed together."""

    def test_the_committed_files_are_the_pinned_steps(self):
        self.assertEqual(exact_problems(DASHBOARD, PINNED_DASHBOARD), [])
        self.assertEqual(exact_problems(TRUSTED, PINNED_TRUSTED), [])

    def test_the_pins_agree_with_the_two_templates(self):
        for name, pinned in (('dashboard.yml', PINNED_DASHBOARD), ('dashboard-trusted.yml', PINNED_TRUSTED)):
            template = (ROOT / 'tools' / 'dashboard' / (name + '.template')).read_text()
            self.assertEqual(gate.parse_yaml(unmask(template)), pinned_doc(pinned), name)

    def test_the_pinned_text_holds_no_comment_but_the_ones_inside_run_blocks(self):
        for pinned in (PINNED_DASHBOARD, PINNED_TRUSTED):
            doc = pinned_doc(pinned)
            runs = '\n'.join(str(s.get('run', '')) for job in doc['jobs'].values() for s in job.get('steps', []))
            comments = [l for l in pinned.split('\n') if l.lstrip().startswith('#')]
            self.assertTrue(all(l.strip() in runs for l in comments), comments)

    def test_every_field_of_every_step_and_job_is_compared(self):
        import copy
        for label, text, pinned in (('dashboard', DASHBOARD, PINNED_DASHBOARD), ('trusted', TRUSTED, PINNED_TRUSTED)):
            want = pinned_doc(pinned)
            base = gate.parse_yaml(text)
            self.assertEqual(exact_doc_problems(base, want), [])
            checked = 0
            for job_id, job in base['jobs'].items():
                for index, step in enumerate(job['steps']):
                    edits = [('an always false if', lambda s: s.__setitem__('if', '${{ false }}')),
                             ('a shell without -e', lambda s: s.__setitem__('shell', 'bash {0}')),
                             ('continue-on-error', lambda s: s.__setitem__('continue-on-error', True)),
                             ('an env', lambda s: s.__setitem__('env', {'X': '1'})),
                             ('a working-directory', lambda s: s.__setitem__('working-directory', '/tmp')),
                             ('another name', lambda s: s.__setitem__('name', s['name'] + ' x'))]
                    if 'run' in step:
                        edits += [('a no-op appended to run', lambda s: s.__setitem__('run', s['run'] + ': x\n')),
                                  ('the first line swallowed', lambda s: s.__setitem__('run', s['run'].replace('\n', ' || true\n', 1))),
                                  ('the first line removed', lambda s: s.__setitem__('run', s['run'].split('\n', 1)[1] if '\n' in s['run'] else '')),
                                  ('an exit made a no-op', lambda s: s.__setitem__('run', s['run'].replace('exit 1', ': exit 1')) if 'exit 1' in s['run'] else s.__setitem__('run', ': ' + s['run'])),
                                  ('a character changed', lambda s: s.__setitem__('run', s['run'][:-2] + 'x' + s['run'][-1:]))]
                    if 'if' in step:
                        edits.append(('the if removed', lambda s: s.pop('if')))
                        edits.append(('the if inverted', lambda s: s.__setitem__('if', s['if'].replace('!=', '==') if '!=' in s['if'] else '${{ false }}')))
                    if 'with' in step:
                        edits.append(('a with value changed', lambda s: s['with'].__setitem__('fetch-depth', 0)))
                    for what, edit in edits:
                        mutated = copy.deepcopy(base)
                        edit(mutated['jobs'][job_id]['steps'][index])
                        if mutated == base:
                            continue
                        checked += 1
                        self.assertTrue(exact_doc_problems(mutated, want), '%s job %s step %d (%s): %s is not seen' % (label, job_id, index, step['name'], what))
                for key in [k for k in job if k != 'steps']:
                    mutated = copy.deepcopy(base)
                    del mutated['jobs'][job_id][key]
                    self.assertTrue(exact_doc_problems(mutated, want), '%s job %s: the key %s is not required' % (label, job_id, key))
                for key, value in (('if', '${{ false }}'), ('container', 'ubuntu:24.04'), ('continue-on-error', True), ('defaults', {'run': {'shell': 'bash {0}'}}), ('runs-on', 'self-hosted')):
                    mutated = copy.deepcopy(base)
                    mutated['jobs'][job_id][key] = value
                    self.assertTrue(exact_doc_problems(mutated, want), '%s job %s: %s is not seen' % (label, job_id, key))
            self.assertGreater(checked, 100 if label == 'dashboard' else 10)
            for key in list(base):
                if key != 'jobs':
                    mutated = copy.deepcopy(base)
                    del mutated[key]
                    self.assertTrue(exact_doc_problems(mutated, want), key)
            mutated = copy.deepcopy(base)
            mutated['defaults'] = {'run': {'shell': 'bash {0}'}}
            self.assertTrue(exact_doc_problems(mutated, want))

    def test_a_comment_outside_a_run_block_is_free_text(self):
        self.assertEqual(exact_problems(DASHBOARD.replace('# Gate 1 workflow', '# A different first word of the header, Gate 1 workflow', 1), PINNED_DASHBOARD), [])
        self.assertEqual(exact_problems(TRUSTED.replace('# Option D:', '# A different first word, Option D:', 1), PINNED_TRUSTED), [])

    def test_a_comment_inside_a_run_block_is_part_of_the_pin(self):
        self.assertTrue(exact_problems(DASHBOARD.replace('          # The copy is complete here', '          # A changed word, the copy is complete here', 1), PINNED_DASHBOARD))
        self.assertTrue(exact_problems(DASHBOARD.replace('          resolve\n          ls_status=0\n', '          resolve\n          # skipped\n          ls_status=0\n', 1), PINNED_DASHBOARD))

    def test_the_pins_hold_no_expression_in_a_run_string_and_only_printable_ascii(self):
        for pinned in (PINNED_DASHBOARD, PINNED_TRUSTED):
            self.assertEqual(character_problems(pinned.encode()), [])
            self.assertEqual(expression_problems(unmask(pinned)), [])


class StrictPin(unittest.TestCase):
    """Round 5: the exact pin is total. A job replaced by a value that is not a mapping is a problem, and values are compared
    type-strictly, so a number is never the boolean it equals in Python (`0 == False`, `1 == True`)."""

    def test_same_value_never_lets_a_number_stand_for_a_boolean_or_a_boolean_for_a_number(self):
        for a, b in ((0, False), (1, True), (False, 0), (True, 1), ('1', 1), (None, False), (None, 0), ('', None), ({}, []), ([], ()),
                     ({'a': [0]}, {'a': [False]}), ({'a': {'b': 1}}, {'a': {'b': True}}), ([1, 2], [True, 2]), ({0: 1}, {False: 1}),
                     ({'a': 1}, {'a': 1, 'b': 1}), ([1], [1, 1])):
            self.assertFalse(same_value(a, b), (a, b))
            self.assertFalse(same_value(b, a), (b, a))
        for a in (0, 1, False, True, None, 'x', [], {}, {'a': [0, {'b': False}]}, [None, 1, 'x'], {'b': 1, 'a': 2}):
            self.assertTrue(same_value(a, a), a)
        self.assertTrue(same_value({'a': 1, 'b': [True]}, {'b': [True], 'a': 1}))

    def test_same_value_is_strict_inside_tuples_and_sets_too(self):
        """Round 6: the function used to end in `return a == b`, so a tuple or a set holding `0` equalled one holding `False`. The parser
        never makes either, but the helper's own claim is that no type stands for another, so it holds at every depth."""
        for a, b in (((0,), (False,)), (((1,),), ((True,),)), ([(0,)], [(False,)]), ({'a': (1, 'x')}, {'a': (True, 'x')}),
                     ({0}, {False}), ({1}, {True}), (frozenset({1}), frozenset({True})), ({(0,)}, {(False,)}), ([{1}], [{True}]),
                     ({0: 'a'}, {False: 'a'}), ({(0, 1): 1}, {(False, True): 1}), ({0, 1}, {False, True}),
                     ((1,), [1]), ({1}, [1]), ({1}, frozenset({1})), ({1}, {1, 2}), ((1, 2), (2, 1)), ((1,), (1, 1))):
            self.assertFalse(same_value(a, b), (a, b))
            self.assertFalse(same_value(b, a), (b, a))
        for a in ((), (0,), (1, 'x', None), {0, 1}, frozenset({'a'}), {(0, 1)}, [(0, {1})], {'a': (1, [2])}, set()):
            self.assertTrue(same_value(a, a), a)
        self.assertTrue(same_value((1, (2, 'x')), (1, (2, 'x'))))
        self.assertTrue(same_value({1, 2, 'x'}, {'x', 2, 1}))
        self.assertTrue(same_value({'a': {1, 2}, 'b': (0,)}, {'b': (0,), 'a': {2, 1}}))

    def test_same_value_is_closed_a_type_outside_the_nine_is_never_the_same_as_anything(self):
        """Round 6: a float, bytes, a subclass or an object no longer falls through to `==`, itself included, at any depth."""
        import collections
        import enum

        class Number(enum.IntEnum):
            ONE = 1

        marker = object()
        for odd in (1.0, 0.0, b'x', collections.OrderedDict(a=1), Number.ONE, marker, 1 + 0j, bytearray(b'x'), range(1)):
            for wrap in (lambda v: v, lambda v: [v], lambda v: (v,), lambda v: {'a': v}, lambda v: {'a': [(v,)]}):
                self.assertFalse(same_value(wrap(odd), wrap(odd)), (odd, wrap(odd)))
        self.assertFalse(same_value(1, 1.0))
        self.assertFalse(same_value(1.0, 1))
        self.assertFalse(same_value(1, Number.ONE))
        self.assertFalse(same_value({'a': 1}, collections.OrderedDict(a=1)))
        self.assertTrue(same_value(MISSING, MISSING))
        self.assertFalse(same_value(MISSING, None))
        self.assertFalse(same_value(None, MISSING))

    def test_a_job_that_is_not_a_mapping_is_a_problem_in_both_workflows(self):
        import copy
        for label, text, pinned in (('dashboard', DASHBOARD, PINNED_DASHBOARD), ('trusted', TRUSTED, PINNED_TRUSTED)):
            want = pinned_doc(pinned)
            base = gate.parse_yaml(text)
            self.assertEqual(exact_doc_problems(base, want), [])
            for job_id in base['jobs']:
                for value in (None, 'x', [], 1, 0, False, True):
                    mutated = copy.deepcopy(base)
                    mutated['jobs'][job_id] = value
                    found = exact_doc_problems(mutated, want)
                    self.assertTrue([p for p in found if 'not a mapping' in p and job_id in p], '%s job %s as %r: %s' % (label, job_id, value, found))
                for value in (None, 'x', 1, {}, False):
                    mutated = copy.deepcopy(base)
                    mutated['jobs'][job_id]['steps'] = value
                    self.assertTrue(exact_doc_problems(mutated, want), '%s job %s with steps %r' % (label, job_id, value))
                mutated = copy.deepcopy(base)
                del mutated['jobs'][job_id]['steps']
                self.assertTrue(exact_doc_problems(mutated, want), '%s job %s without steps' % (label, job_id))

    def test_the_trusted_job_written_as_an_empty_key_is_a_problem(self):
        head = TRUSTED.split('jobs:\n', 1)[0]
        mutated = head + 'jobs:\n  required:\n'
        self.assertTrue(exact_problems(mutated, PINNED_TRUSTED))
        self.assertTrue(trusted_problems(mutated))

    def test_each_number_that_equals_a_boolean_in_python_is_a_problem_at_every_pinned_boolean(self):
        """Every `false` and `0` of the two workflows written as the number or boolean that Python's `==` calls equal to it: the parsed document is
        then `==` the pinned one, and the exact pin must still turn red."""
        count = 0
        for label, text, pinned in (('dashboard', DASHBOARD, PINNED_DASHBOARD), ('trusted', TRUSTED, PINNED_TRUSTED)):
            want = pinned_doc(pinned)
            for match in re.finditer(r'(?m)^(\s+[a-z-]+): (false|true|0|1)$', text):
                number = {'false': '0', 'true': '1', '0': 'false', '1': 'true'}[match.group(2)]
                mutated = text[:match.start()] + '%s: %s' % (match.group(1), number) + text[match.end():]
                self.assertEqual(gate.parse_yaml(mutated), want, 'the mutant must be equal to the pin under Python ==')
                count += 1
                self.assertTrue(exact_problems(mutated, pinned), '%s: line %r is not seen as %s' % (label, match.group(0).strip(), number))
        self.assertEqual(count, 11)

    def test_the_trusted_semantic_check_sees_the_three_numbers_too(self):
        for old, new in (('cancel-in-progress: false', 'cancel-in-progress: 0'), ('persist-credentials: false', 'persist-credentials: 0'), ('fetch-depth: 0', 'fetch-depth: false')):
            mutated = replace_once(TRUSTED, old, new)
            self.assertTrue(trusted_semantic_problems(mutated), new)
            self.assertTrue(exact_problems(mutated, PINNED_TRUSTED), new)
            rep = gate.Report()
            gate.check_trusted_workflow(gate.MemTree({gate.TRUSTED_PATH: mutated}), rep)
            self.assertTrue(rep.ids(), 'gate.py also names it: ' + new)

    def test_the_committed_files_are_still_equal_to_the_pins(self):
        self.assertEqual(exact_problems(DASHBOARD, PINNED_DASHBOARD), [])
        self.assertEqual(exact_problems(TRUSTED, PINNED_TRUSTED), [])
        self.assertEqual(trusted_semantic_problems(TRUSTED), [])


class Characters(unittest.TestCase):
    """Two notes of an earlier review, held a second time (gate.py has the rules; these are the facts about the committed files)."""

    def test_the_four_workflow_files_and_the_sonar_properties_are_printable_ascii_and_lf(self):
        for path in (WORKFLOWS / 'dashboard.yml', WORKFLOWS / 'dashboard-trusted.yml', ROOT / 'tools' / 'dashboard' / 'dashboard.yml.template',
                     ROOT / 'tools' / 'dashboard' / 'dashboard-trusted.yml.template', ROOT / '.sonarcloud.properties'):
            self.assertEqual(character_problems(path.read_bytes()), [], path.name)

    def test_the_finder_sees_each_kind_of_byte(self):
        for data in (b'a\tb', b'a\rb', b'a\x00b', b'\xef\xbb\xbfa', b'a\x7fb', b'a\x0bb', b'a\x0cb', 'a\u0085b'.encode(), 'a b'.encode(), 'a​b'.encode(), 'a‮b'.encode(), b'a\xffb'):
            self.assertTrue(character_problems(data), data)
        self.assertEqual(character_problems(b'a b\n~'), [])

    def test_no_run_shell_or_working_directory_string_holds_an_expression(self):
        self.assertEqual(expression_problems(DASHBOARD), [])
        self.assertEqual(expression_problems(TRUSTED), [])
        damaged = replace_once(DASHBOARD, '          dir="$RUNNER_TEMP/lock-files"\n          mkdir -p', '          dir="$RUNNER_TEMP/lock-files" # ${{ github.sha }}\n          mkdir -p')
        self.assertTrue(expression_problems(damaged))
        self.assertTrue(expression_problems(replace_once(DASHBOARD, '          src=base\n          if ! git -C base cat-file -e HEAD:.github/workflows/dashboard.yml; then\n            printf \'Bootstrap pull request: the head reviewer judges itself', '          # ${{ github.sha }}\n          src=base\n          if ! git -C base cat-file -e HEAD:.github/workflows/dashboard.yml; then\n            printf \'Bootstrap pull request: the head reviewer judges itself')))
        self.assertTrue(expression_problems(replace_once(DASHBOARD, 'defaults:\n  run:\n    shell: bash\n', 'defaults:\n  run:\n    shell: ${{ github.sha }}\n')))
        self.assertTrue(expression_problems(replace_once(TRUSTED, '          test "$(git rev-parse HEAD)" = "$MAIN_SHA"\n', '          echo ${{ github.sha }}\n          test "$(git rev-parse HEAD)" = "$MAIN_SHA"\n')))

    def test_the_trusted_file_holds_exactly_the_five_expressions_each_alone_on_its_line(self):
        self.assertEqual(TRUSTED.count('${{'), 5)
        self.assertEqual(sorted(l.strip() for l in TRUSTED.split('\n') if '${{' in l), sorted(TRUSTED_EXPRESSION_LINES))


DATE_OK = ('2026-11-30T00:00:00Z', '1999-01-01T00:00:00Z')
DATE_BAD = ('2026-11-30T00:00:00Z\n', '\n2026-11-30T00:00:00Z', ' 2026-11-30T00:00:00Z', '2026-11-30T00:00:00Z ', '2026-11-30T01:00:00Z', '2026-11-30', '', '2026-11-30T00:00:00',
            '2026-11-30T00:00:00z', '２０２６-11-30T00:00:00Z', '2026-11-30T00:00:00Z\nmin-release-age-exclude[]=x', '2026-11-30T00:00:00Z;', '2026-11-30T00:00:00Z\r')
NAME_OK = ('left-pad', '@scope/pkg', 'a.b_c~d', 'a1', '@a-b/c.d')
NAME_BAD = ('', 'a\n', '\na', 'a b', 'a=b', 'a[b]', 'a$b', '${HOME}', '$HOME', 'a;b', 'a#b', 'A', '@scope', '@/x', '@a/b/c', 'a/b', 'a\r', 'registry=https://x', '[section]',
            '\n[section]', 'café', 'a%b', 'a,b', 'ignore-scripts=false', 'a{b}', 'a\x00b', 'a\tb', '@a/b\n')


def stamp_program(text):
    match = re.search(r'(?m)^ *stamp_values="\$\(git -C head cat-file blob "\$HEAD:apps/dashboard/package-lock\.review\.json" \| /usr/bin/python3 -I -B -c \'([^\']*)\'\)"$', text)
    return match.group(1) if match else None


def stamp_validator_problems(text, exact=True):
    """The validator of the stamp values: the reviewed program text (exact) and, read as syntax, one `assert A and all(B for name in names)` where A
    and B are `re.fullmatch` of the two patterns, which accept the reviewed forms and none of the corpus that could add a key to .npmrc."""
    import ast
    program = stamp_program(text)
    if program is None:
        return ['the stamp validator line is missing']
    problems = []
    if exact and program != STAMP_VALIDATOR_PROGRAM:
        problems.append('the validator program is not the reviewed text')
    try:
        tree = ast.parse(program)
    except SyntaxError:
        return problems + ['the validator program does not parse']
    asserts = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
    if len(asserts) != 1:
        return problems + ['the validator is not one assert']
    test = asserts[0].test
    if not (isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And) and len(test.values) == 2):
        return problems + ['the assert is not `A and all(...)`']
    first, second = test.values
    try:
        inner = second.args[0].elt
        shape = (ast.unparse(first.func), ast.unparse(first.args[1]), ast.unparse(second.func), ast.unparse(inner.func), ast.unparse(inner.args[1]),
                 ast.unparse(second.args[0].generators[0].iter))
        date, name = first.args[0].value, inner.args[0].value
    except (AttributeError, IndexError):
        return problems + ['the assert has not the reviewed shape']
    if shape != ('re.fullmatch', 'before', 'all', 're.fullmatch', 'name', 'names'):
        problems.append('the assert does not apply re.fullmatch to before and to each name')
    if [n for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr in ('match', 'search', 'findall', 'sub', 'split')]:
        problems.append('a regular expression call other than fullmatch')
    if [n for n in ast.walk(tree) if isinstance(n, ast.Name) and n.id in ('True', 'False')] or [n for n in ast.walk(tree) if isinstance(n, ast.Constant) and n.value in (True, False)]:
        problems.append('a constant truth value in the validator')
    try:
        if not all(re.fullmatch(date, v) for v in DATE_OK) or any(re.fullmatch(date, v) for v in DATE_BAD):
            problems.append('the date pattern does not accept exactly the reviewed form')
        if not all(re.fullmatch(name, v) for v in NAME_OK) or any(re.fullmatch(name, v) for v in NAME_BAD):
            problems.append('the name pattern does not accept exactly the reviewed form')
    except re.error:
        problems.append('a pattern does not compile')
    return problems


def npmrc_check_problems(text):
    """The byte check of the two scratch copies of .npmrc: the pinned line, once, after both appends and before npm runs, never swallowed; and,
    read as syntax, a program that reads both files, compares each with the bytes built from the head's file and exits with a message otherwise."""
    import ast
    problems = []
    try:
        script = script_of(gate.parse_yaml(text), 'checks', 'Re-resolve the lock')
    except Exception:
        return ['the R check step does not parse']
    lines = [l.strip() for l in script.split('\n')]
    if lines.count(NPMRC_CHECK_LINE.strip()) != 1:
        problems.append('the .npmrc byte check is not there exactly once as the pinned line')
    if not in_order(script, ['>> "$RUNNER_TEMP/rcheck/resolve/.npmrc"', '>> "$RUNNER_TEMP/rcheck/candidate/.npmrc"', NPMRC_CHECK_LINE.strip(), 'resolve() {', 'tree_check() {',
                             'tree_check || ls_status=$?']):
        problems.append('the .npmrc byte check does not run after both appends and before npm')
    line = next((l for l in lines if 'the scratch .npmrc is not the expected bytes' in l), None)
    if line is None:
        return problems + ['the .npmrc byte check program is missing']
    if '||' in line or ';' in line.rsplit("'", 1)[-1] or not line.startswith('git -C head cat-file blob "$HEAD:apps/dashboard/.npmrc" | /usr/bin/python3 -I -B -c \''):
        problems.append('the .npmrc byte check line is swallowed or is not the reviewed pipeline')
    if not line.endswith('"$RUNNER_TEMP/rcheck" "$bump" "$before" "${stamp_lines[@]:1}"'):
        problems.append('the .npmrc byte check does not take the directory, bump, before and names')
    program = re.search(r"-c '([^']*)'", line)
    try:
        tree = ast.parse(program.group(1))
    except (SyntaxError, AttributeError):
        return problems + ['the .npmrc byte check program does not parse']
    constants = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant)}
    for expected in (b'engine-strict=false\n', b'\nbefore=', b'\n', b'min-release-age-exclude[]=', b'', 'yes', '/resolve/.npmrc', '/candidate/.npmrc', 'rb'):
        if expected not in constants:
            problems.append('the .npmrc byte check lacks the constant %r' % (expected,))
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    opens = [c for c in calls if isinstance(c.func, ast.Name) and c.func.id == 'open']
    if len(opens) != 2 or not all(len(c.args) == 2 and isinstance(c.args[1], ast.Constant) and c.args[1].value == 'rb' for c in opens):
        problems.append('the .npmrc byte check does not read exactly the two files, read-only')
    if [c for c in calls if isinstance(c.func, ast.Attribute) and c.func.attr in ('write', 'unlink', 'rename', 'replace', 'system', 'remove')]:
        problems.append('the .npmrc byte check changes something')
    exits = [c for c in calls if isinstance(c.func, ast.Attribute) and c.func.attr == 'exit']
    if len(exits) != 1 or not isinstance(exits[0].args[0], ast.IfExp):
        return problems + ['the .npmrc byte check does not end in one conditional exit']
    choice = exits[0].args[0]
    if not (isinstance(choice.body, ast.Constant) and choice.body.value is None and isinstance(choice.orelse, ast.Constant) and isinstance(choice.orelse.value, str) and choice.orelse.value):
        problems.append('the .npmrc byte check exits 0 only when both compare equal and with a message otherwise')
    if not (isinstance(choice.test, ast.BoolOp) and isinstance(choice.test.op, ast.And) and len(choice.test.values) == 2
            and all(isinstance(v, ast.Compare) and isinstance(v.ops[0], ast.Eq) for v in choice.test.values)):
        problems.append('the .npmrc byte check is not `file1 == expected1 and file2 == expected2`')
    return problems


class Npmrc(unittest.TestCase):
    """The stamp's values reach npm as lines of a scratch copy of .npmrc; the file that results is held to its exact bytes."""

    def script(self):
        return script_of(gate.parse_yaml(DASHBOARD), 'checks', 'Re-resolve the lock')

    def test_the_committed_workflow_has_the_byte_check(self):
        self.assertEqual(npmrc_check_problems(DASHBOARD), [])
        self.assertIn(NPMRC_CHECK_LINE, DASHBOARD)
        self.assertEqual(DASHBOARD.count('the scratch .npmrc is not the expected bytes'), 1)

    def test_a_removed_swallowed_moved_or_weakened_check_is_seen(self):
        for label, mutant in (('removed', lambda t: remove_line(t, NPMRC_CHECK_LINE)),
                              ('swallowed', lambda t: replace_once(t, NPMRC_CHECK_LINE, NPMRC_CHECK_LINE[:-1] + ' || true\n')),
                              ('moved after npm', lambda t: replace_once(replace_once(t, NPMRC_CHECK_LINE, ''), '          resolve\n          ls_status=0\n', '          resolve\n' + NPMRC_CHECK_LINE + '          ls_status=0\n')),
                              ('compares only one file', lambda t: replace_once(t, 'and open(root + "/candidate/.npmrc", "rb").read() == candidate', '')),
                              ('always exits 0', lambda t: replace_once(t, 'else "the scratch .npmrc is not the expected bytes")', 'else None)')),
                              ('writes the file', lambda t: replace_once(t, 'sys.exit(None if open(root', 'open(root + "/resolve/.npmrc", "wb").write(resolve); sys.exit(None if open(root')),
                              ('expects the wrong tail', lambda t: replace_once(t, 'b"engine-strict=false\\n" if bump == "yes"', 'b"engine-strict=false\\n" if bump == "no"'))):
            mutated = mutant(DASHBOARD)
            self.assertNotEqual(mutated, DASHBOARD, label)
            self.assertTrue(npmrc_check_problems(mutated) or exact_problems(mutated, PINNED_DASHBOARD), label)
        # the semantic part alone sees the structural ones (the exact pin sees all of them)
        for label, mutant in (('removed', lambda t: remove_line(t, NPMRC_CHECK_LINE)),
                              ('swallowed', lambda t: replace_once(t, NPMRC_CHECK_LINE, NPMRC_CHECK_LINE[:-1] + ' || true\n')),
                              ('writes the file', lambda t: replace_once(t, 'sys.exit(None if open(root', 'open(root + "/resolve/.npmrc", "wb").write(resolve); sys.exit(None if open(root'))):
            self.assertTrue(npmrc_check_problems(mutant(DASHBOARD)), label)

    def test_the_shell_appends_are_the_three_reviewed_forms_in_order(self):
        script = self.script()
        block = script[script.index('\n{\n') + 1:script.index('} >> "$RUNNER_TEMP/rcheck/resolve/.npmrc"')]
        self.assertEqual(re.findall(r"printf ('[^']*')", block), ["'\\n'", "'before=%s\\n'", "'min-release-age-exclude[]=%s\\n'", "'engine-strict=false\\n'"])
        self.assertIn('printf \'\\nengine-strict=false\\n\' >> "$RUNNER_TEMP/rcheck/candidate/.npmrc"', script)
        for target in re.findall(r'>> "([^"]+)"', script):
            self.assertIn(target, ('$RUNNER_TEMP/rcheck/resolve/.npmrc', '$RUNNER_TEMP/rcheck/candidate/.npmrc'))
        self.assertEqual(len(re.findall(r'>> "', script)), 2)
        self.assertNotIn('npmrc-user"', block)
        self.assertNotIn('npmrc-global"', block)

    def test_the_expected_bytes(self):
        original = b'engine-strict=true\nignore-scripts=true\n'
        resolve, candidate = npmrc_expected(original, '2026-11-01T00:00:00Z', ['@a/b', 'c'], False)
        self.assertEqual(resolve, b'engine-strict=true\nignore-scripts=true\n\nbefore=2026-11-01T00:00:00Z\nmin-release-age-exclude[]=@a/b\nmin-release-age-exclude[]=c\n')
        self.assertEqual(candidate, original)
        resolve, candidate = npmrc_expected(original, '2026-11-01T00:00:00Z', ['c'], True)
        self.assertEqual(resolve, b'engine-strict=true\nignore-scripts=true\n\nbefore=2026-11-01T00:00:00Z\nmin-release-age-exclude[]=c\nengine-strict=false\n')
        self.assertEqual(candidate, original + b'\nengine-strict=false\n')
        resolve, candidate = npmrc_expected(b'a=b', '2026-11-01T00:00:00Z', [], False)
        self.assertEqual(resolve, b'a=b\nbefore=2026-11-01T00:00:00Z\n')       # an unterminated last line is ended by the leading newline
        # nothing appended is anything but one of the three reviewed forms
        for names, bump in ((['x'], False), (['x', '@s/y'], True), ([], True)):
            appended = npmrc_expected(original, '2026-11-01T00:00:00Z', names, bump)[0][len(original):].split(b'\n')
            self.assertEqual(appended[0], b'')
            for line in appended[1:-1]:
                self.assertRegex(line, rb'before=[0-9T:Z-]+|min-release-age-exclude\[\]=(@[a-z0-9._~-]+/)?[a-z0-9._~-]+|engine-strict=false')
            self.assertEqual(appended[-1], b'')

    def test_the_comment_says_the_validator_and_not_the_byte_check_stops_bad_characters(self):
        """Round 5: the byte check builds its expected bytes from the same values the shell appended, so a CR or another bad
        character in a value passes it (shown below); only the validator stops it, and the comment says that and not the opposite."""
        template = (ROOT / 'tools' / 'dashboard' / 'dashboard.yml.template').read_text()
        for text in (DASHBOARD, template):
            self.assertNotIn('stamp), so that no value can add another key.', text)
            self.assertIn('That holds the structure of the appends', text)
            self.assertIn('it does not judge them: the validator above is what stops a CR, a newline, an equals sign', text)
        # what the comment claims, with the expected-bytes model of the line: it holds the CR as it is (the reviewer ran the real program on it), the validator pattern refuses it
        bad = 'a\rregistry=https://evil.invalid/'
        resolve, candidate = npmrc_expected(b'x=1\n', '2026-11-30T00:00:00Z', [bad], False)
        self.assertIn(b'\rregistry=', resolve)
        self.assertIsNone(re.fullmatch(r'(@[a-z0-9._~-]+/)?[a-z0-9._~-]+', bad))


class StampValidator(unittest.TestCase):
    """The validator is the only guard between a stamp value and the lines of .npmrc; it is pinned as text and its patterns are exercised."""

    def test_the_committed_validator_is_the_reviewed_one(self):
        self.assertEqual(stamp_validator_problems(DASHBOARD), [])
        self.assertIn(STAMP_VALUES_LINE, DASHBOARD)
        self.assertEqual(stamp_program(DASHBOARD), STAMP_VALIDATOR_PROGRAM)
        script = script_of(gate.parse_yaml(DASHBOARD), 'checks', 'Re-resolve the lock')
        self.assertIn(STAMP_VALUES_LINE.strip(), script.split('\n'))

    def test_each_weakening_is_seen_by_the_syntax_and_pattern_checks_alone(self):
        for label, mutant in (('D11 assert True or', lambda t: replace_once(t, 'assert re.fullmatch(', 'assert True or re.fullmatch(')),
                              ('D23 match with a dollar', lambda t: replace_once(t, 're.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T00:00:00Z", before)', 're.match(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T00:00:00Z$", before)')),
                              ('D24 equals sign allowed in a name', lambda t: replace_once(t, '(@[a-z0-9._~-]+/)?[a-z0-9._~-]+"', '(@[a-z0-9._~-]+/)?[a-z0-9._~=-]+"')),
                              ('a name pattern with a space', lambda t: replace_once(t, '(@[a-z0-9._~-]+/)?[a-z0-9._~-]+"', '(@[a-z0-9._~-]+/)?[a-z0-9._~ -]+"')),
                              ('a dot-star name', lambda t: replace_once(t, '(@[a-z0-9._~-]+/)?[a-z0-9._~-]+"', '.+"')),
                              ('the date any digits', lambda t: replace_once(t, 'T00:00:00Z", before)', 'T[0-9:]+Z", before)')),
                              ('the names are not checked', lambda t: replace_once(t, ' and all(re.fullmatch(r"(@[a-z0-9._~-]+/)?[a-z0-9._~-]+", name) for name in names)', '')),
                              ('the validator line is removed', lambda t: remove_line(t, STAMP_VALUES_LINE))):
            mutated = mutant(DASHBOARD)
            self.assertNotEqual(mutated, DASHBOARD, label)
            self.assertTrue(stamp_validator_problems(mutated, exact=False), label)
            self.assertTrue(stamp_validator_problems(mutated), label)

    def test_the_two_patterns_accept_the_reviewed_forms_and_nothing_that_could_add_a_key(self):
        date = r'[0-9]{4}-[0-9]{2}-[0-9]{2}T00:00:00Z'
        name = r'(@[a-z0-9._~-]+/)?[a-z0-9._~-]+'
        self.assertIn('r"%s"' % date, STAMP_VALIDATOR_PROGRAM)
        self.assertIn('r"%s"' % name, STAMP_VALIDATOR_PROGRAM)
        for value in DATE_OK:
            self.assertTrue(re.fullmatch(date, value), value)
        for value in DATE_BAD:
            self.assertIsNone(re.fullmatch(date, value), repr(value))
        for value in NAME_OK:
            self.assertTrue(re.fullmatch(name, value), value)
        for value in NAME_BAD:
            self.assertIsNone(re.fullmatch(name, value), repr(value))

    def test_a_dollar_pattern_or_a_match_call_would_accept_a_trailing_newline_which_is_why_both_are_held_out(self):
        self.assertTrue(re.match(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T00:00:00Z$', '2026-11-30T00:00:00Z\n'))
        self.assertTrue(re.match(r'^(@[a-z0-9._~-]+/)?[a-z0-9._~-]+$', 'a\n'))
        self.assertIsNone(re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T00:00:00Z', '2026-11-30T00:00:00Z\n'))
        self.assertIsNone(re.fullmatch(r'(@[a-z0-9._~-]+/)?[a-z0-9._~-]+', 'a\n'))

    def test_no_accepted_value_holds_a_character_npm_expands_or_splits_on(self):
        for value in DATE_OK + NAME_OK:
            for char in '$ {}=[]\n\r\t#;"\'\\':
                self.assertNotIn(char, value)


if __name__ == '__main__':
    unittest.main()
