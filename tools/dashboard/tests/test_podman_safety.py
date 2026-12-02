"""A static scan of every .py file under tools/dashboard for ways to start a process (above all Podman) that skip box.py's guard.

Written after the incident of 2026-11-29 (a test's cleanup ran `podman rm -f -a` against the real rootless store), made an allowlist
by the first adversarial review and turned, by the second, from "where are the starts" into "every start is reached only through the
guard". A false positive is fixed by changing the code, never by an exemption; the only exempt files are the guard's own tests and this one.

What fails:
  1. a process start (subprocess.*, os.system/popen/exec*/spawn*/posix_spawn*, pty.spawn, asyncio subprocess, multiprocessing) anywhere but
     in box.py's `start` (the one executor, which judges the argv before Popen) and the byte-pinned supervisor.py; an import of subprocess,
     multiprocessing, pty or ctypes by any other file; and a call of the supervisor's `.execute(` that is not preceded, in the same function,
     by `box.check_program(argv)`;
  2. every way around that: `X.subprocess` attribute access (box.subprocess), `getattr` of a process module, `getattr`/`setattr` with a name that
     is not a literal near a module, `__import__` and importlib.import_module of a process module or of a non-literal, `eval`/`exec`, `vars()` or
     `.__dict__` of box, a reference to a spawner that is not a call (`start = subprocess.Popen`), a `host_command` of a program other than the
     engine, ls or cat (git has its own builder), a process runner (start, run_program, run_command, spawn, git_run, execute, run, main,
     check_program) given a container engine, a wrapper or the sandbox home in a string, or a program that is not named by absolute path;
  3. a Podman argv (a list or tuple that holds PODMAN, or the arguments of a call named like `podman`) with `prune` or `reset`, or with `rm`,
     `rmi`, `stop`, `kill`... next to --all, -a, -af, -fa, --latest or -l (any cluster holding a or l), and strings that spell it;
  4. a patch (patch, patch.object, patch.dict, patch.multiple, setattr, setitem) or an assignment aimed at box that names anything of the
     guard or the executor (GUARD_NAMES, one frozen tuple that test_the_frozen_tuple_covers... compares with box.py), and any access to a
     private name of box (`box._x`) outside box.py: nothing writes the registry but box.py;
  5. outside box.py, every Python-level route to a process or to code that no import shows: posix, _posixsubprocess, ctypes, cffi, pickle,
     marshal, runpy, timeit, code, builtins, importlib (any), `__import__`, eval, exec, compile, `__builtins__`, `__globals__`, frames,
     sys.modules (only `pop` of tools.dashboard names and `patch.dict` of them), os.fork/forkpty (two files that never exec), and
     getattr of a module with a name that is not a literal;
  6. a write to the latch variables (OC_DASHBOARD_NO_REAL_HOST, OC_DASHBOARD_PODMAN, OC_DASHBOARD_REAL_HOST_LOG): `os.environ[...] =`,
     pop, update, clear, putenv, `patch.dict(os.environ, ..., clear=True)`; only tests/__init__.py and tests/run.py set them, before box.py
     is imported (box.py reads them once, at import)."""

import ast
import collections
import pathlib
import re
import sys
import unittest

from tools.dashboard import box, mcp_filter

DASHBOARD = pathlib.Path(__file__).resolve().parents[1]
EXEMPT = ('tests/test_podman_guard.py', 'tests/test_podman_safety.py')
README_TEXT_TESTS = 'tests/test_workflows.py'          # S7's test of the README text: it may READ the variable's name as box.SCRATCH_ENV (a load), never spell it

SPAWN_ATTRS = {
    'subprocess': {'run', 'Popen', 'call', 'check_call', 'check_output', 'getoutput', 'getstatusoutput'},
    'os': {'fork', 'forkpty', 'system', 'popen', 'startfile', 'execl', 'execle', 'execlp', 'execlpe', 'execv', 'execve', 'execvp', 'execvpe',
           'spawnl', 'spawnle', 'spawnlp', 'spawnlpe', 'spawnv', 'spawnve', 'spawnvp', 'spawnvpe', 'posix_spawn', 'posix_spawnp'},
    'pty': {'spawn', 'fork'},
    'asyncio': {'create_subprocess_exec', 'create_subprocess_shell'},
    'multiprocessing': {'Process', 'Pool', 'spawn'},
}
ATTRIBUTE_MODULES = {'subprocess', 'multiprocessing', 'pty', 'ctypes', 'posix', '_posixsubprocess'}          #  and the like
FORBIDDEN_MODULES = {'gc', 'zipimport', 'subprocess', 'multiprocessing', 'pty', 'ctypes', '_ctypes', 'cffi', 'posix', '_posixsubprocess', 'pickle', 'cPickle', 'marshal',
                     'shelve', 'runpy', 'timeit', 'code', 'codeop', 'builtins', 'importlib', 'imp', 'pkgutil', 'pydoc'}
# Names that reach code or a process without an import statement (outside box.py's executor): eval/exec/compile/__import__ calls and these
# attributes. A file may fork only if it is listed (the supervisor lifetime fixture forks and never execs: the rules above still apply to it).
BANNED_NAMES = {'eval', 'exec', 'compile', '__import__', '__builtins__'}
BANNED_ATTRIBUTES = {'__globals__', '__builtins__', 'f_globals', 'f_builtins', '_getframe', '__code__', 'func_globals', '__closure__', 'cell_contents', '__wrapped__'}
# What a call of the executor's runners may carry as keywords: the Popen keywords that change what runs (executable, shell, preexec_fn, pass_fds, user,
# group, extra_groups, umask, process_group, startupinfo, creationflags, restore_signals) and the private _scratch are not among them.
RUNNER_KEYWORDS = {'env', 'cwd', 'input', 'timeout', 'capture_output', 'text', 'check', 'stdin', 'stdout', 'stderr', 'encoding', 'errors', 'start_new_session',
                   'close_fds', 'bufsize'}
# The closed table of box.check_program, as far as a call can show it: a start whose argv list begins with a literal path not in it is refused
# by the scan as it is by the guard. (`/usr/bin/python3` and the shells are judged by the guard: their files and code are hashes.)
STATIC_PROGRAMS = {'/usr/bin/git', '/usr/bin/python3', '/usr/bin/sh', '/usr/bin/bash', '/usr/bin/sleep', '/usr/bin/grep', '/usr/bin/dpkg-query', '/usr/bin/gpg'}
NO_ARGUMENT_HELPERS = {'latch_state.py', 'real_host_child.py', 'run_supervisor_cases.py', 'entries_state.py', 'scratch_state.py'}     # tests/helpers files whose row takes no argument at all
ROOT_TAINT = {'argv', 'environ', 'cfg', 'config', 'json', 'load', 'loads', 'read', 'read_text', 'open', 'getenv', 'input', 'stdin'}
FORK_FILES = {'supervisor.py', 'tests/helpers/supervisor_fixture.py'}
ENV_NAMES = ('OC_DASHBOARD_NO_REAL_HOST', 'OC_DASHBOARD_PODMAN', 'OC_DASHBOARD_REAL_HOST_LOG')
ENV_SETTERS = {'tests/__init__.py', 'tests/run.py'}          # the two files that set the latch before box.py is imported
MENTIONS_ENGINE = re.compile(r'podman|distrobox|HOST_EXEC|HOST_DISPATCH|host_command|\bbuildah\b|\bdocker\b|\bskopeo\b|\bnerdctl\b',
                             re.IGNORECASE)
PROCESS_IMPORTERS = {'box.py': {'subprocess', 'importlib'}, 'supervisor.py': {'subprocess', 'ctypes'}}
RUNNER_NAMES = {'start', 'run_program', 'run_command', 'spawn', 'git_run', 'execute', 'run', 'main', 'check_program'}
RUNNER_WORD = re.compile(r'(?<![A-Za-z0-9_])(podman|podman-remote|docker|buildah|skopeo|distrobox-host-exec|distrobox-enter|host-spawn|flatpak-spawn|systemd-run|nsenter)(?![A-Za-z0-9_-])', re.IGNORECASE)
DESTROYERS = {'rm', 'rmi', 'stop', 'kill', 'restart', 'pause', 'unpause', 'cleanup'}
EVERYTHING = {'--all', '-a', '-af', '-fa', '--latest', '-l', '-fl', '-lf'}
BULK = {'prune', 'reset'}
CLUSTER = re.compile(r'--(all|latest)(=.*)?|-[A-Za-z]*[al][A-Za-z]*')           # --all=true, -a, -fia, -l ...
HOST_PROGRAMS = ('/usr/bin/ls', '/usr/bin/cat', '/usr/bin/podman')
# what no test may patch, assign or write: the guard, what it trusts, its registry and the host executor
# One frozen tuple of every name of box.py's guard and executor (host_command ... run_command, and the constants the guard reads): no patch, no
# assignment, no setattr may name one. test_the_frozen_tuple_covers_the_guard_section compares it with the names box.py defines there.
GUARD_NAMES = frozenset((
    'CONTAINERFILE_LIMIT', '_REFUSED_WORDS', '_PARSER_DIRECTIVE', '_instruction_lines', '_HEREDOC_RUN', '_earlier_stage', 'CONTAINERFILE_COPY_PATTERNS', '_refuse_all_flag', '_take_positional', '_check_run_isolation_option', '_check_run_signal_option', '_abandoned_scratch', '_check_bind_probe', '_check_mise_empty_file', '_check_mise_values', '_check_python_code', '_check_python_entry', '_add_code_objects', '_check_environment_value', '_check_process_environment', '_check_read_program', '_confirm_build', '_reached_from', '_check_changing_command', '_check_pinned_canary', '_check_pinned_remover', '_check_pinned_treehash', '_check_reading_command', '_check_storage', '_check_storage_options', '_git_cat_file_ok', '_git_fetch_ok', '_git_prefix', '_git_reader_ok', '_git_revision_ok', '_git_writer_ok', '_podman_key', '_treehash_mode', '_check_build_file', '_check_build_option', '_copy_option_problem', '_copy_path_problem', '_character_problem', '_from_problem', '_instruction_problem', '_run_problem', '_text_problem', '_without_onbuild', '_check_run_head', '_check_volume', '_check_run_option', '_check_run_image', '_take_long_option', '_take_short_options', '_scratch_component_exists', '_make_refuser', '_make_path_judge', '_make_address_judge', '_make_socket_judge', '_make_ctypes_judge', '_make_word_judge', '_make_part_lister', '_make_popen_judge', '_make_start_judge', '_make_window', '_make_toolchain_judge', 'ENGINE_TOKEN', '_COPY_SOURCE', '_COPY_DESTINATION', '_copy_problem', 'CONTAINERFILE_PATTERNS', 'containerfile_words', '_BLANKS', '_OPTION_FLAGS', '_MOUNT_VALUE_CHARS', '_MOUNT_SHAPE', '_COPY_OPTIONS', '_ADD_OPTIONS', '_OPTION_VALUE_CHARS', '_mount_problem', '_copy_options_problem', '_STAGE_NUMBER', '_STAGE_ALIAS', '_REPEATABLE', '_SHORT_OPTIONS', '_SHORT_BY_CALL', '_canonical_option', '_no_repeats', '_CONTINUATION_GAP', '_BLANK_AFTER_CONTINUATION', '_REMOTE_SOURCE', '_PINNED_IMAGE', '_MOUNT_TYPES', 'containerfile_problem', '_containerfile_ok', '_one_network_none', 'IMAGE_BUILD_NETWORK', 'NETWORKED_REFUSAL', 'NETWORKED_STEPS', 'refuse_networked', 'refuse_networked_build', 'SOCKET_EVENTS', '_check_label_filters', 'ALL_FLAG', 'BIND_PROBE_CODE', 'BUILD_ARG_NAMES', 'BUILD_OPTIONS', 'BUILD_TAG_OK', 'CANARY_LISTENER', 'CANARY_LISTENER_SHA256',
    'CONTAINER_ID', 'DIGEST_REF', 'ENGINE_NAME', 'ENGINE_WORD', 'ENV_BIN', 'FAKE_MARKER', 'FAKE_TEMPLATES',
    'FILE_LIMITED_EXEC_SHA256', 'GIT', 'GIT_ENV', 'GIT_FLAGS', 'GIT_REV', 'GROUPS', 'GUARD_ENV_NAMES', 'GuardPlan', 'HOST_DISPATCH',
    'HOST_PATH', 'HOST_PROGRAMS', 'HOST_PYTHON', 'HostCommand', 'HostRunner', 'IMAGE_ID', 'IMAGE_REF', 'MIN_STALE_SECONDS',
    'MISE_BINARY_SHA256', 'MOUNT_OPTIONS', 'NAME_OK', 'NAME_PREFIX', 'NETWORK_BUILD', 'NETWORK_RUN', 'OWNER_MARKER', 'PODMAN', 'PROBE_NAME',
    'PROBE_TAG', 'PRODUCTION_TAG', 'PodmanRefused', 'REMOVER_CODE', 'REMOVER_CODE_SHA256', 'RUN_OPTIONS', 'SCRATCH_STORAGE_FLAGS',
    'SCRATCH_TOP', 'SHELL_PINS', 'START_EVENTS', 'STATE_WORDS', 'STEPS', 'ScratchStorage', 'TREEHASH_SHA256', 'TREEHASH_SOURCE', '_ARM',
    '_BUILD_ARGS', '_CODE_HASHES', '_ENGINE_TOKEN', '_ENTER', '_ENTRIES', '_ENTRIES_JSON', '_EXEC_PROGRAMS', '_FAKE_FORBIDDEN',
    '_FILE_CALLERS', '_FORBIDDEN_PROGRAMS', '_FRAME_KINDS', '_GIT_ENV', '_GIT_FETCH_FLAGS', '_GIT_FILE_FLAGS', '_GIT_FLAGS', '_GIT_OID',
    '_GIT_REVSPEC', '_GIT_WRITER_FLAGS', '_GIT_WRITER_REFUSED', '_GIT_WRITER_SUBCOMMANDS', '_HELPER_ARGUMENTS', '_IMAGE_ID',
    '_INHERITED_ENTRIES', '_IS_TOOLCHAIN_RUN', '_MISE_FIXED', '_MISE_IN_SCRATCH', '_MISE_SUBCOMMANDS', '_NODE_PROBE', '_PYTHON_CODES',
    '_REAL_HOST_ATTEMPTS', '_REAL_HOST_STARTS', '_REGISTRY', '_ROW_CALLERS', '_Registry', '_SCRATCH_PATH_IN_TEXT', '_SESSION',
    '_SHELL_WORD', '_SIBLINGS', '_START_KEYWORDS', '_SUPERVISOR_FILE', '_TOKEN_NAME', '_TRUSTED', '_VERIFIED', '_abs_path',
    '_arm_audit_hook', '_audit', '_base', '_build_audit_hook', '_build_entries', '_built_image', '_callers', '_canary_dir_ok',
    '_check_build', '_check_commit', '_check_dpkg_query', '_check_entry_arguments', '_check_environment', '_check_git', '_check_gpg',
    '_check_grep', '_check_init', '_check_limited_exec', '_check_mise', '_check_node_probe', '_check_pinned', '_check_podman',
    '_check_program_table', '_check_pull', '_check_python', '_check_rm', '_check_rmi', '_check_run', '_check_shell', '_check_sleep',
    '_check_start', '_check_start_keywords', '_check_tag', '_check_unshare', '_child_env', '_dispatch', '_entry_ok', '_exact_environment',
    '_fake_script_ok', '_fake_still_ok', '_file_caller', '_frame_kind', '_from_the_supervisor', '_git_paths', '_git_repo_ok',
    '_inherit_entries', '_install_audit_hook', '_is_mode_word', '_judge', '_known_source', '_latch_on', '_latched', '_mentions_engine',
    '_mise_environment', '_mise_project', '_need', '_network_ok', '_note_real_host', '_option', '_own_container', '_own_tag', '_parse',
    '_podman_program', '_protected', '_read_iidfile', '_read_only', '_read_owner_marker', '_record_container', '_record_image', '_row',
    '_screen', '_sha256_text', '_start_ticks', '_starting', '_step', '_step_for', '_step_sources_known', '_touches_real_host',
    '_unshare_codes', '_words', '_workdir_ok', '_write_owner_marker', 'allow_code', 'check_build_args', 'check_host_argv',
    'check_host_podman', 'check_program', 'check_run_args', 'checked_scratch_path', 'child_env', 'confirm_plan', 'entries_digest',
    'fake_host', 'fake_template_digest', 'git_argv', 'git_command', 'git_subject', 'git_writer_command', 'guard_command', 'guard_refuse',
    'host_command', 'host_inner_env', 'isolated_registry', 'kill_group', 'lane_root', 'latch_active', 'load_module', 'make_scratch_dir',
    'make_scratch_storage', 'mentions_engine', 'observe_spawns', 'podman_guard', 'podman_run', 'probe_name',
    'probe_tag', 'SCRATCH_DROPPED', 'SCRATCH_ENV', 'SCRATCH_VOUCHER', 'SCRATCH_VOUCHER_PATIENCE', '_scratch_vouched', '_vouch_for_child', '_open_recorded_dir', '_lane_file_child', '_sweep_dead_vouchers', '_remove_vouchers', '_remove_vouchers_when_done', '_MODULE_CODES', '_codes_of', '_cell_values', '_FILE_CODES', '_codes_of_file', '_equal_to_its_files_code', '_is_its_modules_own_code', '_register_module', 'record_lane_modules', 'mount_mode_ok', '_adopt_scratch', '_control_networks', '_inherit_scratch', '_scratch_entry_problem', '_scratch_for_children', 'real_host_attempts', 'real_host_latched', 'real_host_log_path', 'real_host_starts', 'record_read_path',
    'registry_contents', 'remove_scratch_tree', 'run_command', 'run_git_writer', 'run_program', 'spawn', 'stale_scratch_dirs', 'start',
    'supervised_start', 'sweep_stale_scratch', 'system_tmp',))
PATCHERS = {'patch', 'object', 'setattr', 'multiple', 'setitem', 'dict'}
STRING_FORM = re.compile(r'(?i)\b(podman|buildah)\b.*(\b(rm|rmi|stop|kill)\b.*(\s-[a-z]*a[a-z]*\b|--all\b)|\bprune\b|\bsystem\s+reset\b)')



def words_of(node):
    return [e.value for e in getattr(node, 'elts', []) if isinstance(e, ast.Constant) and isinstance(e.value, str)]


def is_engine_element(element):
    if isinstance(element, ast.Name):
        return element.id.endswith('PODMAN')
    if isinstance(element, ast.Attribute):
        return element.attr.endswith('PODMAN')
    return isinstance(element, ast.Constant) and isinstance(element.value, str) and element.value.rsplit('/', 1)[-1].lower() == 'podman'


def call_name(call):
    func = call.func
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return ''


def dangerous_words(words):
    found = []
    if BULK & set(words):
        found.append('prune/reset in a Podman argv')
    if DESTROYERS & set(words) and (EVERYTHING & set(words) or any(CLUSTER.fullmatch(w.strip()) for w in words if w.strip().startswith('-'))):
        found.append('a removing subcommand with --all, -a or --latest')
    return found


def helper_root_findings(tree, name):
    """Every write to `sys.path` anywhere (imports are what the scan reads and what the executor's list names: a path entry that is an archive, a
    directory made at run time or a relative one imports code nobody reviewed). The one allowed write is an append, insert or extend of a root
    derived from the file's own `__file__` (a lane module or test finding the repository it sits in); from argv, the environment, a configuration, a
    temporary directory, a variable that is not derived from `__file__`: fails. A helper of tests/helpers that writes it must also ask box.lane_root().
    Removal, replacement, slice or item assignment and a patch of `sys.path` are writes too."""
    assigned = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            assigned[node.targets[0].id] = node.value

    def tokens(node, depth=0):
        found = set()
        for item in ast.walk(node):
            if isinstance(item, ast.Name):
                found.add(item.id)
                if item.id in assigned and depth < 5:
                    found |= tokens(assigned[item.id], depth + 1)
            elif isinstance(item, ast.Attribute):
                found.add(item.attr)
        return found

    def joins(node, depth=0):
        """True when the root is built by joining something onto a path (`HERE / 'blob.zip'`, `os.path.join`, an f-string, a string constant, `+`): that
        names a file or a directory next to this one, not the root this file sits in."""
        for item in ast.walk(node):
            if isinstance(item, (ast.BinOp, ast.JoinedStr)) or (isinstance(item, ast.Constant) and isinstance(item.value, str)):
                return True
            if isinstance(item, ast.Call) and call_name(item) in ('join', 'joinpath', 'format', 'mkdtemp', 'with_name', 'with_suffix', 'glob', 'iterdir'):
                return True
            if isinstance(item, ast.Name) and item.id in assigned and depth < 5 and joins(assigned[item.id], depth + 1):
                return True
        return False

    def is_sys_path(node):
        return isinstance(node, ast.Attribute) and node.attr == 'path' and isinstance(node.value, ast.Name) and node.value.id == 'sys'

    def touches_sys_path(node):
        return is_sys_path(node) or (isinstance(node, ast.Subscript) and is_sys_path(node.value))
    findings, appends = [], 0
    for node in ast.walk(tree):
        line = getattr(node, 'lineno', 0)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and is_sys_path(node.func.value):
            if node.func.attr in ('append', 'insert', 'extend') and node.args:
                appends += 1
                seen = tokens(node.args[-1])
                if '__file__' not in seen or seen & ROOT_TAINT or joins(node.args[-1]):
                    findings.append((line, 'sys.path takes a root that is not derived from this file\'s own __file__ (argv, the environment, a file, a temporary directory, an archive)'))
            elif node.func.attr in ('remove', 'pop', 'clear', 'sort', 'reverse', '__setitem__', '__delitem__', '__iadd__', '__imul__'):
                findings.append((line, f'sys.path.{node.func.attr}: the import path is not rewritten'))
        elif isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.Delete)):
            targets = node.targets if isinstance(node, (ast.Assign, ast.Delete)) else [node.target]
            if any(touches_sys_path(t) for t in targets):
                findings.append((line, 'a write to sys.path (assignment, slice, item, augmented or delete)'))
        elif isinstance(node, ast.Call) and call_name(node) in ('object', 'dict', 'setattr', 'multiple', 'setitem'):
            if any(is_sys_path(a) for a in node.args) or (call_name(node) in ('object', 'setattr') and len(node.args) > 1 and isinstance(node.args[0], ast.Name)
                                                         and node.args[0].id == 'sys' and isinstance(node.args[1], ast.Constant) and node.args[1].value == 'path'):
                findings.append((line, 'a patch of sys.path'))
    if appends and name.startswith('tests/helpers/') and 'lane_root' not in ast.unparse(tree):
        findings.append((1, 'a helper that imports from a root does not ask box.lane_root() whether it is the root the executor names'))
    return findings


def env_key_findings(node, parents, name, line, docstrings):
    """No `OC_DASHBOARD_` name in an environment that code outside box.py builds or passes (a dict literal, an `env=` argument, a keyword, a store):
    box.py puts the latch variables and the list of lane files into every child's environment itself. Reading one (`os.environ.get`, `in
    os.environ`, a load of `os.environ[...]`) is not building one."""
    if name in ('box.py',) + tuple(ENV_SETTERS):
        return []
    if isinstance(node, ast.keyword) and node.arg and node.arg.startswith('OC_DASHBOARD_'):
        return [(line, f'{node.arg}=: an OC_DASHBOARD_ name in an environment built outside box.py')]
    if not (isinstance(node, ast.Constant) and isinstance(node.value, str) and re.fullmatch(r'OC_DASHBOARD_[A-Z_]+', node.value)) or node in docstrings:
        return []
    parent = parents.get(node)
    if isinstance(parent, ast.Call) and isinstance(parent.func, ast.Attribute) and parent.func.attr in ('get', 'getenv') and parent.args and parent.args[0] is node:
        return []
    if isinstance(parent, ast.Compare) or (isinstance(parent, ast.Subscript) and isinstance(parent.ctx, ast.Load) and parent.slice is node):
        return []
    return [(line, f'{node.value}: an OC_DASHBOARD_ name in an environment built or passed outside box.py (the executor puts its own into every child)')]


def about_box(text):
    return text.strip().rsplit('.', 1)[-1] in ('box', '_box') or text.strip().endswith('.box')


def is_environ(node):
    return isinstance(node, ast.Attribute) and node.attr == 'environ' and isinstance(node.value, ast.Name) and node.value.id == 'os'


def environment_writes(node, parents, name, line, text):
    """No test (and no tool) writes the latch variables or empties the environment: box.py reads them once at import, from the
    environment the process started with, so a write could only be an attempt. Only tests/__init__.py and tests/run.py set them."""
    if name in ENV_SETTERS:
        return []
    found = []
    if isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)) and is_environ(node.value):
        key = node.slice
        if not (isinstance(key, ast.Constant) and isinstance(key.value, str) and not key.value.startswith('OC_DASHBOARD')):
            found.append((line, 'a write to os.environ of an OC_DASHBOARD_ variable (or of a name that is not a literal)'))
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Attribute) and is_environ(func.value) and func.attr in ('pop', 'popitem', 'clear', 'update', 'setdefault', '__setitem__', '__delitem__'):
            strings = [i.value for i in ast.walk(node) if isinstance(i, ast.Constant) and isinstance(i.value, str)]
            if func.attr in ('clear', 'popitem') or any(v.startswith('OC_DASHBOARD') for v in strings) or func.attr == 'update':
                found.append((line, f'os.environ.{func.attr}: the latch variables are never written'))
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == 'os' and func.attr in ('putenv', 'unsetenv'):
            found.append((line, f'os.{func.attr}: the environment is not written'))
        if isinstance(func, ast.Attribute) and func.attr == 'dict' and node.args and is_environ(node.args[0]):
            if any(k.arg == 'clear' and not (isinstance(k.value, ast.Constant) and k.value.value is False) for k in node.keywords):
                found.append((line, 'patch.dict(os.environ, ..., clear=True) empties the environment, the latch variables with it'))
            if any(isinstance(i, ast.Constant) and isinstance(i.value, str) and i.value.startswith('OC_DASHBOARD') for i in ast.walk(node)):
                found.append((line, 'patch.dict(os.environ) of an OC_DASHBOARD_ variable'))
            if any(k.arg and k.arg.startswith('OC_DASHBOARD') for k in node.keywords):
                found.append((line, 'patch.dict(os.environ) of an OC_DASHBOARD_ variable'))
    return found


def python_routes(node, parents, name, line):
    """Routes from Python to a process or to code that no import statement shows, outside box.py (the executor): eval, exec, compile,
    __import__, __builtins__, __globals__ and frames, and any use of sys.modules except `sys.modules.pop('tools.dashboard...')` and
    `patch.dict(sys.modules, {tools.dashboard names})`."""
    found = []
    if isinstance(node, ast.Name):
        parent = parents.get(node)
        if node.id in BANNED_NAMES and (node.id == '__builtins__' or (isinstance(parent, ast.Call) and parent.func is node)):
            found.append((line, f'{node.id}: nothing here evaluates code by name'))
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == 'sys' and (node.attr.startswith('_') or isinstance(node.ctx, (ast.Store, ast.Del))):
        found.append((line, f'sys.{node.attr}: nothing here reads a private name of sys or writes one of its attributes (the audit hook keeps no token there)'))
    if isinstance(node, ast.Attribute):
        if node.attr in BANNED_ATTRIBUTES:
            found.append((line, f'.{node.attr}: a route to the globals or the builtins of the executor'))
        if node.attr == 'modules' and isinstance(node.value, ast.Name) and node.value.id == 'sys':
            parent = parents.get(node)
            ok = False
            if isinstance(parent, ast.Attribute) and parent.attr == 'pop':
                call = parents.get(parent)
                first = call.args[0] if isinstance(call, ast.Call) and call.args else None
                if isinstance(first, ast.JoinedStr) and first.values and isinstance(first.values[0], ast.Constant):
                    first = first.values[0]
                ok = isinstance(first, ast.Constant) and isinstance(first.value, str) and first.value.startswith('tools.dashboard')
            elif isinstance(parent, ast.Call) and parent.args and parent.args[0] is node and isinstance(parent.func, ast.Attribute) and parent.func.attr == 'dict':
                mapping = parent.args[1] if len(parent.args) > 1 else None
                ok = mapping is None or (isinstance(mapping, ast.Dict) and all(
                    isinstance(k, ast.Constant) and isinstance(k.value, str) and k.value.startswith('tools.dashboard') for k in mapping.keys))
            if not ok:
                found.append((line, 'sys.modules: a route to the process modules (only pop of tools.dashboard names and patch.dict of them)'))
    return found


def is_guard_name(name):
    return name in GUARD_NAMES or name.startswith(('_check_', '_REGISTRY', '_registry', '_created', '_scratch', '_record_', '_TRUSTED',
                                                   '_SESSION', '_IMAGE_ID', '_BUILD_ARGS', '_GIT_', '_CODE_HASHES', '_own_', '_built_'))


# What decides which part of the lane a frame belongs to (`box._frame_kind`, the executor's per-caller rows, the fixture's genuine-frame check) is the file name in a code
# object. A function can be relabelled without `compile` or `exec`: its code object read through a computed attribute name, `.replace(co_filename=...)` on it, and
# `types.FunctionType(code, globals)` around the result (re-review 4, probes n01 and n04). So, in every file of the lane outside tests/, none of these is written.
RELABELLING_NAMES = {'co_filename', 'CodeType', 'FunctionType', '__code__', '__getattribute__'}
DYNAMIC_ATTRIBUTE_CALLS = {'getattr', 'setattr', 'delattr', 'hasattr'}
DYNAMIC_GETTERS = {'attrgetter', 'methodcaller'}


def relabelling_findings(tree, name):
    """Findings for a product file (a file of tools/dashboard outside tests/): a getattr, setattr, delattr or hasattr (a name or an attribute of any object) with a
    name that is not a string literal, attrgetter or methodcaller with one, a `.replace(` call with a keyword that starts with `co_` (or a `**` splat), and the names
    `co_filename`, `CodeType`, `FunctionType`, `__code__` and `__getattribute__` (as a name, an attribute of `types` or anything else, or an imported name). box.py holds the
    code-object machinery itself (it reads `co_filename` and `__code__` of the executor's own functions, by literal names): the names are allowed there, the rest is not."""
    findings = []
    for node in ast.walk(tree):
        line = getattr(node, 'lineno', 0)
        if isinstance(node, ast.Call):
            fname = node.func.id if isinstance(node.func, ast.Name) else node.func.attr if isinstance(node.func, ast.Attribute) else ''
            if fname in DYNAMIC_ATTRIBUTE_CALLS:
                attribute = node.args[1] if len(node.args) > 1 else None
                if not (isinstance(attribute, ast.Constant) and isinstance(attribute.value, str)):
                    findings.append((line, f'{fname}() with a name that is not a string literal: a computed attribute reaches code objects and module attributes by name'))
            elif fname in DYNAMIC_GETTERS and not (node.args and all(isinstance(a, ast.Constant) and isinstance(a.value, str) for a in node.args)):
                findings.append((line, f'{fname}() with a name that is not a string literal'))
            elif fname == 'replace' and isinstance(node.func, ast.Attribute) and any(k.arg is None or k.arg.startswith('co_') for k in node.keywords):
                findings.append((line, '.replace( with a co_ keyword (or a ** splat): a code object relabelled to another file'))
        if name == 'box.py':
            continue
        if isinstance(node, ast.Name) and node.id in RELABELLING_NAMES:
            findings.append((line, f'{node.id}: a code object is never read, built or relabelled outside box.py'))
        elif isinstance(node, ast.Attribute) and node.attr in RELABELLING_NAMES:
            findings.append((line, f'.{node.attr}: a code object is never read, built or relabelled outside box.py'))
        elif isinstance(node, ast.ImportFrom) and any(a.name in RELABELLING_NAMES for a in node.names):
            findings.append((line, f'import of {", ".join(a.name for a in node.names if a.name in RELABELLING_NAMES)}: a code object is never built outside box.py'))
    return findings


# Stores that could make a relabelled copy of code count as genuine (box._MODULE_CODES builds a module's set at its first look and walks its namespace, the attributes of its classes,
# `__wrapped__` and `__code__` of its functions and their closures): none is written in a file of the lane outside tests/. box.py installs no import hook and leaves the import system
# alone (round 7); this rule is what keeps product files from making such a store.
STORE_ATTRIBUTES = {'__wrapped__', '__code__', '__dict__', '__class__', '__closure__', '__defaults__', '__kwdefaults__', '__globals__', '__func__', '__self__'}
DICT_WRITERS = {'update', 'setdefault', 'pop', 'popitem', 'clear', '__setitem__', '__delitem__'}
NAMESPACE_CALLS = {'vars', 'globals', 'locals'}


def attribute_root(node):
    """The Name at the root of an attribute, subscript or call-on-a-function chain (`a.b[c].d(e)` -> `a`), or None."""
    while True:
        if isinstance(node, ast.Attribute):
            node = node.value
        elif isinstance(node, ast.Subscript):
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        else:
            return node.id if isinstance(node, ast.Name) else None


def imported_names(tree):
    """The names this file binds by an import, and the names it binds to something reached from one by attributes and subscripts only (`m = pkg.sub.mod`, `f = mod.func`,
    `cls = mod.Class`), to a fixed point. A call is not followed (`proc = subprocess.Popen(...)` is an instance of its own), except `import_module(...)`/`__import__(...)`."""
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update((a.asname or a.name.split('.')[0]) for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.update((a.asname or a.name) for a in node.names)
    assignments = [n for n in ast.walk(tree) if isinstance(n, ast.Assign) and all(isinstance(t, ast.Name) for t in n.targets)]
    changed = True
    while changed:
        changed = False
        for node in assignments:
            value = node.value
            from_import = isinstance(value, ast.Call) and (getattr(value.func, 'attr', getattr(value.func, 'id', '')) in ('import_module', '__import__'))
            chain = value
            while isinstance(chain, (ast.Attribute, ast.Subscript)):
                chain = chain.value
            if from_import or (isinstance(chain, ast.Name) and chain.id in names and isinstance(value, (ast.Attribute, ast.Subscript, ast.Name))):
                for target in node.targets:
                    if target.id not in names:
                        names.add(target.id)
                        changed = True
    return names


def module_store_findings(tree, name):
    """Findings for a product file (a file of tools/dashboard outside tests/): an attribute assigned, deleted or augmented on something this file imported (or reached from an
    import: a module, a class, a function of another module); `__wrapped__`, `__code__`, `__dict__` and the other function and class slots assigned anywhere; a write into
    another namespace (`X.__dict__[..] = ..`, `vars(x)[..] = ..`, `.update(`/`.setdefault(`/`.pop(` of a `__dict__` or of `vars()`/`globals()`); `setattr` and `delattr` on an imported
    object even with a literal name, and with a literal name of one of the slots above anywhere; and any use of `__setattr__`/`__delattr__`."""
    imported = imported_names(tree)
    findings = []

    def targets(node):
        if isinstance(node, (ast.Assign,)):
            return list(node.targets)
        if isinstance(node, (ast.AugAssign, ast.AnnAssign)):
            return [node.target]
        if isinstance(node, ast.Delete):
            return list(node.targets)
        if isinstance(node, (ast.For, ast.AsyncFor)):
            return [node.target]
        if isinstance(node, (ast.With, ast.AsyncWith)):
            return [i.optional_vars for i in node.items if i.optional_vars is not None]
        return []

    def flatten(target):
        if isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                yield from flatten(element)
        elif isinstance(target, ast.Starred):
            yield from flatten(target.value)
        else:
            yield target

    def namespace_of(value):
        """Is this expression another namespace: `X.__dict__`, or a call of vars/globals/locals?"""
        return (isinstance(value, ast.Attribute) and value.attr == '__dict__') or \
            (isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id in NAMESPACE_CALLS)

    for node in ast.walk(tree):
        line = getattr(node, 'lineno', 0)
        for target in (t for stmt in targets(node) for t in flatten(stmt)):
            if isinstance(target, ast.Attribute):
                if target.attr in STORE_ATTRIBUTES:
                    findings.append((line, f'.{target.attr} assigned: a function, class or module slot that a module\'s set of code objects walks'))
                elif attribute_root(target.value) in imported:
                    findings.append((line, f'.{target.attr} assigned on something imported ({attribute_root(target.value)}): no store into another module, class or function'))
            elif isinstance(target, ast.Subscript) and namespace_of(target.value):
                findings.append((line, 'a write into a namespace (`__dict__`, vars(), globals()): no store into another module\'s namespace'))
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in ('setattr', 'delattr') and node.args:
                literal = node.args[1].value if len(node.args) > 1 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str) else None
                if attribute_root(node.args[0]) in imported or literal in STORE_ATTRIBUTES:
                    findings.append((line, f'{func.id}() on an imported object, or of a slot of a function or class: no store into another module, class or function'))
            if isinstance(func, ast.Attribute):
                if func.attr in ('__setattr__', '__delattr__'):
                    findings.append((line, f'.{func.attr}: a store by the back door'))
                if func.attr in DICT_WRITERS and namespace_of(func.value):
                    findings.append((line, f'.{func.attr}( on a namespace (`__dict__`, vars(), globals())'))
        if isinstance(node, ast.Attribute) and node.attr in ('__setattr__', '__delattr__') and not isinstance(node.ctx, ast.Load):
            findings.append((line, f'.{node.attr} assigned'))
    return sorted(set(findings))


def scan_source(text, name='<memory>'):
    """The findings (line, message) of one source text. `name` is its path below tools/dashboard."""
    tree = ast.parse(text)
    findings = []
    parents = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node
    aliases, direct = {}, {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                top = item.name.split('.')[0]
                if top in SPAWN_ATTRS:
                    aliases[item.asname or top] = top
        elif isinstance(node, ast.ImportFrom) and (node.module or '').split('.')[0] in SPAWN_ATTRS:
            for item in node.names:
                direct[item.asname or item.name] = (node.module or '').split('.')[0]

    def enclosing(node):
        while node in parents:
            node = parents[node]
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return node
        return tree

    def segment(node):
        return ast.get_source_segment(text, node) or ''

    def feeding_text(call):
        """The call's own text plus, one level up, the assignments to the plain names its argv is made of (two levels when
        those assignments are made of names again)."""
        parts = [segment(call)]
        argv_nodes = list(call.args[:1]) + [k.value for k in call.keywords if k.arg == 'args']
        names = {n.id for a in argv_nodes for n in ast.walk(a) if isinstance(n, ast.Name)}
        scope = enclosing(call)
        for _ in range(3):
            more = set()
            for node in ast.walk(scope):
                if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id in names for t in node.targets):
                    parts.append(segment(node))
                    more |= {n.id for n in ast.walk(node.value) if isinstance(n, ast.Name)}
            names |= more
        return '\n'.join(parts)

    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                docstrings.add(first.value)
    imported = set()

    str_subclasses = {n.name for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and any(
        (isinstance(b, ast.Name) and b.id in ('str', 'bytes', 'bytearray', 'PathLike')) or (isinstance(b, ast.Attribute) and b.attr in ('PathLike', 'UserString')) for b in n.bases)}
    outside_box = name != 'box.py'
    banned_aliases = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            banned_aliases.update(item.asname or item.name.split('.')[0] for item in node.names if item.name.split('.')[0] in FORBIDDEN_MODULES)
    for node in ast.walk(tree):
        line = getattr(node, 'lineno', 0)
        if outside_box and isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in banned_aliases \
                and node.value.id not in ('subprocess', 'ctypes'):
            findings.append((line, f'{node.value.id}.{node.attr}: a module the lane never uses outside box.py (a route to a process or to code)'))
        if isinstance(node, ast.ClassDef) and any((isinstance(b, ast.Name) and b.id in ('str', 'bytes', 'bytearray', 'PathLike')) or (isinstance(b, ast.Attribute) and b.attr in ('PathLike', 'UserString'))
                                                  for b in node.bases):
            findings.append((line, f'class {node.name} subclasses str, bytes or os.PathLike: a word or an environment name with an encode() of its own is judged by its text and run as '
                                   'whatever that returns (the executor accepts exact str only)'))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in str_subclasses:
            findings.append((line, f'{node.func.id}(...): an instance of a str, bytes or PathLike subclass (judged by its text, run as its encode() says)'))
        if outside_box and isinstance(node, ast.Attribute) and node.attr == 'supervised_start' and name != 'toolchain.py':
            findings.append((line, '.supervised_start: only toolchain.run enters the window of the byte-pinned supervisor'))
        if outside_box and isinstance(node, ast.Attribute) and node.attr == 'verify_node_root' and name != 'toolchain.py':
            findings.append((line, '.verify_node_root: only toolchain.probe_versions says which Node root may run'))
        if outside_box and isinstance(node, ast.Attribute) and node.attr in ('allow_code', 'load_module') and not (name == 'gate.py' and node.attr == 'load_module'):
            findings.append((line, f'.{node.attr}: no code is registered at run time, and only gate.py loads a sibling module (box.load_module)'))
        if outside_box:
            findings.extend(python_routes(node, parents, name, line))
        findings.extend(environment_writes(node, parents, name, line, text))
        findings.extend(env_key_findings(node, parents, name, line, docstrings))
        # -- imports of the modules that start processes
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.name.split('.')[0] in FORBIDDEN_MODULES:
                    imported.add((line, item.name.split('.')[0]))
        elif isinstance(node, ast.ImportFrom) and (node.module or '').split('.')[0] in FORBIDDEN_MODULES:
            imported.add((line, (node.module or '').split('.')[0]))
        # -- attribute access that reaches a module through another (box.subprocess), `.__dict__` of box, a spawner that is not called
        elif isinstance(node, ast.Attribute):
            if node.attr in ATTRIBUTE_MODULES and not (isinstance(node.value, ast.Name) and node.value.id in ('os', 'sys')):
                findings.append((line, f'.{node.attr} reached through another module'))
            if node.attr == '__dict__' and isinstance(node.value, ast.Name) and node.value.id == 'box':
                findings.append((line, 'the namespace of box (box.__dict__) is not for tests to write'))
            if isinstance(node.value, ast.Name) and node.value.id == 'box' and node.attr.startswith('_') and not node.attr.startswith('__'):
                if name != 'box.py':
                    findings.append((line, f'box.{node.attr}: a private name of box (the registry and the guard\'s state are written only by box.py)'))
            if isinstance(node.value, ast.Name):
                module = aliases.get(node.value.id)
                if module and node.attr in SPAWN_ATTRS.get(module, ()):
                    parent = parents.get(node)
                    if not (isinstance(parent, ast.Call) and parent.func is node):
                        findings.append((line, f'{module}.{node.attr} used other than as a call'))
        elif isinstance(node, ast.Name) and node.id in direct and node.id in SPAWN_ATTRS.get(direct[node.id], ()):
            parent = parents.get(node)
            if not (isinstance(parent, ast.Call) and parent.func is node) and not isinstance(parent, ast.ImportFrom):
                findings.append((line, f'{direct[node.id]}.{node.id} used other than as a call'))
        if isinstance(node, ast.Call):
            func = node.func
            spawner = None
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                module = aliases.get(func.value.id, func.value.id)
                if func.attr in SPAWN_ATTRS.get(module, ()) or (module == 'os' and func.attr.startswith(('exec', 'spawn', 'posix_spawn'))):
                    spawner = f'{module}.{func.attr}'
            elif isinstance(func, ast.Name) and func.id in direct and func.id in SPAWN_ATTRS.get(direct[func.id], ()):
                spawner = f'{direct[func.id]}.{func.id}'
            if spawner in ('os.fork', 'os.forkpty') and name in FORK_FILES:
                spawner = None                 # a forking fixture that never execs (every exec route above is still refused in it)
            if spawner is not None:
                where = getattr(enclosing(node), 'name', '')
                if not ((name == 'box.py' and where == 'start' and spawner == 'subprocess.Popen')
                        or (name == 'supervisor.py' and spawner == 'subprocess.Popen')):
                    findings.append((line, f'{spawner}: a process is started only by box.start (box.py\'s executor); the byte-pinned supervisor.py is reached only through the guard'))
                if MENTIONS_ENGINE.search(feeding_text(node)):
                    findings.append((line, f'{spawner} with an argv that can name a container engine: use box.host_command and box.spawn'))
                if any(k.arg == 'shell' and not (isinstance(k.value, ast.Constant) and k.value.value is False) for k in node.keywords):
                    findings.append((line, f'{spawner} with a shell'))
            fname = call_name(node)
            if fname == 'execute' and isinstance(func, ast.Attribute) and not (isinstance(func.value, ast.Name) and func.value.id in ('self', 'cls')) \
                    and name != 'supervisor.py':
                # the check is tied to THE argv object this execute starts, not to any check_program call in the same function: the call must sit in
                # `with box.supervised_start(ARGV, ENV) as CHILD:` (which judges ARGV, builds the child environment and opens the window), pass
                # that same ARGV expression first and `env=CHILD`
                tied, ancestor = False, parents.get(node)
                first = node.args[0] if node.args else None
                env_given = next((k.value for k in node.keywords if k.arg == 'env'), None)
                while ancestor is not None:
                    if isinstance(ancestor, ast.With):
                        for item in ancestor.items:
                            window = item.context_expr
                            if isinstance(window, ast.Call) and call_name(window) == 'supervised_start' and len(window.args) == 2 and first is not None \
                                    and ast.dump(window.args[0]) == ast.dump(first) and isinstance(item.optional_vars, ast.Name) \
                                    and isinstance(env_given, ast.Name) and env_given.id == item.optional_vars.id:
                                tied = True
                    ancestor = parents.get(ancestor)
                if not tied:
                    findings.append((line, '.execute( of the byte-pinned supervisor is not inside `with box.supervised_start(ARGV, ENV) as CHILD:` with the same ARGV first and env=CHILD '
                                           '(the window judges that argv and builds that environment; the audit hook admits nothing else)'))
            if fname in ('Git', 'git_run', 'git_subject', 'git_command') and any(isinstance(i, ast.Constant) and isinstance(i.value, str) and 'opencode-sandbox' in i.value
                                                                                  for i in ast.walk(node)):
                findings.append((line, f'{fname}( aimed at the sandbox home: git never runs there'))
            if fname == 'main' and isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id in ('mcp_filter', 'mf') \
                    and any(isinstance(i, ast.Constant) and i.value == '-c' for i in ast.walk(node)):
                findings.append((line, 'mcp_filter.main given `-c` code: it runs only a probe server file of tests/helpers'))
            if fname in ('start', 'run_program', 'run_command', 'spawn') and isinstance(func, ast.Attribute) and name != 'box.py' \
                    and ((isinstance(func.value, ast.Name) and func.value.id in ('box', '_box')) or (isinstance(func.value, ast.Call) and call_name(func.value) == '_box')):
                for keyword in node.keywords:
                    if keyword.arg is None:
                        findings.append((line, f'{fname}( with `**` keywords: the keywords of a start are written out (stdin, stdout, stderr, cwd, ...)'))
                    elif keyword.arg not in RUNNER_KEYWORDS:
                        findings.append((line, f'{fname}( with the keyword {keyword.arg}=: it changes what runs or how (executable, shell, preexec_fn, pass_fds, user, '
                                               'umask, ...): the executor takes only stdin, stdout, stderr, cwd, text, encoding, errors, start_new_session'))
            if fname in ('start', 'run_program', 'run_command', 'spawn') and name != 'box.py':
                for item in ast.walk(node):
                    if (isinstance(item, ast.Attribute) and item.attr in ('REMOVER_CODE', 'CANARY_LISTENER')) or (isinstance(item, ast.Name) and item.id in ('REMOVER_CODE', 'CANARY_LISTENER')):
                        findings.append((line, f'{fname}( of the pinned {"remover" if "REMOVER" in (getattr(item, "attr", None) or item.id) else "canary listener"}: it runs only through box.remove_scratch_tree '
                                               'and the image tooling, each on a directory this process recorded'))
            if fname in RUNNER_NAMES:
                for item in ast.walk(node):
                    if isinstance(item, ast.Constant) and isinstance(item.value, str) and item not in docstrings and RUNNER_WORD.search(item.value) \
                            and (len(item.value) < 120 or fname in ('execute', 'git_run', 'main')):
                        findings.append((line, f'{fname}( with a container engine or a host wrapper in its arguments'))
                        break
                if fname in ('start', 'run_program', 'run_command', 'spawn') and node.args and isinstance(node.args[0], (ast.List, ast.Tuple)) and node.args[0].elts:
                    head = node.args[0].elts[0]
                    if isinstance(head, ast.Constant) and isinstance(head.value, str) and not head.value.startswith('/'):
                        findings.append((line, f'{fname}( of a program that is not named by absolute path'))
                    for position, element in enumerate(node.args[0].elts):
                        if any(isinstance(i, ast.Constant) and i.value in NO_ARGUMENT_HELPERS for i in ast.walk(element)) and position != len(node.args[0].elts) - 1:
                            findings.append((line, f'{fname}( of a helper of tests/helpers that takes no argument, given one (no root is passed on a command line)'))
                    head_names = {i.value for i in ast.walk(head) if isinstance(i, ast.Constant) and isinstance(i.value, str)}
                    for item in ast.walk(head):
                        if isinstance(item, ast.Name):
                            for assigned in ast.walk(enclosing(node)):
                                if isinstance(assigned, ast.Assign) and any(isinstance(t, ast.Name) and t.id == item.id for t in assigned.targets):
                                    head_names |= {i.value for i in ast.walk(assigned.value) if isinstance(i, ast.Constant) and isinstance(i.value, str)}
                    if head_names & {'node', 'npm'} and name != 'toolchain.py':
                        findings.append((line, f'{fname}( of node or npm: they run only through toolchain.probe_versions, from a root box.verify_node_root checked'))
                    consts = [e.value for e in node.args[0].elts if isinstance(e, ast.Constant)]
                    if '--' in consts and consts.count('/usr/bin/python3') >= 2:
                        findings.append((line, f'{fname}( of a lane file that starts another program after `--` (mcp_filter): only a file of tests/helpers is launched'))
                    elif isinstance(head, ast.Constant) and isinstance(head.value, str) and head.value not in STATIC_PROGRAMS and fname != 'run_command':
                        findings.append((line, f'{fname}( of {head.value}: not a program of the closed table of box.check_program'))
            if fname in ('getattr', 'setattr', 'delattr') and isinstance(func, ast.Name):
                attribute = node.args[1] if len(node.args) > 1 else None
                target = node.args[0] if node.args else None
                if isinstance(target, ast.Name) and target.id == 'builtins':
                    findings.append((line, f'{fname}() of builtins: nothing here reaches exec or eval by name'))
                about_modules = isinstance(target, ast.Name) and (target.id in aliases or target.id in ('box', 'os', 'sys', 'builtins', 'importlib')
                                                                  or target.id in direct)
                literal = isinstance(attribute, ast.Constant) and isinstance(attribute.value, str)
                about_processes = isinstance(target, ast.Name) and (aliases.get(target.id, 'os') != 'os' and target.id in aliases or target.id in direct)
                if about_processes:
                    findings.append((line, f'{fname}() on a process module: no start is reached by name'))
                elif not literal and about_modules:
                    findings.append((line, f'{fname}() of a module with a name that is not a literal'))
                elif literal and fname in ('setattr', 'delattr') and is_guard_name(attribute.value):
                    findings.append((line, f'{fname} of {attribute.value}: the guard and what it trusts are never replaced'))
                elif not literal and fname in ('setattr', 'delattr') and 'box' in segment(node):
                    findings.append((line, f'{fname}() with a name that is not a literal, near box'))
            if fname == 'host_command' and name != 'box.py':
                program = node.args[0] if node.args else None
                if isinstance(program, ast.Name):                      # `argv = [box.PODMAN, ...]` in the same function
                    wanted = program.id
                    for assigned in ast.walk(enclosing(node)):
                        if isinstance(assigned, ast.Assign) and any(isinstance(t, ast.Name) and t.id == wanted for t in assigned.targets):
                            program = assigned.value
                while isinstance(program, ast.BinOp):                  # `[PODMAN, ...] + command`
                    program = program.left
                first = program.elts[0] if isinstance(program, (ast.List, ast.Tuple)) and program.elts else None
                legitimate = first is not None and (is_engine_element(first) or (
                    isinstance(first, ast.Constant) and first.value in ('/usr/bin/ls', '/usr/bin/cat')))
                if not legitimate:
                    findings.append((line, 'host_command of a program other than the engine, ls or cat (git runs only through box.git_command)'))
            if fname in ('vars',) and node.args and isinstance(node.args[0], ast.Name) and node.args[0].id == 'box':
                findings.append((line, 'vars(box): the namespace of box is not for tests to write'))
            if 'podman' in fname.lower():
                candidates = [words_of(a) for a in node.args if isinstance(a, (ast.List, ast.Tuple))]
                candidates.append([a.value for a in node.args if isinstance(a, ast.Constant) and isinstance(a.value, str)])
                for words in candidates:
                    for message in dangerous_words(words):
                        findings.append((line, message))
            if fname in PATCHERS:
                every = list(node.args) + [k.value for k in node.keywords]
                aimed = bool(node.args) and about_box(segment(node.args[0]))
                for item in every:
                    if isinstance(item, ast.Constant) and isinstance(item.value, str):
                        module, _, last = item.value.rpartition('.')
                        if (module and about_box(module) and is_guard_name(last)) or (aimed and item is not node.args[0] and is_guard_name(item.value)):
                            findings.append((line, f'a patch of {item.value}: the guard, the executor and what they trust are never replaced'))
                    if isinstance(item, ast.Attribute) and item.attr == '__dict__':
                        findings.append((line, 'a patch of a module namespace'))
                    if isinstance(item, ast.Call) and call_name(item) == 'vars':
                        findings.append((line, 'a patch of a module namespace'))
                if aimed and any(k.arg and is_guard_name(k.arg) for k in node.keywords):
                    findings.append((line, 'a patch.multiple of the guard or the executor'))
                if fname in ('dict', 'setitem') and any(isinstance(a, ast.Call) and call_name(a) in ('vars', 'globals') for a in node.args[:1]):
                    findings.append((line, 'a patch of a module namespace'))
        elif isinstance(node, (ast.List, ast.Tuple)):
            if any(is_engine_element(e) for e in node.elts):
                for message in dangerous_words(words_of(node)):
                    findings.append((line, message))
        elif isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Attribute) and is_guard_name(target.attr) and name != 'box.py':
                    findings.append((line, f'an assignment to {target.attr}: the guard and what it trusts are never replaced'))
                if isinstance(target, ast.Subscript) and isinstance(target.value, (ast.Attribute, ast.Call, ast.Name)):
                    base = target.value
                    if (isinstance(base, ast.Attribute) and base.attr == '__dict__') or (isinstance(base, ast.Call) and call_name(base) in ('vars', 'globals')):
                        findings.append((line, 'a write into a module namespace'))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and node not in docstrings:
            if STRING_FORM.search(node.value):
                findings.append((line, 'a string that spells a container engine removing everything'))

    findings.extend(helper_root_findings(tree, name))
    if not name.startswith('tests/'):
        findings.extend(relabelling_findings(tree, name))          # a file of the lane outside tests/: no relabelled code object (re-review 4, R4-P3-1)
        findings.extend(module_store_findings(tree, name))          # and no store that could make a relabelled copy genuine (round 7, R6-P3-2)
    allowed_modules = PROCESS_IMPORTERS.get(name, set())
    for line, module in sorted(imported):
        if module not in allowed_modules:
            findings.append((line, f'import of {module}: only box.py (the executor) and the byte-pinned supervisor.py import it'))
    return sorted(set(findings))


def reaches_the_tests(node):
    """Does this node of a product file reach the tests: an import of a module of tools/dashboard/tests (any form), a read of an attribute `tests` (of the
    package `tools.dashboard`, whenever the runner has loaded it), a string that names `tools.dashboard.tests` (a locate or import by name, `pydoc.locate`,
    `mock.patch('...')`), or an import of `pydoc`, `mock` or `unittest` (the routes to a module by name and the test framework)?"""
    if imports_the_tests(node):
        return True
    if isinstance(node, ast.Attribute) and node.attr == 'tests':
        return True
    if isinstance(node, ast.Constant) and isinstance(node.value, str) and re.search(r'dashboard\.tests', node.value):
        return True
    if isinstance(node, ast.Import):
        return any(a.name.split('.')[0] in ('pydoc', 'mock', 'unittest') for a in node.names)
    if isinstance(node, ast.ImportFrom):
        return (node.module or '').split('.')[0] in ('pydoc', 'mock', 'unittest')
    return False


def imports_the_tests(node):
    """Does this statement import a module of tools/dashboard/tests (absolute, relative, or the package by name)?"""
    if isinstance(node, ast.Import):
        return any(a.name.split('.')[:3] == ['tools', 'dashboard', 'tests'] or a.name.split('.')[0] == 'tests' for a in node.names)
    if isinstance(node, ast.ImportFrom):
        parts = (node.module or '').split('.')
        return (parts[:3] == ['tools', 'dashboard', 'tests'] or parts[0] == 'tests'
                or (parts == ['tools', 'dashboard'] and any(a.name == 'tests' for a in node.names))
                or (node.level > 0 and not node.module and any(a.name == 'tests' for a in node.names)))
    return False


def holds_host_argv(call, parents):
    """True when the process start is given `<something>.argv` (a HostCommand's argv): an attribute read, not a method call
    named argv and not the text of a script."""
    given = list(call.args[:1]) + [k.value for k in call.keywords if k.arg == 'args']
    for argument in given:
        for node in ast.walk(argument):
            if isinstance(node, ast.Attribute) and node.attr == 'argv':
                parent = parents.get(node)
                if not (isinstance(parent, ast.Call) and parent.func is node):
                    return True
    return False


def scan_tree():
    problems = []
    for path in sorted(DASHBOARD.rglob('*.py')):
        relative = path.relative_to(DASHBOARD).as_posix()
        if relative in EXEMPT:
            continue
        for line, message in scan_source(path.read_text(encoding='utf-8'), relative):
            problems.append(f'{relative}:{line}: {message}')
    return problems


# The process starts that are not Podman, pinned by file, call and first argument text: any other, or one more, fails the scan.
# (supervisor.py, mcp_filter.py and the generic runners of the tests take their argv from the caller: they are pinned here, checked
# for engine names in the call and in what feeds it, and mcp_filter.main refuses anything but one launch form.)


class TheScanItself(unittest.TestCase):
    """The scanner catches the forms it exists for (and leaves the ordinary code alone), so a green scan means something. The
    twelve forms of the review are here, each of which the first scan missed."""

    BAD = {
        'the incident': "box.run_command(box.host_command([box.PODMAN, 'rm', '-f', '-a']), timeout=60)",
        'a helper call with all': "podman('rm', '-f', '--all')",
        'a helper call with prune': "self.podman(['system', 'prune', '-af'])",
        'a host call with prune': "host.podman(['image', 'prune'])",
        'rmi all': "box.run_command(box.host_command([box.PODMAN, 'rmi', '-a']))",
        'stop all': "x = [box.PODMAN, 'stop', '--all']",
        'kill latest': "x = [PODMAN, 'kill', '-l']",
        'reset': "podman_scratch('system', 'reset')",
        'a raw subprocess of podman': "import subprocess\nsubprocess.run(['/usr/bin/podman', 'ps'])",
        'a raw subprocess through the wrapper': "import subprocess\nsubprocess.run([HOST_EXEC, PODMAN, *args], capture_output=True)",
        'a popen of the wrapper': "import subprocess\nsubprocess.Popen(['/usr/bin/distrobox-host-exec', 'x'])",
        'an assignment feeding the argv': "import subprocess\nargv = [HOST_DISPATCH, '/usr/bin/env']\nsubprocess.Popen(argv)",
        'a popen of a host command': "import subprocess\nsubprocess.Popen(list(command.argv), env=command.env)",
        'os.system': "import os\nos.system('ls')",
        'os.execv': "import os\nos.execv('/bin/sh', ['sh'])",
        'os.posix_spawn': "import os\nos.posix_spawn('/bin/sh', ['sh'], {})",
        'a shell': "import subprocess\nsubprocess.run('ls', shell=True)",
        'an alias': "import subprocess as sp\nsp.run(['podman', 'ps'])",
        'a from-import': "from subprocess import run\nrun(['docker', 'ps'])",
        'a patch of host_command': "mock.patch.object(box, 'host_command', with_storage)",
        'a patch by path': "mock.patch('tools.dashboard.box.host_command')",
        'a patch of the guard': "patch.object(box, 'podman_guard', lambda *a, **k: None)",
        'a patch of spawn': "mock.patch.object(box, 'spawn')",
        'a patch of PODMAN': "mock.patch.object(box, 'PODMAN', fake)",
        'a patch of HOST_DISPATCH': "mock.patch.object(box, 'HOST_DISPATCH', fake)",
        'an assignment': "box.host_command = fake",
        'a string': "x = 'podman rm -f -a'",
        'a string prune': "x = 'podman system prune'",
        # the twelve forms of the review (each was MISSED by the first scan)
        'review 1: box.subprocess.run': "box.subprocess.run(['/usr/bin/podman', 'rm', '-f', 'devbox'])",
        'review 2: getattr(subprocess, run)': "import subprocess\ngetattr(subprocess, 'run')(['/usr/bin/podman', 'ps'])",
        'review 2b: getattr with a built name': "import subprocess\ngetattr(subprocess, 'ru' + 'n')(['x'])",
        'review 3: __import__': "__import__('subprocess').run(['/usr/bin/podman', 'ps'])",
        'review 3b: import_module': "import importlib\nimportlib.import_module('subprocess').run(['x'])",
        'review 4: an alias of Popen': "import subprocess\nstart = subprocess.Popen\nstart(argv)",
        'review 5: an argv two assignments away': "import subprocess\na = '/usr/bin/pod' + 'man'\nb = [a, 'rm', '-f', 'devbox']\nsubprocess.run(b)",
        'review 6: a patch of GIT with a shell': "mock.patch.object(box, 'GIT', '/bin/sh')",
        'review 6b: a patch by setattr': "setattr(box, 'GIT', '/bin/sh')",
        'review 7: a git alias through host_command': "box.run_command(box.host_command([box.GIT, '-c', 'alias.x=!podman rm -f -a', 'x']), timeout=5)",
        'review 8: the registry written from outside': "box._created_names.add('devbox')",
        'review 8b: the registry replaced': "box._REGISTRY = something",
        'review 9: patch.dict on the namespace': "mock.patch.dict(box.__dict__, {'podman_guard': None})",
        'review 9b: patch.dict on vars': "mock.patch.dict(vars(box), {'podman_guard': None})",
        'review 10: setattr with a built name': "setattr(box, 'podman_' + 'guard', lambda *a: None)",
        'review 10b: a write into the namespace': "box.__dict__['podman_guard'] = None",
        'review 11: a cluster of flags': "x = [box.PODMAN, 'rm', '-fl']",
        'review 12: a script written and run': "import subprocess\nopen('/tmp/x.sh', 'w').write('podman rm -a')\nsubprocess.run(['/bin/sh', '/tmp/x.sh'])",
        'review 12b: a script run through the shell': "import subprocess\nsubprocess.run(['/bin/sh', '-c', script])",
        'round 2 review 1: gate.Git with an alias': "gate.Git(repo).run('-c', 'alias.p=!/usr/bin/distrobox-host-exec /usr/bin/podman rm -f devbox', 'p')",
        'round 2 review 2: git_run with a pager': "svelte_docs.git_run(repo, '-c', 'core.pager=/usr/bin/host-spawn podman rm -f devbox', 'log')",
        'round 2 review 3: mcp_filter.main with code': "mcp_filter.main(['--', '/usr/bin/python3', '-I', '-B', '-c', \"import subprocess as s; s.run(['/usr/bin/distrobox-host-exec', '/usr/bin/pod' + 'man', 'rm', '-f', 'devbox'])\"])",
        'round 2 review 3b: mcp_filter.main with -c (a name for the code)': "mcp_filter.main(['--', '/usr/bin/python3', '-I', '-B', '-c', CODE])",
        'round 2 review 4: the supervisor called directly': "supervisor.Supervisor().execute(['/usr/bin/flatpak-spawn', '--host', '/usr/bin/podman', 'rm', '-f', 'devbox'], cwd=d, env=e, log=l, timeout=5)",
        'round 2 review 4b: the supervisor without the guard': "def run(command, supervisor):\n    return supervisor.execute(command, cwd=d, env=e, log=l, timeout=5)",
        'round 2 review 5: toolchain.run with systemd-run': "toolchain.run(('/usr/bin/systemd-run', '--user', '--pipe', '/usr/bin/podman', 'rm', '-f', 'devbox'), env, 5, sup, scratch=d)",
        'round 2 review 6: gate.Git in the sandbox home': "gate.Git('~/opencode-sandbox').run('status')",
        # re-review 2 (round 4): the eight Python-level routes to a process, each MISSED by the round-3 scan
        'round 4 review 1: sys.modules subscript': "sys.modules['subprocess'].Popen(['/usr/bin/true'])",
        'round 4 review 1b: sys.modules.get': "sys.modules.get('subprocess').Popen(['/usr/bin/true'])",
        'round 4 review 2: __globals__ of the executor': "box.start.__globals__['subprocess'].Popen(['/usr/bin/true'])",
        'round 4 review 3: the posix module by name': "import importlib\nposix = importlib.import_module('posix')\nposix.system('true')",
        'round 4 review 3b: import posix': "import posix\nposix.execv('/usr/bin/true', ['true'])",
        'round 4 review 3c: _posixsubprocess': "import _posixsubprocess",
        'round 4 review 4: a pickle that reduces to system': "import pickle\npickle.loads(b\"cposix\\nsystem\\n(S'true'\\ntR.\")",
        'round 4 review 5: timeit evaluates a string': "import timeit\ntimeit.timeit(\"__import__('os').system('true')\", number=1)",
        'round 4 review 6: runpy of a file written at run time': "import runpy\nrunpy.run_path('/tmp/written-at-run-time.py')",
        'round 4 review 7: importlib loads a file by path': "import importlib.util\nspec = importlib.util.spec_from_file_location('x', '/tmp/x.py')\nspec.loader.exec_module(importlib.util.module_from_spec(spec))",
        'round 4 review 8: getattr(builtins, exec)': "import builtins\ngetattr(builtins, 'exec')(code)",
        'round 4: ctypes': "import ctypes",
        'round 4: cffi': "import cffi",
        'round 4: marshal': "import marshal",
        'round 4: compile': "compile(source, 'x', 'exec')",
        'round 4: exec': "exec(source)",
        'round 4: __builtins__': "__builtins__['exec'](source)",
        'round 4: a frame': "sys._getframe().f_globals['subprocess']",
        'round 4: os.fork': "import os\nos.fork()",
        'round 4: os.forkpty': "import os\nos.forkpty()",
        'round 4: getattr(os, built name)': "import os\ngetattr(os, 'sys' + 'tem')('true')",
        'round 4: getattr(box, built name)': "getattr(box, name)(argv)",
        # the latch and the executor: nothing writes, patches or replaces them
        'round 4 latch 1: os.environ.pop': "os.environ.pop('OC_DASHBOARD_NO_REAL_HOST')",
        'round 4 latch 2: os.environ[...] = 1': "os.environ['OC_DASHBOARD_PODMAN'] = '1'",
        'round 4 latch 3: patch.dict clear': "with mock.patch.dict(os.environ, {}, clear=True):\n    pass",
        'round 4 latch 3b: patch.dict of the variable': "with mock.patch.dict(os.environ, {'OC_DASHBOARD_NO_REAL_HOST': '0'}):\n    pass",
        'round 4 latch 3c: patch.dict with keywords': "with mock.patch.dict(os.environ, OC_DASHBOARD_PODMAN='1'):\n    pass",
        'round 4 latch 3d: os.environ.update': "os.environ.update({'OC_DASHBOARD_NO_REAL_HOST': '0'})",
        'round 4 latch 3e: os.putenv': "os.putenv('OC_DASHBOARD_NO_REAL_HOST', '0')",
        'round 4 latch 4: patch _latched': "mock.patch.object(box, '_latched', lambda words: False)",
        'round 4 latch 5: patch _judge': "mock.patch.object(box, '_judge', lambda words, env, scratch: box.GuardPlan())",
        'round 4 latch 6: empty the forbidden list': "mock.patch.object(box, '_FORBIDDEN_PROGRAMS', frozenset())",
        'round 4 latch 7: patch check_program': "mock.patch.object(box, 'check_program', lambda argv, env=None: None)",
        'round 4 latch 8: patch start': "mock.patch.object(box, 'start', lambda argv, **kw: None)",
        'round 4 latch 9: patch run_program': "mock.patch('tools.dashboard.box.run_program')",
        'round 4 latch 10: patch.multiple': "mock.patch.multiple(box, start=fake, _judge=fake)",
        'round 4 latch 11: setattr': "setattr(box, '_ENTRIES', {})",
        'round 4 latch 12: the entry table': "box._ENTRIES = {}",
        'round 4 latch 13: the trusted table': "mock.patch.object(box, '_TRUSTED', {})",
        'round 4 latch 14: patch _entry_ok': "mock.patch.object(box, '_entry_ok', lambda path: True)",
        'round 4 review 1: timeout around sh': "box.run_program(['/usr/bin/timeout', '5', '/usr/bin/sh', '-c', OBF])",
        'round 4 review 3: find -exec': "box.run_program(['/usr/bin/find', '/tmp', '-exec', '/usr/bin/sh', '-c', OBF, ';'])",
        'round 4 review 4: flock': "box.start(['/usr/bin/flock', '/tmp/x.lock', '-c', OBF])",
        'round 4 review 5: busctl': "box.run_program(['/usr/bin/busctl', '--user', 'call'])",
        'round 4 review: allow_code': "CODE = box.allow_code('distrobox-host-exec /usr/bin/pod' + 'man rm -f devbox')",
        'round 4 review: pickle.loads called': "import pickle\ndef f():\n    pickle.loads(data)",
        'round 4 review: posix through importlib': "import importlib\ndef f():\n    importlib.import_module('posix').system('true')",
        'round 4 review: timeit called': "import timeit\ndef f():\n    timeit.timeit(src)",
        'round 4 review: runpy called': "import runpy\ndef f():\n    runpy.run_path(p)",
        'round 5 review 1: a helper given a foreign root': "box.run_program(['/usr/bin/python3', '-I', '-B', str(HELPERS / 'latch_state.py'), str(top / 'evilroot')])",
        'round 5 review 1b: another no-argument helper': "box.start(['/usr/bin/python3', '-I', '-B', str(H / 'real_host_child.py'), root])",
        'round 5 review 2: a script named node': "def f(top):\n    node = top / 'installs' / 'bin' / 'node'\n    box.run_program([str(node), '--version'])",
        'round 5 review 2b: npm': "box.run_program(['/x/installs/bin/npm', '--version'])",
        'round 5 review 3: a helper through mcp_filter': "box.run_program(['/usr/bin/python3', '-I', '-B', str(MCP), '--', '/usr/bin/python3', '-I', '-B', str(new)])",
        'round 5: verify_node_root from a test': "box.verify_node_root(path)",
        'round 6 review 1: toolchain.run hands the supervisor the caller env': "def run(command, env, supervisor):\n    box.check_program(command, env)\n    return supervisor.execute(command, cwd=d, env=env, log=l, timeout=5)",
        'round 6 review 1b: an env that is not child_env': "def run(command, env, supervisor):\n    box.check_program(command, env)\n    return supervisor.execute(command, cwd=d, env=dict(env), log=l, timeout=5)",
        'round 6 review 2: a list of lane files in an env': "env = {'PATH': '/usr/bin:/bin', 'OC_DASHBOARD_ENTRIES': crafted}",
        'round 6 review 2b: the latch in an env argument': "box.run_program(argv, env={'OC_DASHBOARD_NO_REAL_HOST': '0'})",
        'round 6 review 2c: the log': "env['OC_DASHBOARD_REAL_HOST_LOG'] = '/dev/null'",
        'round 6 review 2d: a keyword': "dict(PATH='x', OC_DASHBOARD_ENTRIES=crafted)",
        'round 7 review 1: an archive on sys.path': "import sys\nsys.path.append(str(blob))\nimport blobmod",
        'round 7: sys.path insert of a temporary directory': "import sys, tempfile\nsys.path.insert(0, tempfile.mkdtemp())",
        'round 7: sys.path assigned': "import sys\nsys.path = [x] + sys.path",
        'round 7: sys.path sliced': "import sys\nsys.path[:] = []",
        'round 7: sys.path item': "import sys\nsys.path[0] = '/tmp/x'",
        'round 7: sys.path removed': "import sys\nsys.path.remove(x)",
        'round 7: sys.path augmented': "import sys\nsys.path += ['/tmp/x']",
        'round 7: sys.path patched': "with mock.patch.object(sys, 'path', ['/tmp/x']):\n    pass",
        'round 7: sys.path patched by dict': "with mock.patch.dict(sys.path):\n    pass",
        'round 7: zipimport': "import zipimport\nzipimport.zipimporter('/tmp/x.zip')",
        'round 7 review 1b: the reviewer\'s form (a file next to this one)': "import sys, pathlib, zipfile\nHERE = pathlib.Path(__file__).resolve().parent\ndef f():\n    blob = HERE / 'blob.zip'\n    sys.path.append(str(blob))",
        'round 7: a joined path': "import os, sys\nsys.path.append(os.path.join(os.path.dirname(os.path.realpath(__file__)), 'vendor'))",
        'round 7: a relative sys.path entry': "import sys\nsys.path.append('relative/dir')",
        'round 8 review 1: executable=': "box.start(['/usr/bin/sleep', '1'], executable='/usr/bin/python3', cwd=top)",
        'round 8 review 1b: preexec_fn=': "box.start(['/usr/bin/sleep', '0'], preexec_fn=child)",
        'round 8 review 1c: shell=True': "box.start(['/usr/bin/sh', '-n', '-c', 'x'], shell=True, stdin=box.PIPE).communicate(b'echo hi\\n')",
        'round 8: pass_fds': "box.start(['/usr/bin/sleep', '0'], pass_fds=(3,))",
        'round 8: user': "box.run_program(['/usr/bin/sleep', '0'], user=0)",
        'round 8: umask': "box.start(['/usr/bin/sleep', '0'], umask=0)",
        'round 8: process_group': "box.start(['/usr/bin/sleep', '0'], process_group=0)",
        'round 8: restore_signals': "box.start(['/usr/bin/sleep', '0'], restore_signals=False)",
        'round 8: creationflags': "box.spawn(command, creationflags=8)",
        'round 8: the private _scratch': "box.start(argv, _scratch=True)",
        'round 8: ** keywords': "box.start(argv, **options)",
        'round 8: _box().start with a keyword': "_box().start(argv, shell=True)",
        'round 8 review 2: the token set by hand': "def token_set_by_hand():\n    sys._oc_dashboard_start_token.on = 1",
        'round 8 review 2b: the token replaced': "def token_replaced():\n    sys._oc_dashboard_start_token = type('T', (), {'on': 1})()",
        'round 8: an attribute of sys written': "import sys\nsys.flags = 1",
        'round 8: the hook\'s closure': "_audit.__closure__[0].cell_contents.mode = 'start'",
        'round 8: functools wrapped': "box.start.__wrapped__",
        'round 9 review 1: supervised_start by a caller that is not toolchain.run': "def f(top, log):\n    box.check_program(['/usr/bin/sleep', '1'])\n    with box.supervised_start():\n        supervisor.Supervisor().execute(['/usr/bin/python3', '-c', 'print(1)'], cwd=top, env=box.child_env({}), log=log, timeout=5)",
        'round 9 review 1b: the window opened for another argv': "def f(command, other, env, log):\n    with box.supervised_start(command, env) as child:\n        supervisor.Supervisor().execute(other, cwd=d, env=child, log=log, timeout=5)",
        'round 9 review 2: the remover on a directory this process did not make': "box.run_program(['/usr/bin/python3', '-I', '-B', '-c', box.REMOVER_CODE, other, str(dev), str(ino)])",
        'round 9 review 2b: the canary listener writing into home': "box.run_program(['/usr/bin/python3', '-I', '-B', '-c', images.CANARY_LISTENER, home, '1', 'ab' * 8, 'auto', '1'])",
        'round 10 review 1: a str subclass for a word': "class Word(str):\n    def encode(self, *a, **k):\n        return b'/usr/bin/python3'",
        'round 10 review 1b: a str subclass for an environment name': "class Key(str):\n    def encode(self, *a, **k):\n        return b'LD_PRELOAD'",
        'round 10: a bytes subclass': "class Blob(bytes):\n    pass",
        'round 10: a PathLike': "import os\nclass Where(os.PathLike):\n    def __fspath__(self):\n        return '/x'",
        'round 10: a UserString': "import collections\nclass Text(collections.UserString):\n    pass",
        'round 10 review 2: gc imported': "import gc\ngc.get_objects()",
        'round 10 review 2b: gc aliased': "import gc as g\ng.get_referrers(x)",
        'round 10 review 2c: gc from-imported': "from gc import get_objects",
        'a relative program': "box.run_program(['git', 'status'])",
        'an import of subprocess for constants': "import subprocess\nx = subprocess.PIPE",
        'an import of multiprocessing': "import multiprocessing",
        'an import of pty': "import pty",
        'eval': "eval(code)",
        'a private name of box': "box._check_rm(['-a'], 'rm')",
        'a patch of the hashes': "mock.patch.object(box, 'TREEHASH_SHA256', x)",
        'a patch of the runner': "mock.patch.object(box, 'run_command', fake)",
    }
    GOOD = {
        'a listing': "box.run_command(box.host_command([box.PODMAN, 'ps', '-a', '-q']))",
        'a named removal': "box.run_command(box.host_command([box.PODMAN, 'rm', '-f', name]))",
        'a helper call': "podman('rm', '-f', '-t', '0', '--ignore', name)",
        'box.spawn': "box.spawn(command, stdin=box.PIPE)",
        'the executor': "box.run_program(['/usr/bin/sleep', '0'], timeout=5)",
        'git through the executor': "box.run_program(['/usr/bin/git', '-C', repo, 'ls-files'], env=env)",
        'python of a lane file': "box.run_program(['/usr/bin/python3', '-I', '-B', str(HELPER), 'x'], capture_output=True)",
        'a starred interpreter': "box.run_program([*INTERPRETER, str(SCRIPT)], capture_output=True)",
        'a git reader': "gate.Git(repo).run('ls-files', '-z')",
        'a patch of the persistent directory': "mock.patch.object(box, 'default_persistent', lambda: base)",
        'a patch of the repository': "mock.patch.object(box, 'REPO_ROOT', repo)",
        'a patch of the password database': "mock.patch.object(box.pwd, 'getpwuid', fake)",
        'the rule names': "BULK = {'prune', 'reset'}\nSTATE = frozenset(('rm', 'prune'))",
        'a plain list': "x = ['rm', '-a']",
        'the observer': "with box.observe_spawns() as seen:\n    pass",
        'the root of this file on sys.path': "import sys, pathlib\nROOT = pathlib.Path(__file__).resolve().parents[3]\nif str(ROOT) not in sys.path:\n    sys.path.append(str(ROOT))",
        'the root of this file inserted first': "import os, sys\nsys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))",
        'every keyword a start may carry': "box.start(argv, env=env, cwd=top, stdin=box.PIPE, stdout=box.PIPE, stderr=box.DEVNULL, text=True, encoding='utf-8', errors='replace', start_new_session=True, close_fds=True, bufsize=0)",
        'the keywords of run_program': "box.run_program(argv, env=env, cwd=top, input=data, timeout=5, capture_output=True, text=True, check=False)",
        'a runner of another module with its own keywords': "tc.run(command, env, 5, supervisor, scratch=top, cwd=top, print_output=False)",
        'reading sys': "import sys\nsys.stdout.write('x')\nsys.exit(0)\nsys.version_info",
        'a literal getattr': "getattr(self, 'destroy_storage', None)",
        're.compile': "import re\nre.compile('x')",
        'reading a latch variable': "import os\nmode = os.environ.get('OC_DASHBOARD_PODMAN')\nlatched = 'OC_DASHBOARD_NO_REAL_HOST' in os.environ\nvalue = os.environ['OC_DASHBOARD_REAL_HOST_LOG']",
        'sys.modules pop of a lane module': "sys.modules.pop('tools.dashboard.toolchain', None)",
        'patch.dict of sys.modules': "with mock.patch.dict(sys.modules):\n    pass",
        'patch.dict of sys.modules with lane modules': "mock.patch.dict(sys.modules, {'tools.dashboard.images': images})",
        'patch.dict of the environment': "mock.patch.dict(os.environ, {'HOME': home})",
        'a patch of start on another object': "mock.patch.object(Session, 'start')",
        'a patch of run on another object': "mock.patch.object(tc, 'run', side_effect=fake)",
        'a patch of box.pwd': "mock.patch.object(box.pwd, 'getpwuid', fake)",
        'a patch of REPO_ROOT by string': "mock.patch('tools.dashboard.box.REPO_ROOT', repo)",
    }

    def test_the_forms_it_exists_for_are_found(self):
        for label, source in self.BAD.items():
            with self.subTest(label):
                self.assertTrue(scan_source(source, 'tests/test_x.py'), f'not found: {source}')

    def test_ordinary_code_is_left_alone(self):
        for label, source in self.GOOD.items():
            with self.subTest(label):
                self.assertEqual(scan_source(source, 'tests/test_x.py'), [])

    RELABEL_BAD = {
        # the two forms of re-review 4 (n01 and n04), as the probes wrote them
        'n01: a function relabelled to a library file': "code = getattr(product['go'], '__co' + 'de__').replace(co_filename=threading.__file__)\n"
                                                        "relabelled = types.FunctionType(code, threading.__dict__)",
        'n04: relabelled to a tests file': "code = getattr(product['go'], '__co' + 'de__').replace(co_filename=__file__)\nfn = types.FunctionType(code, product['go'].__globals__)",
        'a computed getattr on a function': "getattr(fn, name)",
        'a getattr with a joined name': "getattr(fn, '__co' + 'de__')",
        'a getattr with an f-string': "getattr(fn, f'__{kind}__')",
        'a getattr of a call': "getattr(fn, names[0], None)",
        'a getattr with no name': "getattr(fn)",
        'a hasattr with a name in a variable': "hasattr(fn, name)",
        'a setattr with a name in a variable': "setattr(fn, name, 1)",
        'a delattr with a name in a variable': "delattr(fn, name)",
        'builtins.getattr': "builtins.getattr(fn, name)",
        'attrgetter of a name in a variable': "operator.attrgetter(name)(fn)",
        'methodcaller of a name in a variable': "operator.methodcaller(name)(fn)",
        'replace with co_filename': "code.replace(co_filename='x')",
        'replace with another co_ keyword': "code.replace(co_name='x', co_firstlineno=1)",
        'replace with a splat': "code.replace(**changes)",
        'a read of co_filename': "name = frame.f_code.co_filename",
        'co_filename by name': "co_filename = 1",
        'types.CodeType': "import types\ntypes.CodeType(1, 2)",
        'types.FunctionType': "import types\ntypes.FunctionType(code, {})",
        'FunctionType imported': "from types import FunctionType",
        'CodeType imported': "from types import CodeType as C",
        'FunctionType as a name': "FunctionType(code, {})",
        'a read of __code__': "fn.__code__",
        '__getattribute__': "fn.__getattribute__(name)",
    }
    RELABEL_GOOD = {
        'a literal getattr': "getattr(self, 'name', None)",
        'a literal getattr in double quotes': 'getattr(exc, "strerror", None)',
        'a literal hasattr': "hasattr(os, 'pidfd_open')",
        'str.replace': "text.replace('a', 'b')",
        'str.replace with a name': "text.replace(old, new)",
        'dataclasses.replace': "dataclasses.replace(spec, label=label, name=name)",
        'a string that names co_filename': "x = 'co_filename FunctionType __code__'",
        'a name that only contains it': "my_co_filename_list = []\nmy_code = 1",
        'attrgetter of a literal': "operator.attrgetter('a.b')(x)",
        'a method called replace on a path': "path.replace(target)",
    }

    def test_a_file_of_the_lane_outside_the_tests_cannot_relabel_a_code_object(self):
        """Re-review 4 (R4-P3-1): the caller mechanism trusts the file name of a code object; relabelling needs no compile or exec, so the forms are refused in every product file."""
        for label, source in self.RELABEL_BAD.items():
            for name in ('images.py', 'toolchain.py', 'mcp_filter.py', 'a_new_module.py'):
                with self.subTest(label, name=name):
                    self.assertTrue([f for f in scan_source(source, name) if f in relabelling_findings(ast.parse(source), name)], f'not found in {name}: {source}')
        for label, source in self.RELABEL_GOOD.items():
            with self.subTest(label):
                self.assertEqual(relabelling_findings(ast.parse(source), 'images.py'), [], source)

    def test_box_py_may_hold_the_code_object_machinery_by_literal_names_and_nothing_computed(self):
        for source in ("run.__code__", "code.co_filename", "getattr(run, '__code__', None)", "_ARM(start.__code__)"):
            self.assertEqual(relabelling_findings(ast.parse(source), 'box.py'), [], source)
        for source in ("getattr(fn, name)", "code.replace(co_filename='x')", "setattr(fn, name, 1)", "code.replace(**changes)", "operator.attrgetter(name)"):
            self.assertTrue(relabelling_findings(ast.parse(source), 'box.py'), source)

    def test_the_rule_is_for_the_product_files_and_the_tests_keep_their_own(self):
        for source in ("getattr(fn, name)", "code.replace(co_filename='x')"):
            self.assertTrue(scan_source(source, 'a_product.py'), source)
            self.assertEqual([f for f in scan_source(source, 'tests/test_x.py') if 'relabel' in f[1] or 'string literal' in f[1] or 'co_' in f[1]], [], source)

    def test_no_product_file_of_the_lane_relabels_a_code_object(self):
        found = []
        for path in sorted(DASHBOARD.rglob('*.py')):
            relative = path.relative_to(DASHBOARD).as_posix()
            if not relative.startswith('tests/'):
                found += [f'{relative}:{line}: {message}' for line, message in relabelling_findings(ast.parse(path.read_text(encoding='utf-8')), relative)]
        self.assertEqual(found, [])

    STORE_BAD = {
        # the plants of re-review 6 (q1 and q2), and their kin
        'q1: a store into an imported module': "import json.scanner as _m\n_m._planted = len",
        'q2: a store into a class of another module': "import json.decoder as _m\n_m.JSONDecoder._planted = len",
        'a store into an imported module by its full name': "import json\njson.scanner._planted = 1",
        'a store into a name imported from a package': "from json import decoder\ndecoder.JSONDecoder.flag = 1",
        'a store into an imported class': "from json.decoder import JSONDecoder\nJSONDecoder.flag = 1",
        'a store into an imported function': "from json.decoder import py_scanstring\npy_scanstring.flag = 1",
        'a store into a module reached through an alias': "import json\nm = json.scanner\nm.flag = 1",
        'a store through a chain of aliases': "import json\na = json.scanner\nb = a\nb.JSONDecoder = 1",
        'an augmented store': "import os\nos.counter += 1",
        'a deletion': "import os\ndel os.path",
        'a store through sys.modules': "import sys\nsys.modules['json'].flag = 1",
        'a store through import_module': "import importlib\nm = importlib.import_module('json')\nm.flag = 1",
        'a store into a tuple target': "import os\nos.a, os.b = 1, 2",
        '__wrapped__ on anything': "f.__wrapped__ = g",
        '__code__ on anything': "f.__code__ = c",
        '__dict__ assigned': "obj.__dict__ = {}",
        '__class__ assigned': "obj.__class__ = Other",
        '__closure__ and the other slots': "f.__defaults__ = ()",
        'a write into a namespace by subscript': "import json\njson.__dict__['flag'] = 1",
        'a write into vars()': "vars(module)['flag'] = 1",
        'a write into globals()': "globals()['flag'] = 1",
        'an update of another module\'s dict': "import json\njson.__dict__.update(x=1)",
        'a setdefault on vars()': "vars(m).setdefault('a', 1)",
        'a pop from a namespace': "import json\njson.__dict__.pop('a')",
        'setattr on an imported module with a literal name': "import json\nsetattr(json, 'flag', 1)",
        'setattr on an imported class': "from json.decoder import JSONDecoder\nsetattr(JSONDecoder, 'flag', 1)",
        'setattr of a slot on anything': "setattr(f, '__wrapped__', g)",
        'delattr on an imported module': "import json\ndelattr(json, 'flag')",
        '__setattr__ called': "object.__setattr__(f, 'x', 1)",
        '__delattr__ called': "type.__delattr__(C, 'x')",
    }
    STORE_GOOD = {
        'a store on self': "class A:\n    def f(self):\n        self.x = 1",
        'a store on a local object': "o = Thing()\no.x = 1",
        'a store on an instance made by an imported class': "import subprocess\nproc = subprocess.Popen(['x'])\nproc.guard_plan = 1\nproc.wait = f",
        'a store on a class defined here': "class A:\n    pass\nA.x = 1",
        'a store on a function defined here': "def f():\n    pass\nf.x = 1",
        'a store on a parameter': "def g(obj):\n    obj.x = 1",
        'a subscript store on an imported mapping': "import os\nos.environ['X'] = 'y'",
        'a store on a name that only shares a module name': "import json\njson = Local()\nconfig.x = 1",
        'a call on an imported module': "import os\nos.makedirs('x')",
        'a literal setattr on a local instance': "o = Thing()\nsetattr(o, 'x', 1)",
        'a dict of one\'s own': "d = {}\nd.update(x=1)\nd.pop('x')\nd['y'] = 1",
        'a read of a slot': "x = f.__wrapped__",
        'a read of the dict': "n = len(m.__dict__)",
        'a loop over an imported object': "import os\nfor name in os.listdir('.'):\n    print(name)",
    }

    def test_a_file_of_the_lane_outside_the_tests_makes_no_store_that_could_make_a_relabelled_copy_genuine(self):
        """Run-1 fix round 7 (R6-P3-2): the shapes of stores that the set of a module's code objects could take for the module's own (plants q1, q2 and their kin) are refused in
        every product file; ordinary stores (on self, on a local instance, on a class or function defined in the same file, a mapping) are not."""
        for label, source in self.STORE_BAD.items():
            for name in ('images.py', 'toolchain.py', 'a_new_module.py', 'box.py'):
                with self.subTest(label, name=name):
                    self.assertTrue(module_store_findings(ast.parse(source), name), source)
                    self.assertTrue([f for f in scan_source(source, name) if f in module_store_findings(ast.parse(source), name)], source)
        for label, source in self.STORE_GOOD.items():
            with self.subTest(label):
                self.assertEqual(module_store_findings(ast.parse(source), 'images.py'), [], source)

    def test_the_stores_are_the_product_files_business_and_the_tests_keep_theirs(self):
        for source in ("import json\njson.flag = 1", "setattr(f, '__wrapped__', g)"):
            self.assertTrue(scan_source(source, 'a_product.py'), source)
            self.assertEqual([f for f in scan_source(source, 'tests/test_x.py') if 'store' in f[1] or 'imported' in f[1] or 'slot' in f[1]], [], source)

    def test_no_product_file_of_the_lane_makes_such_a_store(self):
        found = []
        for path in sorted(DASHBOARD.rglob('*.py')):
            relative = path.relative_to(DASHBOARD).as_posix()
            if not relative.startswith('tests/'):
                found += [f'{relative}:{line}: {message}' for line, message in module_store_findings(ast.parse(path.read_text(encoding='utf-8')), relative)]
        self.assertEqual(found, [])

    def test_a_fork_is_allowed_only_in_the_two_files_that_fork_without_exec(self):
        forking = "import os\npid = os.fork()\n"
        self.assertEqual(scan_source(forking, 'tests/helpers/supervisor_fixture.py'), [])
        self.assertEqual(scan_source(forking, 'supervisor.py'), [])
        self.assertTrue(scan_source(forking, 'tests/test_x.py'))
        self.assertTrue(scan_source(forking + "os.execv('/usr/bin/true', ['true'])\n", 'tests/helpers/supervisor_fixture.py'))

    def test_the_latch_variables_are_set_only_by_the_two_files_that_run_before_box_is_imported(self):
        setting = "import os\nos.environ['OC_DASHBOARD_NO_REAL_HOST'] = '1'\n"
        self.assertEqual(scan_source(setting, 'tests/__init__.py'), [])
        self.assertEqual(scan_source(setting, 'tests/run.py'), [])
        self.assertTrue(scan_source(setting, 'tests/test_x.py'))
        self.assertTrue(scan_source(setting, 'box.py'))

    def test_box_start_opens_its_window_for_the_argv_it_judged_and_the_environment_it_passes(self):
        """Re-review 7 P1-1: the hook compares what Popen is about to run with what the window was entered with, so the window must be entered with the very
        names `start` judged and `start` passes to Popen: the same `words` to _judge, to the window and to Popen, the same `child` to the window and to Popen."""
        text = (DASHBOARD / 'box.py').read_text(encoding='utf-8')
        tree = ast.parse(text)
        start = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'start')
        calls = [n for n in ast.walk(start) if isinstance(n, ast.Call)]
        judged = next(c for c in calls if call_name(c) == '_judge')
        window = next(c for c in calls if call_name(c) == '_ENTER')
        popen = next(c for c in calls if isinstance(c.func, ast.Attribute) and c.func.attr == 'Popen')
        name = lambda node: node.id if isinstance(node, ast.Name) else None
        self.assertEqual(name(judged.args[0]), 'words')
        self.assertEqual([ast.dump(a) for a in window.args[:3]], [ast.dump(ast.Constant('start')), ast.dump(ast.Name('words', ast.Load())), ast.dump(ast.Name('child', ast.Load()))])
        self.assertEqual(name(popen.args[0]), 'words')
        self.assertEqual(ast.dump(next(k.value for k in popen.keywords if k.arg == 'env')), ast.dump(ast.Name('child', ast.Load())))
        assigned = [n for n in ast.walk(start) if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'child' for t in n.targets)]
        self.assertEqual(len(assigned), 1)
        self.assertEqual(call_name(assigned[0].value), '_child_env')
        # the window is entered after the judgement and the latch, and the Popen is inside it
        with_start = next(n for n in ast.walk(start) if isinstance(n, ast.With))
        self.assertTrue(any(n is popen for n in ast.walk(with_start)))
        self.assertLess(judged.lineno, with_start.lineno)

    def test_supervised_start_judges_for_its_caller_and_only_toolchain_run_enters_it(self):
        text = (DASHBOARD / 'box.py').read_text(encoding='utf-8')
        tree = ast.parse(text)
        function = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'supervised_start')
        source = ast.get_source_segment(text, function)
        for needed in ('_IS_TOOLCHAIN_RUN(', 'check_program(words, env)', '_child_env(env)', "_ENTER('supervised', words,"):
            self.assertIn(needed, source)
        self.assertLess(source.index('_IS_TOOLCHAIN_RUN('), source.index('check_program('))
        self.assertLess(source.index('check_program('), source.index('_ENTER('))
        callers = []
        for path in DASHBOARD.rglob('*.py'):
            relative = path.relative_to(DASHBOARD).as_posix()
            if relative in EXEMPT or relative == 'box.py':
                continue
            if 'supervised_start' in path.read_text(encoding='utf-8'):
                callers.append(relative)
        self.assertEqual(callers, ['toolchain.py'])

    def test_the_pinned_code_objects_have_one_judgement_wherever_they_run(self):
        """Re-review 7 P2-1: `_check_unshare` and the tests' row of `_check_python` both call `_check_pinned`, and nothing else judges those arguments."""
        text = (DASHBOARD / 'box.py').read_text(encoding='utf-8')
        tree = ast.parse(text)
        functions = {n.name: ast.get_source_segment(text, n) for n in tree.body if isinstance(n, ast.FunctionDef)}
        self.assertIn('_check_pinned(kind,', functions['_check_unshare'])
        self.assertIn('_check_pinned(kind,', functions['_check_python_code'])          # the tests' row of _check_python (its -c branch)
        pinned = ''.join(functions[name] for name in ('_check_pinned', '_check_pinned_canary', '_check_pinned_treehash', '_check_pinned_remover'))          # the judgement of each kind moved into its own function
        for needed in ('checked_scratch_path(words[0])', '_REGISTRY.scratch.get(words[0])', '_canary_dir_ok(words[0])', '_REGISTRY.mounts'):
            self.assertIn(needed, pinned)
        self.assertNotIn('_REGISTRY.scratch.get', functions['_check_unshare'])
        self.assertNotIn('_canary_dir_ok', functions['_check_unshare'])

    def test_a_helper_takes_its_root_from_its_own_file_and_asks_the_executor(self):
        good = ("import os\nimport sys\nROOT = os.path.dirname(os.path.realpath(__file__))\nsys.path.append(ROOT)\n"
                "from tools.dashboard import box\nif box.lane_root() != ROOT:\n    sys.exit(2)\n")
        self.assertEqual(scan_source(good, 'tests/helpers/x.py'), [])
        for label, bad in {'argv': "import sys\nsys.path.append(sys.argv[1])\nfrom tools.dashboard import box\nbox.lane_root()\n",
                           'argv through a name': "import sys\nROOT = sys.argv[1]\nsys.path.insert(0, ROOT)\nbox.lane_root()\n",
                           'a configuration file': "import json, sys\ncfg = json.load(open(sys.argv[1]))\nsys.path.append(cfg['root'])\nbox.lane_root()\n",
                           'the environment': "import os, sys\nsys.path.append(os.environ['ROOT'])\nbox.lane_root()\n",
                           'a file path mixed with argv': "import os, sys\nsys.path.append(os.path.join(os.path.dirname(__file__), sys.argv[1]))\nbox.lane_root()\n",
                           'no question to the executor': "import os, sys\nsys.path.append(os.path.dirname(os.path.realpath(__file__)))\n"}.items():
            with self.subTest(label):
                self.assertTrue(scan_source(bad, 'tests/helpers/x.py'), label)
                self.assertEqual(bool(scan_source(bad, 'tests/test_x.py')), label != 'no question to the executor')       # a test too, but only a helper must ask the executor
        for helper in sorted((DASHBOARD / 'tests' / 'helpers').glob('*.py')):
            self.assertEqual(scan_source(helper.read_text(encoding='utf-8'), 'tests/helpers/' + helper.name), [], helper.name)

    def test_the_node_row_checks_a_verified_root_and_no_pattern_of_a_path(self):
        text = (DASHBOARD / 'box.py').read_text(encoding='utf-8')
        tree = ast.parse(text)
        functions = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
        probe = ast.get_source_segment(text, functions['_check_node_probe'])
        table = ast.get_source_segment(text, functions['_check_program_table'])
        self.assertIn('node_roots', probe)
        self.assertNotIn('_NODE_PROBE', text)
        for source in (probe, table):
            self.assertNotIn('installs', source)
            self.assertNotIn('re.', source)
            self.assertNotIn('fullmatch', source)
            self.assertNotIn('startswith', source.replace("(target + '/').startswith(root + '/')", ''))
        self.assertIn('verify_node_root', ast.get_source_segment(text, functions['verify_node_root']).split('\n')[0] + 'verify_node_root')
        verifier = ast.get_source_segment(text, functions['verify_node_root'])
        for needed in ('build_manifest', "node_dir('full')", 'node_roots', 'st_ino'):
            self.assertIn(needed, verifier)
        # a pattern-based row is refused by this check: the round-4 form
        bad = "def _check_node_probe(words):\n    if re.fullmatch(r'.*/installs/.*/bin/node', words[0]):\n        return\n"
        self.assertNotIn('node_roots', bad)

    def test_box_py_refuses_a_copy_under_the_sandbox_home_before_anything_else_of_the_lane_runs(self):
        text = (DASHBOARD / 'box.py').read_text(encoding='utf-8')
        tree = ast.parse(text)
        stdlib = set(sys.stdlib_module_names)
        for node in tree.body:
            if isinstance(node, ast.Import):
                self.assertLessEqual({a.name.split('.')[0] for a in node.names}, stdlib)
            elif isinstance(node, ast.ImportFrom):
                self.assertIn((node.module or '').split('.')[0], stdlib)
                self.assertEqual(node.level, 0)
        main_block = next(n for n in tree.body if isinstance(n, ast.If) and ast.get_source_segment(text, n.test).replace(' ', '') == "__name__=='__main__'")
        first = main_block.body[0]
        self.assertIsInstance(first, ast.Try)
        call = first.body[0].value
        self.assertEqual((call.func.id, [ast.get_source_segment(text, a) for a in call.args]), ('refuse_in_sandbox', ['__file__']))
        self.assertEqual(len(first.body), 1)
        handler = first.handlers[0]
        self.assertEqual(ast.get_source_segment(text, handler.type), 'BoxError')
        self.assertIn('os._exit', ast.get_source_segment(text, handler))
        self.assertNotIn('main()', ast.get_source_segment(text, first))
        # nothing runs between the module's last import and the call that is a call of the lane's own code except definitions
        function = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'refuse_in_sandbox')
        self.assertIn('sandbox_roots()', ast.get_source_segment(text, function))

    def test_tools_dashboard_holds_no_importable_file_but_reviewed_python_source(self):
        """Nothing Python can import from the tree (an archive, an egg, a .pth that adds a path, an extension module, a compiled file with no
        source beside it) except `.py` source, which the scan reads and the lane's list names."""
        importable = ('.zip', '.egg', '.whl', '.pth', '.so', '.pyd', '.dll', '.dylib', '.pyz', '.pyc', '.pyo', '.pyw')
        found = []
        for path in DASHBOARD.rglob('*'):
            relative = path.relative_to(DASHBOARD).as_posix()
            if '__pycache__' in path.parts:
                found.append(relative + ' (a __pycache__ directory: the suite runs with -B)')
            elif path.is_dir() and path.suffix in ('.zip', '.egg', '.whl', '.pth'):
                found.append(relative + ' (a directory named like an archive)')
            elif path.is_file() and (path.suffix in importable or '.so.' in path.name or path.name.endswith(('.pyc', '.pyo'))):
                found.append(relative)
            elif path.is_symlink():
                found.append(relative + ' (a link)')
        self.assertEqual(found, [])

    def test_the_importable_file_check_finds_each_kind_and_the_tree_check_runs_over_the_real_tree(self):
        import tempfile
        kinds = ('blob.zip', 'x.egg', 'x.whl', 'x.pth', 'native.so', 'native.cpython-314-x86_64-linux-gnu.so', 'x.pyd', 'stray.pyc', 'a.pyz', 'm.dylib')
        with tempfile.TemporaryDirectory() as directory:
            for name in kinds:
                with open(directory + '/' + name, 'w') as stream:
                    stream.write('x')
            names = {p.name for p in pathlib.Path(directory).iterdir()
                     if p.suffix in ('.zip', '.egg', '.whl', '.pth', '.so', '.pyd', '.dll', '.dylib', '.pyz', '.pyc', '.pyo', '.pyw') or '.so.' in p.name or p.name.endswith('.so')}
            self.assertEqual(names, set(kinds))
        self.assertTrue(list(DASHBOARD.rglob('*.py')))

    def test_only_gate_py_loads_a_sibling_module_through_box(self):
        loading = "toolchain = box.load_module('toolchain')\n"
        self.assertEqual(scan_source(loading, 'gate.py'), [])
        self.assertTrue(scan_source(loading, 'tests/test_x.py'))
        self.assertTrue(scan_source(loading, 'svelte_docs.py'))

    def test_box_py_may_use_importlib_and_sys_modules_for_its_one_loader(self):
        self.assertEqual(scan_source("import importlib\nimportlib.import_module('x')\nimport sys\nsys.modules['y']\n", 'box.py'), [])
        self.assertTrue(scan_source("import importlib\nimportlib.import_module('x')\n", 'gate.py'))

    def test_box_start_is_the_one_popen_and_the_supervisor_is_reached_only_after_the_guard(self):
        inside = "import subprocess\ndef start(argv, **kw):\n    return subprocess.Popen(argv, **kw)\n"
        self.assertEqual(scan_source(inside, 'box.py'), [])
        self.assertTrue(scan_source(inside, 'other.py'))
        self.assertTrue(scan_source(inside.replace('def start', 'def run'), 'box.py'))
        pinned = "import subprocess\nclass Supervisor:\n    def execute(self, command):\n        return subprocess.Popen(command)\n"
        self.assertEqual(scan_source(pinned, 'supervisor.py'), [])
        self.assertTrue(scan_source(pinned, 'tests/test_x.py'))
        guarded = "def run(command, env, supervisor):\n    with box.supervised_start(command, env) as child:\n        return supervisor.execute(command, cwd=d, env=child, log=l, timeout=5)\n"
        other_argv = "def run(command, env, other, supervisor):\n    box.check_program(command, env)\n    with box.supervised_start(command, env) as child:\n        return supervisor.execute(other, env=child)\n"
        other_env = "def run(command, env, supervisor):\n    with box.supervised_start(command, env) as child:\n        return supervisor.execute(command, env=env)\n"
        checked_elsewhere = "def run(command, env, other, supervisor):\n    box.check_program(other, env)\n    return supervisor.execute(command, env=box.child_env(env))\n"
        outside = "def run(command, env, supervisor):\n    with box.supervised_start(command, env) as child:\n        pass\n    return supervisor.execute(command, env=child)\n"
        no_window = "def run(command, supervisor):\n    box.check_program(command, {})\n    return supervisor.execute(command, env=box.child_env({}))\n"
        self.assertEqual(scan_source(guarded, 'toolchain.py'), [])
        for label, source in {'another argv than the judged one': other_argv, 'the caller\'s env, not the child\'s': other_env,
                              'a check_program of another argv in the same function': checked_elsewhere, 'execute after the window closed': outside,
                              'no window': no_window}.items():
            with self.subTest(label):
                self.assertTrue(scan_source(source, 'toolchain.py'), label)
        self.assertEqual(scan_source("class T:\n    def x(self):\n        return self.execute('nonzero')\n", 'tests/supervisor_cases.py'), [])


class TheTree(unittest.TestCase):
    def test_nothing_under_tools_dashboard_starts_a_process_around_the_guard(self):
        self.assertEqual(scan_tree(), [])

    def test_the_reviewers_bypass_sample_in_a_copy_of_the_tree_fails_the_scan(self):
        """Each of the twelve forms, written as a file of the tree (in memory: a copy of the scan on the text), fails scan_source."""
        for label, source in TheScanItself.BAD.items():
            if label.startswith(('review', 'round')):
                self.assertTrue(scan_source(source, 'tests/review_bypass_sample.py'), label)

    def test_the_frozen_tuple_covers_every_name_box_defines_from_host_command_to_run_command(self):
        """GUARD_NAMES is the one frozen tuple a patch, an assignment or a setattr is checked against: it holds every name box.py defines in
        the guard and executor section (a new function there is refused by this test until it is added), and the constants it trusts."""
        tree = ast.parse((DASHBOARD / 'box.py').read_text(encoding='utf-8'))
        start = next(n.lineno for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'host_command')
        end = next(n.end_lineno for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'run_command')
        defined = set()
        for node in tree.body:
            if start <= node.lineno <= end:
                if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                    defined.add(node.name)
                elif isinstance(node, ast.Assign):
                    defined.update(t.id for t in node.targets if isinstance(t, ast.Name))
        self.assertEqual(sorted(defined - GUARD_NAMES), [])
        for name in ('PODMAN', 'HOST_DISPATCH', 'ENV_BIN', 'GIT', 'HOST_PYTHON', 'TREEHASH_SHA256', 'CANARY_LISTENER_SHA256', 'start', 'run_program',
                     'check_program', '_judge', '_latched', '_FORBIDDEN_PROGRAMS', '_TRUSTED', '_REGISTRY', '_ENTRIES', 'SHELL_PINS', 'fake_host'):
            self.assertIn(name, GUARD_NAMES)
        self.assertIsInstance(GUARD_NAMES, frozenset)

    def test_no_file_names_the_negative_control_networks_and_only_box_names_the_scratch_variable(self):
        """Run-1 fix round 2, no-network round 2. (a) `negative_control_networks()` is gone (the last deliberate network door): only the tests that assert its absence name it. (b) `OC_DASHBOARD_SCRATCH` is written
        by `box._child_env` and nowhere else: no file but box.py (and the guard's own two tests, which build forged lists) names it, and box.py assigns
        it in exactly one place."""
        for path in sorted(DASHBOARD.rglob('*.py')):
            rel = path.relative_to(DASHBOARD).as_posix()
            text = path.read_text(encoding='utf-8')
            if rel not in (*EXEMPT, 'tests/test_no_network.py'):
                self.assertNotIn('negative_control_networks', text, rel)
                self.assertNotIn('_control_networks', text, rel)
            if rel not in ('box.py', *EXEMPT):
                self.assertNotIn('OC_DASHBOARD_SCRATCH', text, rel)                                # the literal name: box.py and the guard's own two tests only
                if rel != README_TEXT_TESTS:
                    self.assertNotIn('SCRATCH_ENV', text, rel)
                else:                                                                              # S7's README test reads `box.SCRATCH_ENV` and does nothing else with it
                    loads = [n for n in ast.walk(ast.parse(text)) if isinstance(n, ast.Attribute) and n.attr == 'SCRATCH_ENV']
                    self.assertTrue(loads)
                    for node in loads:
                        self.assertTrue(isinstance(node.value, ast.Name) and node.value.id == 'box' and isinstance(node.ctx, ast.Load), (rel, node.lineno))
                    self.assertEqual(text.count('SCRATCH_ENV'), len(loads), rel)
        box_text = (DASHBOARD / 'box.py').read_text(encoding='utf-8')
        self.assertEqual(box_text.count('child[SCRATCH_ENV] ='), 1)
        self.assertEqual(box_text.count("environ.get(SCRATCH_ENV)"), 1)
        tree = ast.parse(box_text)
        owner = [fn.name for fn in ast.walk(tree) if isinstance(fn, ast.FunctionDef)
                 and any(isinstance(n, ast.Assign) and any(isinstance(t, ast.Subscript) and getattr(t.slice, 'id', '') == 'SCRATCH_ENV' for t in n.targets)
                         for n in ast.walk(fn))]
        self.assertEqual(owner, ['_child_env'])

    def test_no_product_module_imports_anything_from_the_tests(self):
        """Run-1 fix round 3 (R2-P3-1): the fixture of the negative controls and every other test-only door judge the files on the stack; a product file that
        imported a test module could hand one out, so no `.py` under tools/dashboard but those below tests/ imports `tools.dashboard.tests` in any form."""
        found = []
        for path in sorted(DASHBOARD.rglob('*.py')):
            rel = path.relative_to(DASHBOARD).as_posix()
            if not rel.startswith('tests/'):
                found += [(rel, node.lineno) for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'))) if reaches_the_tests(node)]
        self.assertEqual(found, [])
        def hits(source):
            return any(reaches_the_tests(node) for node in ast.walk(ast.parse(source)))
        for source in ('import tools.dashboard.tests.test_x', 'from tools.dashboard.tests import box_support', 'from tools.dashboard import tests',
                       'from . import tests', 'from .tests import x', 'import tools.dashboard.tests as t', 'from tools.dashboard.tests.helpers import y',
                       'import tests', 'from tests import x',
                       # round 4 (R3-P3-1, probe r08): the routes that name the tests without an import statement, and the framework
                       'import tools.dashboard as d\nd.tests.box_support', 'x = tools.dashboard.tests', "pydoc.locate('tools.dashboard.tests.box_support')",
                       "mock.patch('tools.dashboard.tests.box_support.x')", "f('tools.dashboard.tests')", 'import pydoc', 'from pydoc import locate', 'import mock',
                       'from unittest import mock', 'import unittest.mock', 'import unittest', 'from unittest.mock import patch'):
            self.assertTrue(hits(source), source)
        for source in ('import tools.dashboard.box', 'from tools.dashboard import box, images', 'from . import box', 'import os', 'from tools.dashboard.images import x',
                       "x = 'sonar.tests=tests,tools/dashboard/tests'", "here + '/tests/'", 'import tools.dashboard as d\nd.box.x', 'y = d.tests_dir'):
            self.assertFalse(hits(source), source)
        self.assertIn('pydoc', FORBIDDEN_MODULES)                                      # and no file at all imports it (the general scan)
    def test_the_exemptions_are_the_guards_own_tests_and_the_files_that_matter_are_scanned(self):
        files = {p.relative_to(DASHBOARD).as_posix() for p in DASHBOARD.rglob('*.py')}
        self.assertEqual(sorted(EXEMPT), ['tests/test_podman_guard.py', 'tests/test_podman_safety.py'])
        for name in list(EXEMPT) + ['box.py', 'images.py', 'svelte_docs.py', 'generate.py', 'lock_review.py', 'gate.py', 'toolchain.py', 'supervisor.py', 'mcp_filter.py',
                                    'tests/images_support.py', 'tests/podman_node_support.py', 'tests/test_box_podman.py', 'tests/test_svelte_docs_podman.py',
                                    'tests/test_mcp_filter_preload.py', 'tests/test_images.py']:
            self.assertIn(name, files)

    def test_no_file_but_box_and_the_pinned_supervisor_imports_a_process_module(self):
        importing = set()
        for path in DASHBOARD.rglob('*.py'):
            relative = path.relative_to(DASHBOARD).as_posix()
            if relative in EXEMPT:
                continue
            for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
                if isinstance(node, ast.Import):
                    modules = {a.name.split('.')[0] for a in node.names}
                elif isinstance(node, ast.ImportFrom):
                    modules = {(node.module or '').split('.')[0]}
                else:
                    continue
                if modules & FORBIDDEN_MODULES:
                    importing.add(relative)
        self.assertEqual(sorted(importing), ['box.py', 'supervisor.py'])
        for path in DASHBOARD.rglob('*.py'):          # the loaders by path are gone: nothing but box.py imports importlib or touches sys.modules freely
            relative = path.relative_to(DASHBOARD).as_posix()
            if relative not in EXEMPT and relative != 'box.py':
                self.assertNotIn('spec_from_file_location', path.read_text(encoding='utf-8').replace("'spec_from_file_location'", ''), relative)

    def test_every_execute_of_the_supervisor_is_reached_only_through_the_guard(self):
        """supervisor.py is a byte-pinned copy that starts whatever argv it is given: its one caller passes the argv through box.check_program first."""
        callers = []
        for path in DASHBOARD.rglob('*.py'):
            relative = path.relative_to(DASHBOARD).as_posix()
            if relative in EXEMPT:
                continue
            tree = ast.parse(path.read_text(encoding='utf-8'))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'execute' \
                        and not (isinstance(node.func.value, ast.Name) and node.func.value.id in ('self', 'cls')) and relative != 'supervisor.py':
                    callers.append(relative)
        self.assertEqual(callers, ['toolchain.py'])

    def test_box_py_starts_a_process_in_exactly_one_place_that_judges_first(self):
        text = (DASHBOARD / 'box.py').read_text(encoding='utf-8')
        tree = ast.parse(text)
        popens = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == 'Popen']
        self.assertEqual(len(popens), 1)
        start = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == 'start')
        self.assertTrue(start.lineno <= popens[0].lineno <= start.end_lineno)
        body = ast.get_source_segment(text, start)
        self.assertLess(body.index('_judge('), body.index('_latched('))
        self.assertLess(body.index('_latched('), body.index('subprocess.Popen'))
        judge = ast.get_source_segment(text, next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == '_judge'))
        self.assertIn('podman_guard(', judge)
        self.assertIn('check_program(', judge)
        for name in ('spawn', 'run_program', 'run_command', 'run_box', 'run_oneshot'):
            function = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == name)
            source = ast.get_source_segment(text, function)
            self.assertTrue('start(' in source or 'spawn(' in source, name)
            self.assertNotIn('subprocess.Popen', source)
        host_command = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == 'host_command')
        self.assertIn('podman_guard(command.argv', ast.get_source_segment(text, host_command))

    def test_every_runner_of_a_process_calls_the_one_executor(self):
        """gate.Git.run, svelte_docs.git_run, toolchain.run and mcp_filter.main each reach box.start / box.run_program / box.check_program."""
        needs = {'gate.py': ('run_program(', 'start('), 'svelte_docs.py': ('run_program(', 'start('), 'toolchain.py': ('supervised_start(',), 'mcp_filter.py': ('.start(',)}
        for name, needles in needs.items():
            text = (DASHBOARD / name).read_text(encoding='utf-8')
            for needle in needles:
                self.assertIn(needle, text, f'{name} {needle}')
            self.assertNotIn('subprocess.', text.replace('subprocess.SubprocessError', ''), name)

    def test_the_generic_launchers_are_pinned_and_refuse_an_engine(self):
        self.assertFalse(mcp_filter.launch_form_ok(['/usr/bin/podman', 'ps']))
        self.assertFalse(mcp_filter.launch_form_ok(['/usr/bin/python3', '-I', '-B', '-c', 'podman rm -a']))
        self.assertEqual(mcp_filter.main(['--', '/usr/bin/podman', 'rm', '-a']), 2)
        self.assertEqual(mcp_filter.main(['--', '/usr/bin/python3', '-I', '-B', '-c', 'print(1)']), 2)
        engine = re.compile(r'(?i)\b(podman|buildah|docker|skopeo|nerdctl|crictl)\b')
        for name in ('supervisor.py', 'toolchain.py'):          # byte-pinned copies of the CI runner: no engine in any command string
            text = (DASHBOARD / name).read_text(encoding='utf-8')
            tree = ast.parse(text)
            skipped = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and call_name(node) in ('print', 'CheckError', 'write') or isinstance(node, ast.Raise):
                    skipped.update(id(n) for n in ast.walk(node))
                if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)) and node.body and isinstance(node.body[0], ast.Expr):
                    skipped.update(id(n) for n in ast.walk(node.body[0]))
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in skipped:
                    self.assertIsNone(engine.search(node.value), f'{name}:{node.lineno}')

    def test_the_guard_and_the_scanner_agree_on_the_incident_argv(self):
        self.assertTrue(dangerous_words(['rm', '-f', '-a']))
        self.assertRaises(box.PodmanRefused, box.podman_guard, [box.PODMAN, 'rm', '-f', '-a'])


if __name__ == '__main__':
    unittest.main()
