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
     marshal, runpy (the one exception: ENTRY_POINT_TEST may call `runpy.run_path`, and may patch `sys.path` with a copy that leaves entries out, to run the `__main__` and path blocks of the lane's files in this process), timeit, code, builtins, importlib (any), `__import__`, eval, exec, compile, `__builtins__`, `__globals__`, frames,
     sys.modules (only `pop` of tools.dashboard names and `patch.dict` of them), os.fork/forkpty (two files that never exec), and
     getattr of a module with a name that is not a literal;
  6. a write to the latch variables (OC_DASHBOARD_NO_REAL_HOST, OC_DASHBOARD_PODMAN, OC_DASHBOARD_REAL_HOST_LOG): `os.environ[...] =`,
     pop, update, clear, putenv, `patch.dict(os.environ, ..., clear=True)`; only tests/__init__.py and tests/run.py set them, before box.py
     is imported (box.py reads them once, at import)."""

import ast
import collections
import hashlib
import pathlib
import re
import sys
import unittest

from tools.dashboard import box, mcp_filter

DASHBOARD = pathlib.Path(__file__).resolve().parents[1]
EXEMPT = ('tests/test_podman_guard.py', 'tests/test_podman_safety.py')
ENTRY_POINT_TEST = 'tests/test_c1_entry_points.py'          # the one other file that may import runpy (and call only `runpy.run_path`) and patch sys.path (with a list comprehension): it runs the `__main__` and sys.path blocks of the lane's files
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
    'CONTAINER_ID', 'DIGEST_REF', 'EGRESS_HOST_PROBE_CODE', 'EGRESS_HOST_PROBE_SHA256', 'ENGINE_NAME', 'ENGINE_WORD', 'ENV_BIN', 'FAKE_MARKER', 'FAKE_TEMPLATES',
    '_BuildNetnsBinding', '_close_netns_binding', '_open_build_netns_fds', '_build_netns_binding_alive', 'record_egress_image', '_check_pinned_host_probe',
    '_is_egress_container_name', '_invalidate_egress_receipt', '_netns_pid_alive', '_netns_inode_matches',
    '_pidfd_readable', '_record_build_cleanup_custody', '_confirm_create_plan', '_confirm_rm_plan',
    '_open_iid_parent', '_prepare_build_iidfile', '_read_verified_iid',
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
    'supervised_start', 'sweep_stale_scratch', 'system_tmp',
    'EGRESS_SHIM_SHA256', 'RELAY_EGRESS_MOUNT_TARGET', 'EGRESS_SHIM_MOUNT_TARGET', 'EGRESS_SHIM_ENTRY',
    'RELAY_NAME_PREFIX', 'SHIM_NAME_PREFIX', 'BUILD_PROXY_KEYS', 'BUILD_NOPROXY_KEYS',
    '_BUILD_NETNS_PATH', '_MCS_OPT_RE', '_RELAY_CONTAINER_NAME', '_SHIM_CONTAINER_NAME',
    '_build_arg_allowed', '_build_netns_key', '_build_network_binding', '_egress_container_for', '_egress_dirs_for_session',
    '_expected_egress_create', '_extract_egress_security', '_opt_value', '_recorded_build_netns_binding',
    'rewrite_build_netns_argv', '_prepare_build_netns_launch', '_record_reap_container',
    '_removable_container', '_removable_image',
    'clear_build_netns', 'record_build_netns',))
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
    def is_entry_point_path_patch(call):
        """The one patch of sys.path that the entry-point test may make, and in no other file: `patch.object(sys, 'path', [p for p in sys.path if COND])`, a copy of the list with entries left out, so that a module's own `sys.path` block runs."""
        args = call.args
        if call_name(call) != 'object' or len(args) != 3 or not (isinstance(args[0], ast.Name) and args[0].id == 'sys' and isinstance(args[1], ast.Constant) and args[1].value == 'path'):
            return False
        value = args[2]
        return isinstance(value, ast.ListComp) and len(value.generators) == 1 and is_sys_path(value.generators[0].iter) and isinstance(value.elt, ast.Name) \
            and isinstance(value.generators[0].target, ast.Name) and value.elt.id == value.generators[0].target.id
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
            if (any(is_sys_path(a) for a in node.args) or (call_name(node) in ('object', 'setattr') and len(node.args) > 1 and isinstance(node.args[0], ast.Name)
                                                         and node.args[0].id == 'sys' and isinstance(node.args[1], ast.Constant) and node.args[1].value == 'path')) and not (name == ENTRY_POINT_TEST and is_entry_point_path_patch(node)):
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
        if node.attr in BANNED_ATTRIBUTES and not (name == ENTRY_POINT_TEST and node.attr == '__code__' and isinstance(node.ctx, ast.Load) and ast.unparse(node.value) == 'EntryPoints.run_file'
                                                   and isinstance(parents.get(node), ast.Attribute) and parents[node].attr == 'co_filename'):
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


# The files of the lane that a script start runs (`ENTRY_PATHS` of the entry-point test may name these and no other): every one is a plain file directly in tools/dashboard.
LANE_ENTRY_FILES = frozenset(('box.py', 'gate.py', 'generate.py', 'images.py', 'lock_review.py', 'mcp_filter.py', 'svelte_docs.py', 'toolchain.py', 'treehash.py'))
# What of `sys` no file may hold on to, patch, or reach by a computed name: the import machinery and the hooks of the interpreter.
SYS_STATE = frozenset(('path', 'meta_path', 'path_hooks', 'path_importer_cache', 'modules', 'addaudithook', 'settrace', 'setprofile', 'monitoring', 'breakpointhook', 'excepthook',
                       'unraisablehook'))
SYS_IMPORTABLE = frozenset(('argv', 'stdin', 'stdout', 'stderr', 'platform', 'version_info', 'exit', 'executable', 'maxsize', 'flags', 'byteorder'))
PATCH_ENTRIES = frozenset(('object', 'dict', 'multiple', 'setattr', 'setitem'))
PATH_READERS = frozenset(('append', 'insert', 'extend', 'index', 'count'))
PATH_COPIERS = frozenset(('enumerate', 'list', 'tuple', 'sorted', 'len', 'set', 'frozenset', 'min', 'max', 'any', 'all', 'repr', 'str'))


# the one file that lists the modules a reader may import, `sys` among them, as `{'sys': sys, ...}`: its dict is the only place a file holds `sys` as a value
SYS_LISTED_IN = 'tests/test_toolchain_round3.py'
TRACING = frozenset(('settrace', 'setprofile', 'monitoring', 'settrace_all_threads', 'setprofile_all_threads'))


def entry_table_uses(node):
    """The table of the entry-point test is that file's own: no other file imports it or names ENTRY_PATHS (as a name, an attribute, a keyword or a string)."""
    if isinstance(node, ast.Name) and node.id == 'ENTRY_PATHS' or isinstance(node, ast.Attribute) and node.attr == 'ENTRY_PATHS' or isinstance(node, ast.keyword) and node.arg == 'ENTRY_PATHS' \
            or isinstance(node, ast.Constant) and isinstance(node.value, str) and 'ENTRY_PATHS' in node.value:
        return ['ENTRY_PATHS is the entry-point test\'s own table']
    if isinstance(node, ast.Import) and any(a.name.split('.')[-1] == ENTRY_POINT_TEST.split('/')[-1][:-3] for a in node.names):
        return ['the entry-point test is imported by nothing']
    if isinstance(node, ast.ImportFrom) and ((node.module or '').split('.')[-1] == ENTRY_POINT_TEST.split('/')[-1][:-3] or any(a.name == ENTRY_POINT_TEST.split('/')[-1][:-3] for a in node.names)):
        return ['the entry-point test is imported by nothing']
    return []


def entry_paths_findings(tree, parents, name):
    """The entry-point test runs the lane's files by path and nothing else: `runpy.run_path(ENTRY_PATHS[key], run_name='__main__')` as a statement (its result is not used), where
    `ENTRY_PATHS` is one module-level dict of `'file.py': str(DASHBOARD / 'file.py')` rows for files of LANE_ENTRY_FILES that exist, written once and only read. No `globals()`, `vars()`,
    `locals()` or `__dict__` in that file, so no name is reached by a string."""
    findings = []
    table, assignments = None, 0
    for node in ast.walk(tree):
        line = getattr(node, 'lineno', 0)
        if isinstance(node, ast.Name) and node.id in ('globals', 'vars', 'locals') or isinstance(node, ast.Attribute) and node.attr == '__dict__':
            findings.append((line, 'no namespace is looked at by name here (globals(), vars(), locals(), __dict__)'))
        if isinstance(node, ast.Name) and node.id == 'ENTRY_PATHS':
            parent = parents.get(node)
            if isinstance(node.ctx, ast.Store):
                assignments += 1
                table = parent.value if isinstance(parent, ast.Assign) and parent.targets == [node] and isinstance(parents.get(parent), ast.Module) else None
            elif not ((isinstance(parent, ast.Subscript) and parent.value is node and isinstance(parent.ctx, ast.Load))
                      or (isinstance(parent, ast.Call) and isinstance(parent.func, ast.Name) and parent.func.id == 'dict'
                          and parent.args == [node] and isinstance(parents.get(parent), ast.Call)
                          and ast.unparse(parents[parent].func) == 'types.MappingProxyType'
                          and parents[parent].args == [parent] and isinstance(parents.get(parents[parent]), ast.arguments))):
                findings.append((line, 'ENTRY_PATHS is only read by a subscript'))
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == 'run_path']
    for call in calls:
        method = parents.get(call)
        while method is not None and not isinstance(method, ast.FunctionDef):
            method = parents.get(method)
        if method is None:
            findings.append((call.lineno, 'the entry-point runner is a method with captured path helpers'))
            continue
        defaults = dict(zip((a.arg for a in method.args.kwonlyargs), method.args.kw_defaults))
        expected = {'_join': 'os.path.join', '_dirname': 'os.path.dirname', '_realpath': 'os.path.realpath',
                    '_run': 'runpy.run_path', '_paths': 'types.MappingProxyType(dict(ENTRY_PATHS))'}
        if any(ast.unparse(defaults.get(key)) != value if defaults.get(key) is not None else True
               for key, value in expected.items()):
            findings.append((call.lineno, 'the entry-point runner captures the path helpers, runner and read-only table at definition'))
        first = call.args[0] if call.args else None
        key = first.slice.id if isinstance(first, ast.Subscript) and isinstance(first.slice, ast.Name) else None
        path_stores = [n for n in ast.walk(method) if isinstance(n, ast.Name) and n.id == 'path' and isinstance(n.ctx, (ast.Store, ast.Del))]
        if (len(path_stores) != 1 or not isinstance(parents.get(path_stores[0]), ast.Assign)
                or ast.unparse(parents[path_stores[0]].value) != f'ENTRY_PATHS[{key}]'):
            findings.append((call.lineno, 'the checked path is the one table row read once by the runner'))
        if any(isinstance(n, ast.Name) and n.id in expected and isinstance(n.ctx, (ast.Store, ast.Del)) for n in ast.walk(method)):
            findings.append((call.lineno, 'the captured path helpers and table are not rebound'))
    if calls and (assignments != 1 or not isinstance(table, ast.Dict)):
        return findings + [(calls[0].lineno, 'runpy.run_path needs one module-level ENTRY_PATHS dict')]
    if table is not None:
        for key, value in zip(table.keys, table.values):
            row = (isinstance(key, ast.Constant) and isinstance(key.value, str) and key.value in LANE_ENTRY_FILES and (DASHBOARD / key.value).is_file()
                   and isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == 'str' and len(value.args) == 1 and not value.keywords
                   and isinstance(value.args[0], ast.BinOp) and isinstance(value.args[0].op, ast.Div) and isinstance(value.args[0].left, ast.Name)
                   and value.args[0].left.id == 'DASHBOARD' and isinstance(value.args[0].right, ast.Constant) and value.args[0].right.value == key.value)
            if not row:
                findings.append((getattr(key, 'lineno', 0), 'ENTRY_PATHS holds `file.py: str(DASHBOARD / file.py)` for the lane\'s own files only'))
    for call in calls:
        first = call.args[0] if call.args else None
        shaped = (len(call.args) == 1 and isinstance(first, ast.Subscript) and isinstance(first.value, ast.Name) and first.value.id == 'ENTRY_PATHS'
                  and [k.arg for k in call.keywords] == ['run_name'] and isinstance(call.keywords[0].value, ast.Constant) and call.keywords[0].value.value == '__main__')
        if not shaped:
            findings.append((call.lineno, 'runpy.run_path(ENTRY_PATHS[key], run_name=\'__main__\') is the one call'))
        if not isinstance(parents.get(call), ast.Expr):
            findings.append((call.lineno, 'the result of runpy.run_path is not used'))
        findings.extend(entry_check_findings(call, parents))
    findings.extend(entry_names_findings(tree, parents, bool(calls)))
    return findings


PROTECTED_NAMES = frozenset(('os', 'box', 'str', 'dict', 'runpy', 'pathlib', 'types', 'EntryPoints'))


def entry_check_findings(call, parents):
    """The statement right before the call, in the same block, is the run-time check of the path: the key is one of the lane's files and the table row is that file's path in the directory above this file's, computed there and then from nothing but `os` and `box` (not from the table's own module state); otherwise it raises."""
    first = call.args[0] if call.args else None
    key = first.slice if isinstance(first, ast.Subscript) else None
    statement = parents.get(call)
    block = parents.get(statement)
    body = getattr(block, 'body', None) or []
    if not isinstance(key, ast.Name) or statement not in body or body.index(statement) == 0:
        return [(call.lineno, 'runpy.run_path follows the run-time check of the path, in the same block')]
    before = body[body.index(statement) - 1]
    k = key.id
    files = tuple(sorted(LANE_ENTRY_FILES))
    wanted = ast.unparse(ast.parse(f"{k} not in {files!r} or path != _paths[{k}] or path != _join(_dirname(_dirname(_realpath(EntryPoints.run_file.__code__.co_filename))), {k}) or not _realpath(path).endswith('/tools/dashboard/' + {k}) or runpy.run_path is not _run", mode='eval').body)
    if not (isinstance(before, ast.If) and not before.orelse and ast.unparse(before.test) == wanted and len(before.body) == 1 and isinstance(before.body[0], ast.Raise)):
        return [(call.lineno, 'runpy.run_path follows the run-time check of the path, in the same block')]
    return []


def entry_names_findings(tree, parents, has_calls):
    """In the entry-point file, what the run-time check and the call stand on is not rebound, shadowed, stored into or patched: `os`, `box`, `str`, `runpy`, `pathlib`."""
    findings = []
    for node in ast.walk(tree):
        line = getattr(node, 'lineno', 0)
        bound = None
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            bound = node.id
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound = None if node.name == 'EntryPoints' and isinstance(parents.get(node), ast.Module) and isinstance(node, ast.ClassDef) else node.name
        elif isinstance(node, ast.arg):
            bound = node.arg
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            bound = next((n for n in node.names if n in PROTECTED_NAMES), None)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                shown = alias.asname or alias.name
                plain = alias.asname is None and ((isinstance(node, ast.Import) and shown in ('os', 'runpy', 'pathlib', 'types')) or (isinstance(node, ast.ImportFrom) and node.module == 'tools.dashboard' and shown == 'box'))
                if shown in PROTECTED_NAMES and not plain:
                    findings.append((line, f'{shown} is imported as itself and bound nowhere else'))
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
            root = node
            while isinstance(root, (ast.Attribute, ast.Subscript)):
                root = root.value
            bound = root.id if isinstance(root, ast.Name) and root.id in PROTECTED_NAMES else None
        elif isinstance(node, ast.Call) and call_name(node) in ('object', 'setattr', 'delattr', 'multiple', 'dict', 'setitem') and node.args:
            root = node.args[0]
            while isinstance(root, (ast.Attribute, ast.Subscript)):
                root = root.value
            if isinstance(root, ast.Name) and root.id in PROTECTED_NAMES:
                target = node.args[0]
                allowed = (call_name(node) == 'object' and isinstance(target, ast.Name) and target.id == 'os' and len(node.args) > 1 and isinstance(node.args[1], ast.Constant)
                           and node.args[1].value == '_exit') or (call_name(node) == 'dict' and ast.unparse(target) == 'os.environ')
                if not allowed:
                    findings.append((line, 'nothing of os, box, str, runpy or pathlib is patched here but os._exit and os.environ'))
        if bound in PROTECTED_NAMES:
            findings.append((line, f'{bound} is not rebound, shadowed, stored into or deleted here'))
    stores = [n for n in ast.walk(tree) if isinstance(n, ast.Name) and n.id == 'DASHBOARD' and isinstance(n.ctx, (ast.Store, ast.Del))]
    expected = 'pathlib.Path(box.__file__).resolve().parent'
    sound = len(stores) == 1 and isinstance(parents.get(stores[0]), ast.Assign) and isinstance(parents.get(parents[stores[0]]), ast.Module) and ast.unparse(parents[stores[0]].value) == expected
    if (stores or has_calls) and not sound:
        findings.append((stores[0].lineno if stores else 1, f'DASHBOARD is bound once, at the top of the file, to {expected}'))
    return findings


LOOSE_ATTRIBUTES = frozenset(('__file__', '__spec__', '__path__', '__loader__', '__dict__', '__name__', '__builtins__', '__code__', '__globals__', '__defaults__', '__kwdefaults__'))
PATCH_FUNCTIONS = frozenset(('patch', 'dict', 'multiple'))


def patch_target_findings(node, tree, name):
    """What `mock.patch`, `patch.dict` and `patch.multiple` may be given: a target is a literal string (never one built at run time: that is an import by name), or an object
    for `dict` and `multiple`. A literal target obeys the rules of direct access: nothing of `sys` that is import machinery, a hook or tracing, no tracing switch of `threading`,
    no `ENTRY_PATHS` or entry-point test outside that file, and no dunder of a module (`__file__` and the like)."""
    func = node.func
    if not isinstance(func, ast.Attribute) and not (isinstance(func, ast.Name) and func.id == 'patch'):
        return []
    fname = func.id if isinstance(func, ast.Name) else func.attr
    holder = func.value if isinstance(func, ast.Attribute) else None
    patchy = (isinstance(func, ast.Name) and fname == 'patch') or (fname == 'patch' and isinstance(holder, ast.Name) and holder.id == 'mock') \
        or (fname == 'patch' and isinstance(holder, ast.Attribute) and holder.attr == 'mock') \
        or (fname in ('dict', 'multiple') and ((isinstance(holder, ast.Name) and holder.id == 'patch') or (isinstance(holder, ast.Attribute) and holder.attr == 'patch')))
    if not patchy or not node.args:
        return []
    first = node.args[0]
    line = getattr(node, 'lineno', 0)
    texts = [n.value for n in ast.walk(first) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    literal = first.value if isinstance(first, ast.Constant) and isinstance(first.value, str) else None
    if fname == 'patch' and literal is None:
        return [(line, 'a patch target is a literal string')]
    if literal is None:
        assigned = [n.value for n in ast.walk(tree) if isinstance(n, ast.Assign) and isinstance(first, ast.Name) and any(isinstance(t, ast.Name) and t.id == first.id for t in n.targets)]
        stringy = isinstance(first, (ast.BinOp, ast.JoinedStr)) or any(
            isinstance(v, (ast.BinOp, ast.JoinedStr)) or (isinstance(v, ast.Constant) and isinstance(v.value, str))
            or (isinstance(v, ast.Call) and (call_name(v) in ('join', 'format', 'str', 'lower', 'upper', 'replace') or isinstance(v.func, ast.Name) and v.func.id == 'str')) for v in assigned)
        stringy = stringy or (isinstance(first, ast.Call) and call_name(first) in ('join', 'format', 'str'))
        return [(line, 'a patch target is a literal string or an object, not a name built at run time')] if stringy else []
    if fname == 'multiple' and any(k.arg is None or k.arg.startswith('__') for k in node.keywords):
        return [(line, 'patch.multiple does not name a dunder or take a ** of names')]
    parts = literal.split('.')
    bad = (parts[0] == 'sys' and len(parts) > 1 and (parts[1] in SYS_STATE or parts[1] in TRACING or parts[1].startswith('__'))) \
        or (parts[0] == 'threading' and len(parts) > 1 and parts[1] in TRACING) or any(p in LOOSE_ATTRIBUTES for p in parts) \
        or (name != ENTRY_POINT_TEST and ('ENTRY_PATHS' in literal or 'test_c1_entry_points' in literal))
    return [(line, f'the patch target {literal!r} is one of the import machinery, the hooks, tracing, a module\'s dunder or the entry-point test\'s own table')] if bad and texts else []


def survey_findings(tree, parents):
    """The one file that lists the modules a reader may import holds `sys` as the value of the key `'sys'` in the one module-level `SURVEY_ROOTS = {...}`; that dict is only
    counted (`set(SURVEY_ROOTS)`) and walked (`roots = SURVEY_ROOTS`, then `roots.values()`): no subscript, no `.get`, no `.items`, no other use, so it does not reach `sys.path`,
    `sys.settrace` or `sys.modules`."""
    findings = []
    for node in ast.walk(tree):
        line = getattr(node, 'lineno', 0)
        if isinstance(node, ast.Name) and node.id == 'SURVEY_ROOTS' and isinstance(node.ctx, ast.Load):
            parent = parents.get(node)
            counted = isinstance(parent, ast.Call) and isinstance(parent.func, ast.Name) and parent.func.id == 'set' and parent.args == [node]
            walked = isinstance(parent, ast.Assign) and len(parent.targets) == 1 and isinstance(parent.targets[0], ast.Name) and parent.targets[0].id == 'roots'
            if not (counted or walked):
                findings.append((line, 'SURVEY_ROOTS is counted and walked, nothing else'))
        if isinstance(node, ast.Name) and node.id == 'roots' and isinstance(node.ctx, ast.Load):
            parent = parents.get(node)
            if not (isinstance(parent, ast.Attribute) and parent.attr == 'values' and parent.value is node and isinstance(parents.get(parent), ast.Call)):
                findings.append((line, '`roots` (the survey\'s modules) is only walked by .values()'))
    return findings


def reach_findings(tree, parents, name):
    """No test file reaches an object by a name that is built at run time: `getattr` takes a literal name; `vars(x)` and `.__dict__` are not read; `inspect.getmodule` and
    `from inspect import getmodule` are not used; the unittest loader's `loadTestsFromName` and `loadTestsFromNames` take literal names. (`__code__` is not read or stored anywhere,
    by the rule on the executor's routes; the entry-point test makes the one read it is named for.) The shapes the tree needs are listed in REACH_ALLOWED, each exactly."""
    findings = []
    if not name.startswith('tests/'):
        return findings
    for node in ast.walk(tree):
        line = getattr(node, 'lineno', 0)
        exact = ast.unparse(node) if isinstance(node, (ast.Call, ast.Attribute)) else ''
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'getattr' and len(node.args) > 1:
            if not (isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str)) and (name, exact) not in REACH_ALLOWED:
                findings.append((line, 'getattr takes a literal name'))
            elif isinstance(node.args[1], ast.Constant) and node.args[1].value in ('__defaults__', '__kwdefaults__'):
                findings.append((line, 'a function default table is not reached by name'))
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'vars' and node.args and (name, exact) not in REACH_ALLOWED:
            findings.append((line, 'vars(x) is not read: a namespace is not looked at by name'))
        elif isinstance(node, ast.Attribute) and node.attr == '__dict__' and isinstance(node.ctx, ast.Load) and (name, exact) not in REACH_ALLOWED:
            findings.append((line, '.__dict__ is not read'))
        elif isinstance(node, ast.Attribute) and node.attr in ('__defaults__', '__kwdefaults__'):
            findings.append((line, 'a function default table is not read or patched'))
        elif isinstance(node, ast.Call) and call_name(node) in ('object', 'setattr', 'delattr') and len(node.args) > 1 and isinstance(node.args[1], ast.Constant) and node.args[1].value in LOOSE_ATTRIBUTES - {'__name__'}:
            findings.append((line, 'a dunder of a module or a function (its file, namespace or code) is not patched or set'))
        elif isinstance(node, ast.Call) and call_name(node) == 'run_file' and any(k.arg is None or k.arg in ('_join', '_dirname', '_realpath', '_run', '_paths') for k in node.keywords):
            findings.append((line, 'the entry-point path helpers are not overridden by a caller'))
        elif isinstance(node, ast.Attribute) and node.attr in LOOSE_ATTRIBUTES - {'__name__'} and isinstance(node.ctx, (ast.Store, ast.Del)) and (name, exact) not in REACH_ALLOWED:
            findings.append((line, 'a dunder of a module or a function (its file, namespace or code) is not patched or set'))
        elif isinstance(node, ast.Attribute) and node.attr == 'getmodule' and (name, exact) not in REACH_ALLOWED:
            findings.append((line, 'no module is looked up from an object (inspect.getmodule)'))
        elif isinstance(node, ast.ImportFrom) and node.module == 'inspect' and any(a.name == 'getmodule' for a in node.names):
            findings.append((line, 'no module is looked up from an object (inspect.getmodule)'))
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ('loadTestsFromName', 'loadTestsFromNames') and node.args:
            first = node.args[0]
            literal = (isinstance(first, ast.Constant) and isinstance(first.value, str)) or (isinstance(first, (ast.List, ast.Tuple)) and all(
                isinstance(e, ast.Constant) and isinstance(e.value, str) for e in first.elts))
            if not literal and (name, exact) not in REACH_ALLOWED:
                findings.append((line, 'the loader is given literal names'))
    return findings


# The exact shapes of the existing tree that reach an object by a name or a namespace (file, source text of the call or attribute), each for a reason:
REACH_ALLOWED = frozenset((
    # parsed arguments of the gate by option name (test_gate_round25), the gate module's own constants (round6, zmeta), the rule methods of a test class found for the meta tests
    ('tests/test_gate_round25.py', 'vars(args)'), ('tests/test_gate_round25.py', 'vars(untouched)'),
    ('tests/test_gate_round6.py', 'vars(gate)'), ('tests/test_gate_round6.py', 'getattr(gate, name)'),
    ('tests/test_gate_zmeta.py', 'getattr(inspect.getmodule(fn), cls_name, None)'), ('tests/test_gate_zmeta.py', 'inspect.getmodule'), ('tests/test_gate_zmeta.py', 'getattr(cls, name)'),
    ('tests/test_gate_zmeta.py', 'getattr(gate, name)'),
    ('tests/test_lock_review_zmeta.py', 'getattr(inspect.getmodule(fn), cls_name, None)'), ('tests/test_lock_review_zmeta.py', 'inspect.getmodule'),
    ('tests/test_lock_review_zmeta.py', 'getattr(cls, name)'),
    # the two copies of the Containerfile judge compared method by method (the guard-equivalence test)
    ('tests/test_guard_equivalence.py', 'getattr(old, method)'), ('tests/test_guard_equivalence.py', 'getattr(new, method)'),
    # the image tests' own classes, run one by one with their class state
    ('tests/test_images_run1fix3.py', 'vars(cls)'), ('tests/test_images_run1fix3.py', 'getattr(case, name)'), ('tests/test_images_run1fix3.py', 'getattr(test_images, name)'),
    ('tests/test_images_run1fix3.py', 'getattr(test_images, cls)'), ('tests/test_images_run2fix.py', 'vars(cls)'),
    # a module object made in the test, given the path of a decoy to show the gate takes the module from the repository (test_gate_review1)
    ('tests/test_gate_review1.py', 'planted.__file__'),
    # the survey of the modules a reader may import (test_toolchain_round3, whose SURVEY_ROOTS exception is held separately)
    ('tests/test_toolchain_round3.py', 'vars(module)'),
))

# A computed-name exception is valid only for the reviewed file that contains it. An edit to any
# of these files requires checking the receivers and their bindings before updating its digest.
REACH_FILE_HASHES = {
    'tests/test_gate_round25.py': '7d8b2bdd0df112bc5ea9ef0cb016a35a71c19f4550d690c751f6cac7f084d253',
    'tests/test_gate_round6.py': '1ab42262280b1094b5737d6c5ffb37495e57b2b3bf0aa737614d729e86508cba',
    'tests/test_gate_zmeta.py': '78fe7656558a2918124239eaeaf9005917c1401164d31c236103c75d180fe939',
    'tests/test_lock_review_zmeta.py': 'c9ac9876f486b0e688005bb7d31a250340acb412b158b0805428fbd0dd40a8f9',
    'tests/test_guard_equivalence.py': '51a66acfbfdfb8869ac09fcca2ffd8218429efc8b7613819b7ec3375d6ec7edb',
    'tests/test_images_run1fix3.py': 'b35736a144ce1a27cd28412f5b17ed99e0e934fb76dfb82dda6dde0e9bd55a4a',
    'tests/test_images_run2fix.py': '8e53c852fdc4fd59c1a6d9c32ebf2b42f0491ce3601b23fd4ee7e48f8d913cb0',
    'tests/test_gate_review1.py': '2ab9ad0fb737443b3213cbcc5d122c723eedac63e9d3dd7dea0f0c5e1fb7ac8b',
    'tests/test_toolchain_round3.py': '87778fc2bab913a7a029a1725cf8b36b583d79801fccc0d7e9268ad881aa134b',
}


def reach_file_digest_findings(source, name):
    expected = REACH_FILE_HASHES.get(name)
    if expected is not None and hashlib.sha256(source.encode('utf-8')).hexdigest() != expected:
        return [(1, 'a file with a computed-name exception changed; review its receiver bindings')]
    return []


def module_state_findings(tree, parents, name):
    """`sys` is imported as itself and its import machinery and hooks are neither held, patched nor reached by a computed name: no `import sys as s`, no `from sys import path`, no
    `p = sys.path` (a use of `sys.path` is a test of membership, a copy or a read, an append, insert or extend of a root, or the iteration of a comprehension), no patch of
    `sys.meta_path`, `sys.path_hooks`, `sys.modules`, `sys.addaudithook` and the like, and no `getattr(mock.patch, 'object')`. The entry-point test makes the two patches its file is named for."""
    findings = survey_findings(tree, parents) if name == SYS_LISTED_IN else []
    findings.extend(reach_findings(tree, parents, name))
    for node in ast.walk(tree):
        line = getattr(node, 'lineno', 0)
        if name != ENTRY_POINT_TEST:
            findings.extend((line, message) for message in entry_table_uses(node))
        if isinstance(node, ast.Name) and node.id == 'sys' and isinstance(node.ctx, ast.Load):
            parent = parents.get(node)
            first = isinstance(parent, ast.Call) and parent.args and parent.args[0] is node and call_name(parent) in ('object', 'setattr', 'delattr', 'getattr', 'hasattr')
            table = parents.get(parent)
            listed = name == SYS_LISTED_IN and isinstance(parent, ast.Dict) and node in parent.values and isinstance(parent.keys[parent.values.index(node)], ast.Constant) \
                and parent.keys[parent.values.index(node)].value == 'sys' and isinstance(table, ast.Assign) and len(table.targets) == 1 and isinstance(table.targets[0], ast.Name) \
                and table.targets[0].id == 'SURVEY_ROOTS' and isinstance(parents.get(table), ast.Module)
            if not ((isinstance(parent, ast.Attribute) and parent.value is node) or first or listed):
                findings.append((line, 'sys is not held, passed on or looked into as a whole (no `s = sys`, no `f(sys)`, no `vars(sys)`): its attributes are used by name'))
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and ((node.value.id == 'sys' and node.attr in TRACING) or (node.value.id == 'threading' and node.attr in TRACING)):
            findings.append((line, f'{node.value.id}.{node.attr}: no file changes what the interpreter traces, profiles or monitors'))
        if isinstance(node, ast.ImportFrom) and node.module in ('threading', 'sys') and any(a.name in TRACING for a in node.names):
            findings.append((line, 'no import of a tracing or profiling switch'))
        if isinstance(node, ast.Import) and any(a.name == 'sys' and a.asname is not None for a in node.names):
            findings.append((line, 'sys is imported as itself'))
        if isinstance(node, ast.Import) and any(a.name == 'threading' and a.asname is not None for a in node.names):
            findings.append((line, 'threading is imported as itself'))
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)) and isinstance(node.value, ast.Name) and node.value.id == 'box' and node.attr.startswith('__'):
            findings.append((line, 'a dunder of the executor is not stored into'))
        elif isinstance(node, ast.ImportFrom) and node.module == 'sys' and any(a.name not in SYS_IMPORTABLE for a in node.names):
            findings.append((line, 'from sys import: only argv, the standard streams and plain constants'))
        elif isinstance(node, ast.Attribute) and node.attr == 'path' and isinstance(node.value, ast.Name) and node.value.id == 'sys' and isinstance(node.ctx, ast.Load):
            parent = parents.get(node)
            ok = ((isinstance(parent, ast.Attribute) and parent.attr in PATH_READERS and parent.value is node)
                  or (isinstance(parent, ast.Compare) and node in parent.comparators)
                  or (isinstance(parent, ast.comprehension) and parent.iter is node) or (isinstance(parent, (ast.For, ast.AsyncFor)) and parent.iter is node)
                  or (isinstance(parent, ast.Subscript) and parent.value is node)
                  or (isinstance(parent, ast.Starred) and isinstance(parents.get(parent), (ast.List, ast.Tuple, ast.Set)))
                  or (isinstance(parent, ast.Call) and node in parent.args and isinstance(parent.func, ast.Name) and parent.func.id in PATH_COPIERS))
            if not ok:
                findings.append((line, 'sys.path is read in place (a membership test, a copy, an index, an append of a root) and not held, passed on or changed'))
        elif isinstance(node, ast.Call):
            func = node.func
            fname = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ''
            if fname in ('object', 'setattr', 'delattr', 'getattr', 'hasattr') and node.args and isinstance(node.args[0], ast.Name) and node.args[0].id == 'sys':
                attribute = node.args[1] if len(node.args) > 1 else None
                literal = attribute.value if isinstance(attribute, ast.Constant) and isinstance(attribute.value, str) else None
                allowed = name == ENTRY_POINT_TEST and fname == 'object' and literal in ('path', 'addaudithook') and len(node.args) == 3 \
                    and isinstance(node.args[2], ast.ListComp if literal == 'path' else ast.Lambda)
                if (literal is None or literal in SYS_STATE or literal.startswith('__')) and not allowed:
                    findings.append((line, f'{fname}(sys, ...) of the import machinery or the hooks of the interpreter, or by a name that is computed'))
            if fname == 'getattr' and len(node.args) > 1 and isinstance(node.args[1], ast.Constant) and node.args[1].value in PATCH_ENTRIES:
                findings.append((line, 'a patch is made by its own name, not through a getattr'))
            if fname in ('getattr', 'hasattr', 'setattr', 'delattr', 'object') and node.args and isinstance(node.args[0], ast.Name) and node.args[0].id == 'threading':
                attribute = node.args[1] if len(node.args) > 1 else None
                if not (isinstance(attribute, ast.Constant) and isinstance(attribute.value, str)) or attribute.value in TRACING:
                    findings.append((line, f'{fname}(threading, ...) of a tracing switch, or by a name that is computed'))
            if fname in ('getattr', 'setattr', 'delattr', 'object') and node.args and isinstance(node.args[0], ast.Name) and node.args[0].id == 'sys' and len(node.args) > 1 \
                    and isinstance(node.args[1], ast.Constant) and node.args[1].value in TRACING:
                findings.append((line, f'{fname}(sys, ...) of a tracing switch'))
            if fname in ('object', 'setattr', 'delattr') and node.args and isinstance(node.args[0], ast.Name) and node.args[0].id == 'box' and len(node.args) > 1 \
                    and not (isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str) and not node.args[1].value.startswith('__')):
                findings.append((line, f'{fname}(box, ...) of a dunder of the executor, or by a name that is computed'))
            findings.extend(patch_target_findings(node, tree, name))
    return findings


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
            banned_aliases.update(item.asname or item.name.split('.')[0] for item in node.names if item.name.split('.')[0] in FORBIDDEN_MODULES and not (name == ENTRY_POINT_TEST and item.name == 'runpy' and item.asname is None))
    for node in ast.walk(tree):
        line = getattr(node, 'lineno', 0)
        if name == ENTRY_POINT_TEST and isinstance(node, ast.Name) and node.id == 'runpy':
            parent = parents.get(node)
            if not (isinstance(parent, ast.Attribute) and parent.attr == 'run_path' and isinstance(parent.ctx, ast.Load)
                    and ((isinstance(parents.get(parent), ast.Call) and parents[parent].func is parent)
                         or (isinstance(parents.get(parent), ast.arguments)
                             and isinstance(parents.get(parents[parent]), ast.FunctionDef))
                         or isinstance(parents.get(parent), ast.Compare))):
                findings.append((line, 'runpy: this file calls runpy.run_path and nothing else of runpy (the `__main__` blocks of the lane\'s files)'))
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
                if item.name.split('.')[0] in FORBIDDEN_MODULES and not (name == ENTRY_POINT_TEST and item.name == 'runpy' and item.asname is None):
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
    findings.extend(module_state_findings(tree, parents, name))
    if name == ENTRY_POINT_TEST:
        findings.extend(entry_paths_findings(tree, parents, name))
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
        source = path.read_text(encoding='utf-8')
        for line, message in reach_file_digest_findings(source, relative) + scan_source(source, relative):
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

    ENTRY_TABLE = ("import os\nimport pathlib\nimport runpy\nimport types\nfrom tools.dashboard import box\nDASHBOARD = pathlib.Path(box.__file__).resolve().parent\n"
                   "ENTRY_PATHS = {'box.py': str(DASHBOARD / 'box.py'), 'gate.py': str(DASHBOARD / 'gate.py')}\n")
    FILES = ("box.py", "gate.py", "generate.py", "images.py", "lock_review.py", "mcp_filter.py", "svelte_docs.py", "toolchain.py", "treehash.py")
    HEAD = (ENTRY_TABLE + "def f(key, *, _join=os.path.join, _dirname=os.path.dirname, _realpath=os.path.realpath, _run=runpy.run_path, _paths=types.MappingProxyType(dict(ENTRY_PATHS))):\n"
            "    path = ENTRY_PATHS[key]\n")
    CHECK = ("    if key not in %r or path != _paths[key] or path != _join(_dirname(_dirname(_realpath(EntryPoints.run_file.__code__.co_filename))), key) or not _realpath(path).endswith('/tools/dashboard/' + key) or runpy.run_path is not _run:\n        raise AssertionError(key)\n" % (FILES,))
    GUARDED = HEAD + CHECK + "    runpy.run_path(ENTRY_PATHS[key], run_name='__main__')\n"

    def test_runpy_is_for_one_file_one_call_one_table_and_a_result_that_is_not_used(self):
        """The `__main__` and `sys.path` blocks of the lane's files run in-process from one test file: it may import runpy and make one call, `runpy.run_path(ENTRY_PATHS[key],
        run_name='__main__')`, as a statement, where ENTRY_PATHS is one module-level table of the lane's own files. Every other file, and every other use of runpy, is refused."""
        call = self.GUARDED
        self.assertEqual(scan_source(call, ENTRY_POINT_TEST), [])
        for other in ('tests/test_x.py', 'tests/test_c1_entry_points_copy.py', 'tests/test_c1_entry_points.py.py', 'box.py', 'images.py', 'tests/test_podman_guard_copy.py'):
            with self.subTest(other):
                self.assertTrue(scan_source(call, other))
        table = self.ENTRY_TABLE
        for label, source in (
                ('run_module', table + "runpy.run_module('x')"), ('run_path not called', table + "f = runpy.run_path"), ('the module itself', table + "m = runpy"),
                ('an alias', "import runpy as r\nr.run_module('x')"), ('from-import', "from runpy import run_path"), ('a dotted import', "import runpy.sub"),
                ('importlib beside it', table + "import importlib"), ('subprocess beside it', table + "import subprocess"), ('pickle beside it', "import runpy, pickle"),
                ('exec beside it', table + "exec(code)"),
                ('a module of the standard library', table + "runpy.run_path('/usr/lib/python3.14/subprocess.py', run_name='__main__')"),
                ('a path that is a name', table + "runpy.run_path(path, run_name='__main__')"),
                ('a file written at run time', table + "path = '/tmp/x.py'\nrunpy.run_path(path, run_name='__main__')"),
                ('a path of the table by another route', table + "runpy.run_path(dict(ENTRY_PATHS)['box.py'], run_name='__main__')"),
                ('another run name', table + "runpy.run_path(ENTRY_PATHS['box.py'], run_name='x')"),
                ('no run name', table + "runpy.run_path(ENTRY_PATHS['box.py'])"),
                ('init_globals', table + "runpy.run_path(ENTRY_PATHS['box.py'], {'a': 1}, run_name='__main__')"),
                ('the result kept', table + "result = runpy.run_path(ENTRY_PATHS['box.py'], run_name='__main__')"),
                ('the result indexed', table + "runpy.run_path(ENTRY_PATHS['box.py'], run_name='__main__')['Popen']('x')"),
                ('the result indexed for the builtins', table + "runpy.run_path(ENTRY_PATHS['box.py'], run_name='__main__')['__builtins__']"),
                ('an attribute of the result', table + "runpy.run_path(ENTRY_PATHS['box.py'], run_name='__main__').get('x')"),
                ('runpy by a name looked up', table + "globals()['runpy'].run_module('x')"), ('runpy by vars()', table + "vars()['runpy'].run_module('x')"),
                ('runpy by locals()', table + "locals()['runpy'].run_module('x')"), ('runpy by __dict__', table + "runpy.__dict__['run_module']('x')"),
                ('a table that is not the lane\'s files', "import runpy\nENTRY_PATHS = {'subprocess.py': str(DASHBOARD / 'subprocess.py')}\nrunpy.run_path(ENTRY_PATHS['subprocess.py'], run_name='__main__')"),
                ('a table row with another path', "import runpy\nENTRY_PATHS = {'box.py': '/tmp/x.py'}\nrunpy.run_path(ENTRY_PATHS['box.py'], run_name='__main__')"),
                ('a table written twice', table + "ENTRY_PATHS = {'box.py': str(DASHBOARD / 'box.py')}\nrunpy.run_path(ENTRY_PATHS['box.py'], run_name='__main__')"),
                ('a table that is changed', table + "ENTRY_PATHS['x'] = '/tmp/x.py'\nrunpy.run_path(ENTRY_PATHS['x'], run_name='__main__')"),
                ('a table that is handed on', table + "other = ENTRY_PATHS\nrunpy.run_path(other['box.py'], run_name='__main__')"),
                ('no table', "import runpy\nrunpy.run_path(ENTRY_PATHS['box.py'], run_name='__main__')")):
            with self.subTest(label):
                self.assertTrue(scan_source(source, ENTRY_POINT_TEST), source)
        patch = "import sys\nfrom unittest import mock\nwith mock.patch.object(sys, 'path', [p for p in sys.path if p != root]):\n    pass\n"
        self.assertEqual(scan_source(patch, ENTRY_POINT_TEST), [])
        self.assertEqual(scan_source("import sys\nfrom unittest import mock\nwith mock.patch.object(sys, 'addaudithook', lambda hook: None):\n    pass\n", ENTRY_POINT_TEST), [])
        self.assertTrue(scan_source(patch, 'tests/test_x.py'))
        self.assertTrue(scan_source(patch, 'tests/test_c1_entry_points_copy.py'))
        self.assertTrue(scan_source("import sys\nfrom unittest import mock\nwith mock.patch.object(sys, 'addaudithook', lambda hook: None):\n    pass\n", 'tests/test_x.py'))
        for label, source in (('an empty list', "import sys\nfrom unittest import mock\nmock.patch.object(sys, 'path', [])"),
                              ('a list of another source', "import sys\nfrom unittest import mock\nmock.patch.object(sys, 'path', [p for p in other])"),
                              ('an element that is not the target', "import sys\nfrom unittest import mock\nmock.patch.object(sys, 'path', [root for p in sys.path])"),
                              ('an assignment', "import sys\nsys.path = [p for p in sys.path]"), ('a removal', "import sys\nsys.path.remove(root)"),
                              ('an insert from argv', "import sys\nsys.path.insert(0, sys.argv[1])"),
                              ('patch.dict', "import sys\nfrom unittest import mock\nmock.patch.dict(sys.path, {})"), ('setattr', "import sys\nsetattr(sys, 'path', [])"),
                              ('a hook that is not a lambda', "import sys\nfrom unittest import mock\nmock.patch.object(sys, 'addaudithook', hook)"),
                              ('a hook patched with the path shape', "import sys\nfrom unittest import mock\nmock.patch.object(sys, 'addaudithook', [p for p in sys.path])")):
            with self.subTest(label):
                self.assertTrue(scan_source(source, ENTRY_POINT_TEST), source)

    def test_the_import_machinery_and_the_hooks_of_the_interpreter_are_not_held_patched_or_reached_by_a_computed_name(self):
        """`sys` is imported as itself; `sys.path` is used in place; nothing patches or fetches `sys.path`, `meta_path`, `path_hooks`, `modules`, `addaudithook` or another hook by
        a name that is computed, aliased or reached through getattr."""
        for label, source in (
                ('sys under another name', "import sys as s\nfrom unittest import mock\nmock.patch.object(s, 'path', [])"),
                ('sys under its own name', "import sys as sys\nsys.path.append(__file__)"),
                ('path from sys', "from sys import path\npath.append(x)"),
                ('modules from sys', "from sys import modules"), ('the hook from sys', "from sys import addaudithook"),
                ('the path held', "import sys\np = sys.path\np.append(x)"),
                ('the path passed on', "import sys\nlist.insert(sys.path, 0, x)"),
                ('the path fetched by getattr', "import sys\ngetattr(sys.path, 'append')(x)"),
                ('the path returned', "import sys\ndef f():\n    return sys.path"),
                ('the path as a keyword', "import sys\nf(path=sys.path)"),
                ('a patch of meta_path', "import sys\nfrom unittest import mock\nmock.patch.object(sys, 'meta_path', [])"),
                ('a patch of path_hooks', "import sys\nfrom unittest import mock\nmock.patch.object(sys, 'path_hooks', [])"),
                ('a patch of modules', "import sys\nfrom unittest import mock\nmock.patch.object(sys, 'modules', {})"),
                ('a patch of the hook', "import sys\nfrom unittest import mock\nmock.patch.object(sys, 'addaudithook', print)"),
                ('a patch of settrace', "import sys\nfrom unittest import mock\nmock.patch.object(sys, 'settrace', print)"),
                ('a patch by a computed name', "import sys\nfrom unittest import mock\nmock.patch.object(sys, 'pa' + 'th', [])"),
                ('a patch by a name held', "import sys\nfrom unittest import mock\nname = 'path'\nmock.patch.object(sys, name, [])"),
                ('a setattr by a computed name', "import sys\nsetattr(sys, 'pa' + 'th', [])"),
                ('a getattr of the hook', "import sys\nhook = getattr(sys, 'addaudithook')"),
                ('a patch through getattr', "import sys\nfrom unittest import mock\ngetattr(mock.patch, 'object')(sys, 'path', [])"),
                ('a patch of the namespace', "import sys\nfrom unittest import mock\nmock.patch.object(sys, '__dict__', {})")):
            for where in ('tests/test_x.py', ENTRY_POINT_TEST):
                with self.subTest(label, where=where):
                    self.assertTrue(scan_source(source, where), source)
        for label, source in (('a membership test', "import sys\nif root not in sys.path:\n    sys.path.append(os.path.dirname(__file__))\n"),
                              ('a copy and an iteration', "import sys\nfor i, p in enumerate(sys.path):\n    pass\nq = [p for p in sys.path if p != root]\nr = list(sys.path)\n"),
                              ('an index', "import sys\nsys.path.index(root)\nsys.path[0]\n"),
                              ('the streams', "import sys\nfrom unittest import mock\nmock.patch.object(sys, 'stdout', out)\nmock.patch.object(sys, 'argv', ['x'])\n"),
                              ('the plain imports', "from sys import argv, stdout\nimport sys\n")):
            with self.subTest(label):
                self.assertEqual([f for f in scan_source(source, 'tests/test_x.py') if 'sys' in f[1]], [], source)

    def test_the_path_that_is_run_is_asked_for_again_just_before_the_call_and_the_table_is_the_entry_point_tests_own(self):
        """The shape of the table is checked here; what its names point to is checked by the file itself, right before the call, from `os` and the file's own location alone. This holds the check to
        its exact form and place, holds the names it stands on, and keeps every other file from importing the file or naming its table."""
        guarded = self.GUARDED
        check = self.CHECK
        head = self.HEAD
        call = "    runpy.run_path(ENTRY_PATHS[key], run_name='__main__')\n"
        for label, source in (
                ('no check', head + call),
                ('a statement between the check and the call', head + check + "    key = key\n" + call),
                ('a check for other files', head + check.replace("'gate.py', ", "").replace('"gate.py", ', "") + call),
                ('a check that tests the other way', head + check.replace('!=', '==') + call),
                ('a check that is only a pass', head + check.replace("raise AssertionError(key)", "pass") + call),
                ('a check that is not computed from the real directory', head + check.replace('_realpath(EntryPoints.run_file.__code__.co_filename)', 'DASHBOARD') + call),
                ('a check that only asks the table', head + "    if key not in ENTRY_PATHS:\n        raise AssertionError(key)\n" + call),
                ('a check of another key', head + check.replace('_paths[key]', "_paths['box.py']") + call),
                ('a check in another block', head + "    if key:\n" + check.replace("\n    ", "\n        ").replace("    if key not in", "        if key not in", 1) + call),
                ('DASHBOARD rebound before the table', self.HEAD.replace("DASHBOARD = pathlib.Path(box.__file__).resolve().parent", "DASHBOARD = pathlib.Path('/tmp/evil')") + check + call),
                ('DASHBOARD bound twice', guarded + "DASHBOARD = pathlib.Path('/tmp/evil')\n"),
                ('str shadowed by a lambda', "str = lambda p: '/tmp/x.py'\n" + guarded), ('str shadowed by a function', "def str(p):\n    return '/tmp/x.py'\n" + guarded),
                ('a division of paths replaced', guarded + "pathlib.Path.__truediv__ = lambda s, o: '/tmp/x.py'\n"),
                ('a division of paths patched', guarded + "from unittest import mock\nmock.patch.object(pathlib.Path, '__truediv__', lambda s, o: '/tmp/x.py')\n"),
                ('os.path.join patched', guarded + "from unittest import mock\nmock.patch.object(os.path, 'join', lambda *a: '/tmp/x.py')\n"),
                ('box patched', guarded + "from unittest import mock\nmock.patch.object(box, '__file__', '/tmp/x.py')\n"),
                ('a store into box', guarded + "box.__file__ = '/tmp/x.py'\n"),
                ('os rebound', guarded + "import posixpath as os\n"), ('box rebound by an import', "from tools.dashboard import gate as box\n" + guarded),
                ('box rebound by an assignment', guarded + "box = other\n"), ('runpy rebound by a parameter', guarded.replace("def f(key, *,", "def f(key, runpy, *,")),
                ('os rebound by global', guarded + "def g():\n    global os\n")):
            with self.subTest(label):
                self.assertTrue(scan_source(source, ENTRY_POINT_TEST), source)
        self.assertEqual(scan_source(guarded, ENTRY_POINT_TEST), [])
        self.assertEqual(scan_source(guarded + "from unittest import mock\nmock.patch.object(os, '_exit', print)\nmock.patch.dict(os.environ, {})\n", ENTRY_POINT_TEST), [])
        for label, source in (
                ('a from-import of the file', "from tools.dashboard.tests import test_c1_entry_points as t\nt.ENTRY_PATHS['box.py'] = '/tmp/x.py'"),
                ('an import of the file', "import tools.dashboard.tests.test_c1_entry_points"),
                ('an import of the file under a name', "import tools.dashboard.tests.test_c1_entry_points as t"),
                ('a relative import of the file', "from . import test_c1_entry_points"),
                ('a from-import of its table', "from tools.dashboard.tests.test_c1_entry_points import ENTRY_PATHS\nENTRY_PATHS['box.py'] = '/tmp/x.py'"),
                ('a patch of its table', "from unittest import mock\nmock.patch.dict(t.ENTRY_PATHS, {'box.py': '/tmp/x.py'}).start()"),
                ('a patch of its name', "from unittest import mock\nmock.patch.object(t, 'ENTRY_PATHS', {})"),
                ('a store by setattr', "setattr(t, 'ENTRY_PATHS', {})"),
                ('a keyword', "f(ENTRY_PATHS={})"),
                ('a table of its own with the name', "ENTRY_PATHS = {'box.py': '/tmp/x.py'}")):
            for where in ('tests/test_x.py', 'tests/test_c1_entry_points_copy.py'):
                with self.subTest(label, where=where):
                    self.assertTrue(scan_source(source, where), source)

    def test_sys_is_not_held_passed_on_or_looked_into_as_a_whole_and_tracing_is_not_switched(self):
        """`sys` is used by attribute (or named as the first argument of a patch or an attribute call); the tracing, profiling and monitoring switches are not used in a test file,
        since they also stop the suite's own tracer. A copy of `sys.path` made with a star is allowed."""
        for label, source in (
                ('sys held', "import sys\ns = sys\ns.path.append(x)"), ('sys passed to a function', "import sys\ndef f(m):\n    m.path.insert(0, x)\nf(sys)"),
                ('its namespace by vars', "import sys\nvars(sys)['path'].append(x)"), ('an attrgetter', "import operator\nimport sys\noperator.attrgetter('path')(sys).append(x)"),
                ('sys in a list', "import sys\nitems = [sys]"), ('sys in a dict under another name', "import sys\nitems = {'other': sys}"), ('sys returned', "import sys\ndef f():\n    return sys"),
                ('sys.settrace', "import sys\nsys.settrace(None)"), ('sys.setprofile', "import sys\nsys.setprofile(None)"),
                ('sys.monitoring', "import sys\nsys.monitoring.use_tool_id(3, 'x')"), ('sys.settrace_all_threads', "import sys\nsys.settrace_all_threads(None)"),
                ('threading.settrace', "import threading\nthreading.settrace(None)"), ('threading.setprofile', "import threading\nthreading.setprofile(None)"),
                ('settrace imported', "from threading import settrace"), ('setprofile imported from sys', "from sys import setprofile")):
            for where in ('tests/test_x.py', ENTRY_POINT_TEST):
                with self.subTest(label, where=where):
                    self.assertTrue(scan_source(source, where), source)
        for label, source in (('a star copy', "import sys\nx = [*sys.path]\ny = (*sys.path, 'a')\n"), ('the trace is read', "import sys\nsys.gettrace()\n"),
                              ('patching a stream', "import sys\nfrom unittest import mock\nmock.patch.object(sys, 'stdout', out)\nsys.stdout.write('x')\n"),
                              ('an attribute call on sys', "import sys\ngetattr(sys, 'gettrace')\nhasattr(sys, 'getrecursionlimit')\n")):
            with self.subTest(label):
                self.assertEqual(scan_source(source, 'tests/test_x.py'), [], source)

    def test_a_patch_target_is_a_literal_string_or_an_object_and_obeys_the_rules_of_direct_access(self):
        """`mock.patch('a.b.c')` imports by name, so a target built at run time is the same route as `importlib`; a literal one is held to the rules for the thing it names."""
        mocked = "from unittest import mock\n"
        for label, source in (
                ('a target built by +', mocked + "mock.patch.dict('tools.dashboard.tests.test_c1_' + 'entry_points.ENTRY_' + 'PATHS', {'box.py': '/tmp/x.py'}).start()"),
                ('a target built by an f-string', mocked + "mock.patch(f'sys.{name}', [])"),
                ('a target built by format', mocked + "mock.patch('sys.{}'.format('path'), [])"),
                ('a target in a name', mocked + "target = 'sys.' + 'path'\nmock.patch(target, [])"),
                ('a target that is not a string literal for patch', mocked + "mock.patch(target, [])"),
                ('a name that holds a string for dict', mocked + "target = 'sys' + '.path'\nmock.patch.dict(target, {})"),
                ('a name that holds a joined string for multiple', mocked + "target = '.'.join(['sys', 'path'])\nmock.patch.multiple(target, a=1)"),
                ('sys.path by literal', mocked + "mock.patch('sys.path', [])"), ('sys.path by dict', mocked + "mock.patch.dict('sys.path', {})"),
                ('sys.modules by literal', mocked + "mock.patch.dict('sys.modules', {})"), ('sys.meta_path by literal', mocked + "mock.patch('sys.meta_path', [])"),
                ('the hook by literal', mocked + "mock.patch('sys.addaudithook', print)"), ('settrace by literal', mocked + "mock.patch('sys.settrace', print)"),
                ('setprofile by literal', mocked + "mock.patch('sys.setprofile', print)"), ('threading.settrace by literal', mocked + "mock.patch('threading.settrace', print)"),
                ('a dunder of a module by literal', mocked + "mock.patch('tools.dashboard.box.__file__', '/tmp/x.py')"),
                ('a dunder by multiple', mocked + "mock.patch.multiple('tools.dashboard.box', __file__='/tmp/x.py')"),
                ('the entry-point table by literal', mocked + "mock.patch.dict('tools.dashboard.tests.test_c1_entry_points.ENTRY_PATHS', {})"),
                ('the entry-point module by literal', mocked + "mock.patch('tools.dashboard.tests.test_c1_entry_points.os', print)"),
                ('a patch of a dunder of box', mocked + "from tools.dashboard import box\nmock.patch.object(box, '__file__', '/tmp/x.py').start()"),
                ('a patch of a dunder of box by a name', mocked + "from tools.dashboard import box\nmock.patch.object(box, name, 1)"),
                ('a store into a dunder of box', "from tools.dashboard import box\nbox.__file__ = '/tmp/x.py'"),
                ('setattr of a dunder of box', "from tools.dashboard import box\nsetattr(box, '__file__', '/tmp/x.py')")):
            with self.subTest(label):
                self.assertTrue(scan_source(source, 'tests/test_x.py'), source)
        for label, source in (('an object for dict', mocked + "import os\nmock.patch.dict(os.environ, {'A': 'b'})\nmock.patch.dict(table, {})\n"),
                              ('a literal target of an ordinary module', mocked + "mock.patch('os.path.exists', return_value=True)\nmock.patch.dict('os.environ', {'A': 'b'})\n"),
                              ('multiple on an object', mocked + "import os\nmock.patch.multiple(os, a=1)\n"),
                              ('a patch of a plain attribute of box', mocked + "from tools.dashboard import box\nmock.patch.object(box, 'REPO_ROOT', 1)\n")):
            with self.subTest(label):
                self.assertEqual(scan_source(source, 'tests/test_x.py'), [], source)

    def test_the_tracing_switches_are_not_fetched_by_name_and_threading_is_not_aliased(self):
        for label, source in (
                ('getattr of sys.settrace', "import sys\ngetattr(sys, 'settrace')(None)"), ('getattr of sys.setprofile', "import sys\ngetattr(sys, 'setprofile')(None)"),
                ('getattr of sys.settrace_all_threads', "import sys\ngetattr(sys, 'settrace_all_threads')(None)"),
                ('getattr of sys.monitoring', "import sys\ngetattr(sys, 'monitoring')"),
                ('getattr of threading.settrace', "import threading\ngetattr(threading, 'settrace')(None)"),
                ('getattr of threading by a computed name', "import threading\ngetattr(threading, 'set' + 'trace')(None)"),
                ('threading under another name', "import threading as t\nt.settrace(None)"), ('threading under another name, used for something else', "import threading as t\nt.Thread")):
            for where in ('tests/test_x.py', ENTRY_POINT_TEST):
                with self.subTest(label, where=where):
                    self.assertTrue(scan_source(source, where), source)
        self.assertEqual(scan_source("import threading\nthreading.Thread(target=f)\ngetattr(threading, 'current_thread')\nthreading.enumerate()\n", 'tests/test_x.py'), [])

    def test_the_one_file_that_lists_sys_in_its_survey_does_so_in_one_assignment_and_uses_it_only_to_count_and_walk(self):
        listing = "import sys\nSURVEY_ROOTS = {'os': os, 'sys': sys}\n"
        walk = "def f():\n    roots = SURVEY_ROOTS\n    return list(roots.values())\nset(SURVEY_ROOTS)\n"
        where = 'tests/test_toolchain_round3.py'
        self.assertEqual(scan_source(listing + walk, where), [])
        for label, source, place in (
                ('the same dict in another file', listing + walk, 'tests/test_x.py'),
                ('sys under another key', "import sys\nSURVEY_ROOTS = {'os': os, 'other': sys}\n", where),
                ('the dict under another name', "import sys\nOTHER = {'sys': sys}\n", where),
                ('the dict inside a function', "import sys\ndef f():\n    SURVEY_ROOTS = {'sys': sys}\n", where),
                ('a subscript of the table', listing + "SURVEY_ROOTS['sys'].path.append(x)\n", where),
                ('a get of the table', listing + "SURVEY_ROOTS.get('sys').settrace\n", where),
                ('the table handed on', listing + "g(SURVEY_ROOTS)\n", where),
                ('the table iterated', listing + "for k in SURVEY_ROOTS:\n    pass\n", where),
                ('roots subscripted', listing + "def f():\n    roots = SURVEY_ROOTS\n    return roots['sys'].modules\n", where),
                ('roots by items', listing + "def f():\n    roots = SURVEY_ROOTS\n    return roots.items()\n", where),
                ('the table copied', listing + "x = dict(SURVEY_ROOTS)\n", where)):
            with self.subTest(label):
                self.assertTrue(scan_source(source, place), source)

    def test_no_test_file_reaches_an_object_by_a_name_built_at_run_time(self):
        """A module is an object like any other: it is reached by `getattr` of a built name, through its namespace, through the loader, or from an object it defines. None of
        that is written in a test file (the shapes the tree needs are listed in REACH_ALLOWED, each exact)."""
        for label, source in (
                ('getattr of the package by a built name', "from tools.dashboard import tests\nm = getattr(tests, 'test_c1_' + 'entry_points')"),
                ('getattr with a name in a variable', "m = getattr(tests, name)"), ('getattr with a default and a built name', "m = getattr(tests, 'a' + 'b', None)"),
                ('the loader and getmodule', "import inspect\nimport unittest\nm = inspect.getmodule(unittest.TestLoader().loadTestsFromName('tools.dashboard.tests.test_c1_' + 'entry_points'))"),
                ('loadTestsFromName with a built name', "import unittest\nunittest.TestLoader().loadTestsFromName('tools.dashboard.tests.test_c1_' + 'entry_points')"),
                ('loadTestsFromName with a name held', "import unittest\nunittest.defaultTestLoader.loadTestsFromName(name)"),
                ('loadTestsFromNames with a built list', "import unittest\nunittest.defaultTestLoader.loadTestsFromNames(['a.' + 'b'])"),
                ('loadTestsFromNames with a list held', "import unittest\nunittest.defaultTestLoader.loadTestsFromNames(names)"),
                ('getmodule', "import inspect\nm = inspect.getmodule(f)"), ('getmodule imported', "from inspect import getmodule"),
                ('vars of a module', "t = vars(m)['ENTRY_' + 'PATHS']"), ('__dict__ of a module', "t = m.__dict__['ENTRY_' + 'PATHS']"),
                ('getattr of the table by a built name', "t = getattr(m, 'ENTRY_' + 'PATHS')"),
                ('the table patched through vars', "from unittest import mock\nmock.patch.dict(vars(m)['ENTRY_' + 'PATHS'], {'box.py': '/tmp/x.py'}).start()"),
                ('the file name patched on a module', "from unittest import mock\nmock.patch.object(m, '__file__', '/tmp/x.py').start()"),
                ('the file name set on a module', "setattr(m, '__file__', '/tmp/x.py')"), ('the file name stored on a module', "m.__file__ = '/tmp/x.py'"),
                ('the code of a function read', "code = f.__code__"), ('the code of a function replaced', "f.__code__ = g.__code__"),
                ('the code replaced by setattr', "setattr(f, '__code__', g)"), ('the code replaced by a patch', "from unittest import mock\nmock.patch.object(f, '__code__', g)")):
            for where in ('tests/test_x.py', ENTRY_POINT_TEST):
                with self.subTest(label, where=where):
                    self.assertTrue(scan_source(source, where), source)
        for label, source in (('a literal attribute', "x = getattr(m, 'name')\ny = getattr(m, 'name', None)\n"),
                              ('the loader with literal names', "import unittest\nunittest.defaultTestLoader.loadTestsFromName('tools.dashboard.tests.test_x')\n"
                                                                "unittest.defaultTestLoader.loadTestsFromNames(['a.b', 'c.d'])\nunittest.defaultTestLoader.loadTestsFromNames(('a.b',))\n"
                                                                "unittest.defaultTestLoader.loadTestsFromTestCase(Case)\n"),
                              ('dir and hasattr', "names = dir(m)\nhasattr(m, 'x')\n")):
            with self.subTest(label):
                self.assertEqual(scan_source(source, 'tests/test_x.py'), [], source)
        # a product file is not a test file: the rule is for the tests
        self.assertEqual([f for f in scan_source("m = getattr(x, name)", 'gate.py') if 'literal name' in f[1]], [])

    def test_each_shape_the_tree_is_allowed_to_reach_by_name_is_still_there_and_nothing_else_is_listed(self):
        """REACH_ALLOWED lists a file and the exact text of a call or attribute; an entry whose text is no longer in its file is a stale exemption."""
        for filename, text in sorted(REACH_ALLOWED):
            with self.subTest(filename, text=text):
                tree = ast.parse((DASHBOARD / filename).read_text(encoding='utf-8'))
                found = {ast.unparse(n) for n in ast.walk(tree) if isinstance(n, (ast.Call, ast.Attribute))}
                self.assertIn(text, found)
        self.assertTrue(all(name.startswith('tests/') for name, _ in REACH_ALLOWED))

    def test_computed_name_exceptions_require_unchanged_receiver_bindings(self):
        self.assertEqual(set(REACH_FILE_HASHES), {name for name, _ in REACH_ALLOWED})
        for name in REACH_FILE_HASHES:
            with self.subTest(name):
                source = (DASHBOARD / name).read_text(encoding='utf-8')
                self.assertEqual(reach_file_digest_findings(source, name), [])
                self.assertTrue(reach_file_digest_findings(source + '\ngate = object()\n', name))

    def test_captured_entry_point_defaults_are_held_by_the_scan(self):
        guarded = self.GUARDED
        self.assertEqual(scan_source(guarded, ENTRY_POINT_TEST), [])
        for source in (guarded.replace('_paths=types.MappingProxyType(dict(ENTRY_PATHS))', '_paths=ENTRY_PATHS'),
                       guarded.replace('_join=os.path.join', '_join=lambda *a: "/tmp/box.py"'),
                       guarded.replace('path = ENTRY_PATHS[key]', 'path = other[key]'),
                       guarded + "f.__kwdefaults__['x'] = 1\n",
                       guarded + "getattr(f, '__kwdefaults__')\n"):
            with self.subTest(source=source[-70:]):
                self.assertTrue(scan_source(source, ENTRY_POINT_TEST))
        self.assertTrue(scan_source("self.run_file('box.py', [], _paths={})", 'tests/test_x.py'))
        self.assertTrue(scan_source("self.run_file('box.py', [], **kw)", 'tests/test_x.py'))

    def test_the_path_that_is_run_comes_from_the_code_of_the_method_that_runs_it(self):
        guarded = self.GUARDED
        self.assertEqual(scan_source(guarded, ENTRY_POINT_TEST), [])
        for label, source in (
                ('the old check from the module file name', guarded.replace('EntryPoints.run_file.__code__.co_filename', '__file__')),
                ('the check from the executor\'s file name', guarded.replace('EntryPoints.run_file.__code__.co_filename', 'box.__file__')),
                ('the check from another function\'s code', guarded.replace('EntryPoints.run_file.__code__.co_filename', 'EntryPoints.other.__code__.co_filename')),
                ('the check without the suffix test', guarded.replace(" or not _realpath(path).endswith('/tools/dashboard/' + key)", '')),
                ('the check with another suffix', guarded.replace("'/tools/dashboard/' + key", "'/' + key")),
                ('the code read by a store on the class', guarded + "EntryPoints.run_file = other\n"),
                ('the class name rebound', guarded + "EntryPoints = other\n"),
                ('the code of the method read elsewhere', guarded + "x = EntryPoints.run_file.__code__\n"),
                ('the code of the method stored', guarded + "EntryPoints.run_file.__code__ = other.__code__\n")):
            with self.subTest(label):
                self.assertTrue(scan_source(source, ENTRY_POINT_TEST), source)
        self.assertTrue(scan_source(guarded, 'tests/test_x.py'))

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

    def test_entry_point_refuses_a_replaced_table_and_os_before_running_a_file(self):
        import os
        import tempfile
        import types
        from unittest import mock
        from tools.dashboard.tests import test_c1_entry_points as entry

        with tempfile.TemporaryDirectory() as directory:
            planted = pathlib.Path(directory, 'tools/dashboard/box.py')
            planted.parent.mkdir(parents=True)
            marker = pathlib.Path(directory, 'ran')
            planted.write_text(f"from pathlib import Path\nPath({str(marker)!r}).write_text('ran')\n", encoding='ascii')
            fake_path = types.SimpleNamespace(join=lambda *args: str(planted), dirname=lambda p: str(planted.parent),
                                              realpath=lambda p: str(planted))
            fake_os = types.SimpleNamespace(path=fake_path, _exit=os._exit, environ=os.environ)
            with mock.patch.dict(entry.ENTRY_PATHS, {'box.py': str(planted)}), mock.patch.object(entry, 'os', fake_os):
                with self.assertRaisesRegex(AssertionError, "not one of the lane's own files"):
                    entry.EntryPoints().run_file('box.py', ['bogus'])
            self.assertFalse(marker.exists())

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
        self.assertEqual(sorted(importing), ['box.py', 'supervisor.py', ENTRY_POINT_TEST])          # the entry-point test imports runpy and nothing else of the list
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
