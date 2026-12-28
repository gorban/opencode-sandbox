#!/usr/bin/env python3
"""Pin, provision and verify the dashboard's Node toolchain (Node only; the Rust pin is deferred).

validate | provision node | lock | relock-check | clean | ci-notices | verify-node

Helpers copied from tools/ci/toolchain.py (bounded_regular, extract_mise, bootstrap_mise,
mise_environment, unique_json_object, verify_effective_config in shape) come from origin commit
82e57f0710458e5bcc51971adb60a6fe9c9bdf12 (git blobs ORIGIN_BLOBS below: tools/ci/toolchain.py is as at that commit;
tools/ci/supervisor.py is as at that commit with the cleanup handler of Supervisor.execute narrowed in PR 235).
They differ from the originals in the exception class (supervisor.CheckError), the local
bounded runner `run` in place of tools.ci.run.run, the interrupt check, and the shared
HTTPS_PROTOCOL literal for curl. Nothing is imported
from tools/ci. A later security fix to the originals is NOT picked up: `ci-notices` prints a
notice when either original differs from ORIGIN_BLOBS, and the fix is ported here by hand (the
merge checklist says so). The five MISE_* constants of tools/ci/toolchain.py are read as data
with `ast` and must equal this module's copies.
"""

import argparse
import ast
import codecs
from contextlib import contextmanager
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import posixpath
import pwd
import shutil
import stat
import sys
import tarfile
import tempfile
import tokenize
import tomllib

_REPO = Path(__file__).resolve().parents[2]
if str(_REPO) not in sys.path:
    sys.path.append(str(_REPO))

from tools.dashboard import supervisor as sv  # noqa: E402
from tools.dashboard.supervisor import CheckError  # noqa: E402

NODE_VERSION = '26.13.1'
NPM_VERSION = '11.20.0'

MISE_URL = 'https://github.com/jdx/mise/releases/download/v2026.10.21/mise-v2026.10.21-linux-x64.tar.xz'
MISE_ARCHIVE_SHA = 'e1743bb7628927f93d4ffb2c4e2c4f71186307612f59ebc7f85d52e3a7f42461'
MISE_BINARY_SHA = 'ccfe12d7a62c6fb9def2a20db1f210f13a51de881f21fd8c85db4b6312405d07'
MISE_MEMBER = 'mise/bin/mise'
MISE_BINARY_SIZE = 175698560

ORIGIN_COMMIT = '82e57f0710458e5bcc51971adb60a6fe9c9bdf12'
ORIGIN_BLOBS = {
    'tools/ci/toolchain.py': '75f24a404d68b661c1c6fd9470343e1dc57ef9e4',
    'tools/ci/supervisor.py': '74400087c7e2e046c1ce5518ee78190d32913914',
}
CI_TOOLCHAIN = 'tools/ci/toolchain.py'          # (the keys of ORIGIN_BLOBS above stay literals: the gate reads them)
CI_SUPERVISOR = 'tools/ci/supervisor.py'
CI_MISE_NAMES = ('MISE_URL', 'MISE_ARCHIVE_SHA', 'MISE_BINARY_SHA', 'MISE_MEMBER', 'MISE_BINARY_SIZE')

NODE_SIGNER = '5BE8A3F6C8A5C01D106C0AD820B1A390B168D356'
NODE_URL = f'https://nodejs.org/dist/v{NODE_VERSION}/node-v{NODE_VERSION}-linux-x64.tar.gz'
NODE_ARCHIVE_SHA = '518674de2b621728a5e4486f5fb3b7d2900bb3cc4aa97969edaa463db99f9778'
NODE_SYMLINKS = ('bin/npm', 'bin/npx')

PLATFORM = 'linux-x64'
MANIFEST_NAME = 'mise.toml'
LOCK_NAME = 'mise.lock'
HTTPS_PROTOCOL = '=https'
CURL_HTTPS_ONLY = ('--proto', HTTPS_PROTOCOL, '--proto-redir', HTTPS_PROTOCOL)          # a download may follow only https links
ARCHIVE_LIMIT = 64 * 1024 * 1024
CONFIG_LIMIT = 16 * 1024
SOURCE_LIMIT = 1024 * 1024
MANIFEST_LIMIT = 16 * 1024 * 1024
MAX_LOG_BYTES = 1024 * 1024
SYSTEM_PYTHON = '/usr/bin/python3'
SYSTEM_PATH = '/usr/bin:/bin'
PERSISTENT_NAME = '.local/share/oc-sandbox-dashboard'
SANDBOX_NAME = 'opencode-sandbox'
PERSISTENT_MARKER = '.oc-dashboard-persistent'
PROVISIONING_SENTINEL = '.provisioning'
PROVISIONING_LOCK = '.provisioning.lock'
SCRATCH_MARKER = '.oc-dashboard-scratch'
SCRATCH_PREFIX = 'dashboard-'
PROVISION_COMMAND = '/usr/bin/python3 -I -B tools/dashboard/toolchain.py provision node --persistent'
RECOVER_COMMAND = '/usr/bin/python3 -I -B tools/dashboard/toolchain.py clean --node'
INTO_REQUIRED = ('--github-path needs --into DIR, or --persistent: without one the Node is installed in a scratch directory that is removed when '
                 f'the command ends, so the directory added to GITHUB_PATH would not exist. Use --into "$RUNNER_TEMP/node/installs/node/{NODE_VERSION}"')

MISE_DIRS = {
    'MISE_CONFIG_DIR': 'mise-config',
    'MISE_DATA_DIR': 'mise-data',
    'MISE_CACHE_DIR': 'mise-cache',
    'MISE_STATE_DIR': 'mise-state',
    'MISE_SYSTEM_CONFIG_DIR': 'mise-system-config',
    'MISE_SYSTEM_DATA_DIR': 'mise-system-data',
    'MISE_SYSTEM_INSTALLS_DIR': 'mise-system-installs',
    'MISE_INSTALLS_DIR': 'mise-installs',
    'MISE_SHARED_INSTALL_DIRS': 'mise-shared-installs',
}

FILE_LIMITED_EXEC = '''
import os
import resource
import sys

limit = int(sys.argv[1])
soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
hard = limit if hard == resource.RLIM_INFINITY else min(hard, limit)
soft = hard if soft == resource.RLIM_INFINITY else min(soft, hard)
resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))
argv = sys.argv[2:]
os.execv(argv[0], argv)
'''

EXPECTED_MANIFEST = {
    'min_version': '2026.10.21',
    'settings': {'lockfile': True, 'locked': True, 'lockfile_platforms': [PLATFORM], 'node': {'npm_shim': False}},
    'tools': {'node': NODE_VERSION},
}
EXPECTED_LOCK = {
    'lockfile_version': 3,
    'tools': {'node': [{
        'version': NODE_VERSION,
        'backend': 'core:node',
        'specifiers': [NODE_VERSION],
        f'platforms.{PLATFORM}': {'checksum': f'sha256:{NODE_ARCHIVE_SHA}', 'url': NODE_URL},
    }]},
}
TEMPLATE_MARKERS = ('{{', '{%', '{#')


def exact_equal(left, right):
    """Equality that also compares types, so True is not 1 and 3 is not 3.0."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(exact_equal(left[key], right[key]) for key in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(exact_equal(a, b) for a, b in zip(left, right))
    return left == right


# ---------------------------------------------------------------------------------------------
# Reading files and source as data

@contextmanager
def bounded_regular(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise CheckError(f'Expected a regular file of at most {limit} bytes: {path}')
        yield stream


def config_bytes(path, limit=CONFIG_LIMIT):
    try:
        with bounded_regular(path, limit) as stream:
            data = stream.read(limit + 1)
    except OSError as exc:
        raise CheckError(f'Cannot read {ascii(str(path))}: {exc.strerror}') from exc
    if len(data) > limit:
        raise CheckError(f'Overlong input: {ascii(str(path))}')
    return data


def blob_id(data):
    """The git blob id of `data`, computed without git."""
    return hashlib.sha1(b'blob %d\0' % len(data) + data, usedforsecurity=False).hexdigest()


# What the reader accepts is a closed set; everything else makes a module "unreadable" (the callers treat that like "differs").
#
# 1. Imports are an ALLOWLIST (`READABLE_IMPORTS`, `READABLE_FROM_IMPORTS`: exactly what tools/ci/toolchain.py, this module and generate.py
#    import today, as `import X` and as `from M import N`). A module that imports anything else, or star-imports, is unreadable. This removes
#    `operator`, `functools`, `string`, `copy`, `pickle`, `inspect`, `importlib`, `builtins`, `types`, `unittest` ... without naming them, so a
#    module nobody thought of is refused too. A reviewed change to the allowlist is the price of a new import in a file the gate reads.
# 2. Attribute names and keyword names are an ALLOWLIST too (`READABLE_ATTRIBUTES`, `READABLE_KEYWORDS`: exactly the ones those three files use,
#    which `test_toolchain_round3` derives from the files and compares, so a new name there is noticed). Every route to "set a module's name by
#    a computed string" goes through an attribute or a keyword that none of the three files uses (`sys.meta_path`, `create_module`, `find_spec`,
#    `get_referrers`, `get_objects`, `contextlib`, `wraps`, `namespace`, `update_wrapper`, `__dict__`, `modules`, ...). The old deny lists
#    (DYNAMIC_*, GATEWAY_*, underscore names) stay as a second layer; they are no longer what the reader relies on.
# 3. A name bound by an import is used only in front of an attribute (`toolchain.x`): never as an argument, a value, a default, a return or a
#    base. A module object handed to any function that sets attributes by name (argparse's `namespace=`, `functools.update_wrapper`, `copy`,
#    anything written later) is how one module rebinds another; with no way to name the module as a value there is no way to hand it over.
# 4. A subscript store or delete (`x[k] = v`, `del x[k]`, `x[k] += v`) must target a name bound, in the same function and nowhere else, only
#    to a fresh container (a dict, list or set display, a comprehension, or `dict()`/`list()`/`set()`). The module's own namespace cannot be
#    that, and a dict reached by the gc or the import system is not a name bound to a display.
#
# The reader reports constant values for review; change detection for these files does not rely on it.
# What it promises is only this: the bytes it reads parse, by the interpreter's own decoder, to the same tree as the text it
# analysed (`parse_source`), and that tree has the single plain `NAME = <literal>` it returns, under the four rules.
DYNAMIC_NAMES = frozenset({
    'exec', 'eval', 'compile', 'globals', 'locals', 'vars', 'setattr', 'getattr', 'delattr', '__import__',
    '__builtins__', 'builtins', 'importlib', 'breakpoint',
})
DYNAMIC_ATTRIBUTES = DYNAMIC_NAMES | frozenset({
    '__dict__', '__setattr__', '__delattr__', '__getattribute__', '__class__', '__globals__', '__code__',
    '__closure__', '__subclasses__', '__bases__', '__mro__', 'modules', '_getframe', '_current_frames',
    'f_globals', 'f_locals', 'f_builtins', 'f_back', 'gi_frame', 'cr_frame', 'ag_frame', 'tb_frame',
    'import_module', 'exec_module', 'load_module',
})
GATEWAY_ATTRIBUTES = frozenset({
    # functions that read or call an attribute by a computed name
    'attrgetter', 'methodcaller', 'itemgetter', 'Formatter', 'get_field', 'vformat', 'getattr_static',
    'reduce', 'partial', 'partialmethod', 'singledispatch', 'singledispatchmethod', 'cached_property',
    # modules reached through another module's namespace (`re.functools`, `tarfile.copy`) rather than by an import statement
    'operator', 'functools', 'string', 'copy', 'copyreg', 'pickle', 'types', 'inspect', 'builtins', 'importlib', 'imp', 'runpy',
    'code', 'codeop', 'pkgutil', 'pdb', 'marshal', 'ctypes', 'gc', 'typing', 'dataclasses', 'collections', 'itertools', 'weakref',
    'unittest', 'mock', 'traceback', 'trace', 'bdb', 'threading', 'subprocess', 'pty', 'zipimport', 'site', 'sysconfig', 'linecache',
    'pydoc', 'dis', 'enum', 'abc', 'contextvars', 'sched', 'asyncio', 'multiprocessing', 'concurrent', 'shelve', 'dbm', 'select',
    'selectors', 'socket', 'ssl', 'http', 'email', 'xml', 'html', 'csv', 'configparser', 'logging', 'warnings', 'atexit',
})
PLAIN_DUNDER_ATTRIBUTES = frozenset({'__name__', '__notes__'})
PLAIN_DUNDER_NAMES = frozenset({'__name__', '__file__', '__doc__', '__package__'})
# Imported names that are classes or functions, not modules: they may be used as values (`Path(x)`, `except CheckError`, `@contextmanager`).
PLAIN_IMPORTED_NAMES = frozenset({'Path', 'contextmanager', 'CheckError'})
# Calls that make a new container, so a name bound only to one of them (or to a display) is not anything else's namespace.
FRESH_CONTAINERS = frozenset({'dict', 'list', 'set'})
READABLE_ATTRIBUTES = frozenset('''
AREGTYPE ArgumentParser Assign AsyncFunctionDef Attribute BoxError BytesIO Call CheckError ClassDef Constant Del Dict DictComp ExceptHandler
FunctionDef Global HTTPRedirectHandler Import ImportFrom LOCK_EX LOCK_NB Lambda List ListComp Load M MatchAs MatchClass MatchMapping MatchStar Module Mount
NODE_VERSION Name Nonlocal O_CLOEXEC O_CREAT O_DIRECTORY O_EXCL O_NOFOLLOW O_NONBLOCK O_RDONLY O_RDWR O_WRONLY Path ProxyHandler REGTYPE ROOT R_OK
Request RunSpec SHELLCHECK_VERSION STEPS SUPPRESS Stopped SYSTEM_PATH S_IFDIR S_IFLNK S_IFMT S_IFREG S_IMODE S_ISDIR S_ISLNK S_ISREG S_ISVTX Session
Set SetComp Store Subscript TOMLDecodeError TOOL_TIMEOUT TarError TemporaryFile X_OK __name__ __notes__ abspath access add
add_argument add_mutually_exclusive_group add_note add_parser add_subparsers app append arg asname attr avoids_symlink_attacks b64encode
body build_opener cache cache_only check_interrupted chmod ci_pin_notice close command count ctx decode default_persistent detect_encoding digest
dirname drained dump dumps encode endswith env environ escape execute exists exit expected_env extend extractfile fchmod fdopen fetch file_digest
fileno finish finish_session flock flush fsdecode fsencode fstat fsync fullmatch func generator_cache_signal_mask get getcwd getmembers getpid getpwuid getuid git_command
git_subject github_path glob group hexdigest hosted hostname id image_id into is_absolute is_dir is_file is_relative_to is_symlink isdir
isfile islink isreg issparse items iter_child_nodes join keyring keys keyword kwd_attrs level lexists listdir ljust loads local_record
lookup lstat lstrip machine makedirs match mkdir mkdtemp module name names new_scratch node node_dir node_opts node_version normpath open owned_signals parent
parents parse parse_args partition parts path pending persistent persistent_dir pop port prepare_work pw_dir query quick read read_bytes read_text readline
readlink realpath refuse_in_sandbox refuse_when_stopped relative_to remove_scratch removeprefix replace repo repo_root request resolve rest rev rmdir rmtree rsplit
run run_box run_command run_supervised runner scandir scheme scratch_parent search seek session sha1 sha256 sha512 size sort sparse split splitlines
st_dev st_ino st_mode st_mtime_ns st_nlink st_size st_uid start startswith stat status stdout strerror strip sub suite_environment
suite_scratch supervise supervised_start symlink system targets touch type unlink update urlsplit username value values verify_node_root
walk which with_name write write_bytes
'''.split())
READABLE_KEYWORDS = frozenset('''
action allow_abbrev cache choices ci_pin_notice closefd command create cwd default description dest dir dir_fd directory dst_dir_fd encoding env errors
exact_mode exist_ok explicit fileobj flush follow_symlinks github_path github_target hash_files hashed headers help hosted ignore_errors
image include_attributes into key log missing_ok mode mounts node_root object_pairs_hook parents path persistent prefix print_output prog required root scratch
separators session sort_keys src_dir_fd status step strict timeout type usedforsecurity
'''.split())
READABLE_IMPORTS = frozenset({
    'argparse', 'ast', 'base64', 'codecs', 'fcntl', 'hashlib', 'io', 'json', 'os', 'pathlib', 'platform', 'posixpath', 'pwd', 're', 'run',
    'shlex', 'shutil', 'stat', 'sys', 'tarfile', 'tempfile', 'tokenize', 'tomllib', 'urllib.error', 'urllib.parse', 'urllib.request',
})
DASHBOARD_PACKAGE = 'tools.dashboard'
READABLE_FROM_IMPORTS = frozenset({
    ('contextlib', 'contextmanager'), ('pathlib', 'Path'), ('.', 'run'),
    (DASHBOARD_PACKAGE, 'box'), (DASHBOARD_PACKAGE, 'images'), (DASHBOARD_PACKAGE, 'supervisor'), (DASHBOARD_PACKAGE, 'toolchain'),
    ('tools.dashboard.supervisor', 'CheckError'),
})


def _unreadable(name, why):
    return CheckError(f'Unreadable constant {name}: {why}')


def decode_source(source, name='source'):
    """Decode as UTF-8, strictly (a BOM and the `utf-8`/`utf8` cookie spellings are fine); refuse every other declaration and any CR.

    Which line a coding cookie is on is the interpreter's tokenizer's decision, and that tokenizer ends a line at a bare CR where
    `tokenize.detect_encoding` does not: a CR on the first lines made the two disagree, and a codec such as utf-7 got in. No CR is allowed
    at all (the real files have none), and `parse_source` also compares the trees, so this function does not have to be right alone.
    """
    if b'\r' in source:
        raise _unreadable(name, 'the module contains a carriage return (CR); the interpreter and the reader would not agree on its lines')
    try:
        encoding, _lines = tokenize.detect_encoding(io.BytesIO(source).readline)
    except (SyntaxError, ValueError) as exc:
        raise _unreadable(name, f'the encoding declaration is not usable ({type(exc).__name__})') from exc
    canonical = codecs.lookup(encoding).name
    if canonical not in ('utf-8', 'utf-8-sig'):
        raise _unreadable(name, f'the module declares the encoding {ascii(encoding)}, not UTF-8')
    try:
        return source.decode(canonical)
    except UnicodeDecodeError as exc:
        raise _unreadable(name, 'the module is not valid UTF-8') from exc


def parse_source(source, text, name='source'):
    """The syntax tree of `text`, once the interpreter's own decoding of `source` is shown to give the very same tree.

    `ast.parse(bytes)` is the string tokenizer that importlib and runpy use, with the coding cookie honoured: whatever codec the
    interpreter would pick, the tree it builds from the bytes must equal (`ast.dump`, positions included) the tree of the strict UTF-8
    text this reader analysed. Any difference, any parse failure of either, is unreadable.
    """
    try:
        tree = ast.parse(text, mode='exec')
        interpreted = ast.parse(source, mode='exec')
        same = ast.dump(tree, include_attributes=True) == ast.dump(interpreted, include_attributes=True)
    except (SyntaxError, ValueError, MemoryError, RecursionError) as exc:
        raise _unreadable(name, f'source does not parse ({type(exc).__name__})') from exc
    if not same:
        raise _unreadable(name, 'the interpreter decodes the module to a different syntax tree than the UTF-8 text')
    return tree


SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef, ast.Module)
FRESH_DISPLAYS = (ast.Dict, ast.List, ast.Set, ast.DictComp, ast.ListComp, ast.SetComp)


def _scope_of(node, parents):
    """The nearest enclosing function, lambda, class or module of `node` (a function's own name belongs to the scope around it)."""
    node = parents.get(node)
    while node is not None and not isinstance(node, SCOPES):
        node = parents.get(node)
    return node


def _imported_modules(tree):
    """The names an import binds that are modules: everything but the classes and functions in PLAIN_IMPORTED_NAMES."""
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.asname or alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.update(alias.asname or alias.name for alias in node.names if alias.name not in PLAIN_IMPORTED_NAMES)
    return names


def _names_bound_anywhere(tree):
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            names.add(node.id)
        elif isinstance(node, ast.arg):
            names.add(node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names.update(alias.asname or alias.name.split('.')[0] for alias in node.names)
    return names


def _fresh_container(value, bound_anywhere):
    if isinstance(value, FRESH_DISPLAYS):
        return True
    return (isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id in FRESH_CONTAINERS
            and value.func.id not in bound_anywhere)


def _rebinds(inner, identifier):
    """Whether `inner` binds `identifier` in a way that is not a plain assignment (an argument, a def or class, an import, global or nonlocal, an except or match target)."""
    return ((isinstance(inner, ast.arg) and inner.arg == identifier)
            or (isinstance(inner, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and inner.name == identifier)
            or (isinstance(inner, (ast.Import, ast.ImportFrom)) and any((a.asname or a.name.split('.')[0]) == identifier for a in inner.names))
            or (isinstance(inner, (ast.Global, ast.Nonlocal)) and identifier in inner.names)
            or (isinstance(inner, ast.ExceptHandler) and inner.name == identifier)
            or (isinstance(inner, (ast.MatchAs, ast.MatchStar)) and inner.name == identifier)
            or (isinstance(inner, ast.MatchMapping) and inner.rest == identifier))


def _plain_container_target(node, parents, bound_anywhere, modules):
    """A subscript store or delete is allowed only on a name bound, in this function and only here, to a fresh container."""
    target = node.value
    scope = _scope_of(node, parents)
    if not isinstance(target, ast.Name) or target.id in modules or not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    stores = []
    for inner in ast.walk(scope):
        if inner is scope or _scope_of(inner, parents) is not scope:
            continue
        if isinstance(inner, ast.Name) and inner.id == target.id and isinstance(inner.ctx, (ast.Store, ast.Del)):
            stores.append(inner)
        elif _rebinds(inner, target.id):
            return False
    return bool(stores) and all(isinstance(parents.get(store), ast.Assign) and store in parents[store].targets
                                and _fresh_container(parents[store].value, bound_anywhere) for store in stores)


def _name_readable(node, name, parents, modules, found):
    if node.id in DYNAMIC_NAMES or (node.id.startswith('__') and node.id not in PLAIN_DUNDER_NAMES):
        return False
    if node.id in modules:
        # an imported module is only ever the left side of `.attribute`: it is never handed over as a value
        parent = parents.get(node)
        if not isinstance(node.ctx, ast.Load) or not isinstance(parent, ast.Attribute) or parent.value is not node:
            return False
    if node.id == name and isinstance(node.ctx, (ast.Store, ast.Del)):
        found.append(node)
    return True


def _attribute_readable(node, name, found):
    if (node.attr in DYNAMIC_ATTRIBUTES or node.attr in GATEWAY_ATTRIBUTES or node.attr not in READABLE_ATTRIBUTES
            or (node.attr.startswith('_') and node.attr not in PLAIN_DUNDER_ATTRIBUTES)):
        return False
    if node.attr == name and isinstance(node.ctx, (ast.Store, ast.Del)):
        found.append(node)
    return True


def _import_readable(node, name, found):
    if isinstance(node, ast.Import):
        allowed = all(alias.name in READABLE_IMPORTS for alias in node.names)
    else:
        module = '.' * node.level + (node.module or '')
        allowed = all((module, alias.name) in READABLE_FROM_IMPORTS for alias in node.names)
    if not allowed:
        return False
    for alias in node.names:
        if (alias.asname or alias.name.split('.')[0]) == name:
            found.append(node)
    return True


def _binder(node, name, found):
    """A node that binds `name` without being a name or an attribute (an argument, a def, a class, global, nonlocal, an except or match target)."""
    if ((isinstance(node, ast.arg) and node.arg == name)
            or (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == name)
            or (isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names)
            or (isinstance(node, ast.ExceptHandler) and node.name == name)
            or (isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name == name)
            or (isinstance(node, ast.MatchMapping) and node.rest == name)):
        found.append(node)


def _node_readable(node, name, parents, modules, bound_anywhere, found):
    """False when this node makes the module not analysable; otherwise True, with every binding of `name` it holds added to `found`."""
    if isinstance(node, ast.Name):
        return _name_readable(node, name, parents, modules, found)
    if isinstance(node, ast.Attribute):
        return _attribute_readable(node, name, found)
    if isinstance(node, ast.keyword):
        return node.arg is not None and node.arg in READABLE_KEYWORDS
    if isinstance(node, ast.MatchClass):
        return not any(attribute not in READABLE_ATTRIBUTES for attribute in node.kwd_attrs)
    if isinstance(node, ast.Subscript):
        return not (isinstance(node.ctx, (ast.Store, ast.Del)) and not _plain_container_target(node, parents, bound_anywhere, modules))
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return _import_readable(node, name, found)
    _binder(node, name, found)
    return True


def _bindings(tree, name):
    """Every node that binds `name` anywhere in the module, or None if the module is not analysable."""
    found = []
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    modules = _imported_modules(tree)
    bound_anywhere = _names_bound_anywhere(tree)
    for node in ast.walk(tree):
        if not _node_readable(node, name, parents, modules, bound_anywhere, found):
            return None
    return found


def read_constant(source, name, kind):
    """The one reader of a pinned constant: `source` is the file's bytes, `name` the constant, `kind` its exact type.

    Returns the value of the single plain module-level `NAME = <literal>`; anything else (another cookie than
    UTF-8, a CR, a second binding, a computed value, a way to rebind a name that the four rules above recognise) raises CheckError
    "Unreadable constant", which callers treat exactly like "differs". Never imports or runs the source.
    It reports the value for review; change detection for these files does not rely on it.
    It fails closed: whatever goes wrong while reading (a parser limit, an analysis error) is also "Unreadable constant", never a
    different exception and never a value.
    """
    try:
        return _read_constant(source, name, kind)
    except CheckError:
        raise
    except Exception as exc:
        raise _unreadable(name, f'the module could not be read ({type(exc).__name__})') from exc


def _read_constant(source, name, kind):
    if not isinstance(source, bytes) or len(source) > SOURCE_LIMIT:
        raise _unreadable(name, 'source is not bounded bytes')
    text = decode_source(source, name)
    tree = parse_source(source, text, name)
    found = _bindings(tree, name)
    if found is None:
        raise _unreadable(name, 'the module can bind names dynamically')
    if not found:
        raise _unreadable(name, 'no assignment')
    if len(found) != 1:
        raise _unreadable(name, f'{len(found)} bindings')
    for statement in tree.body:
        if (isinstance(statement, ast.Assign) and len(statement.targets) == 1 and statement.targets[0] is found[0]):
            value = statement.value
            if not isinstance(value, ast.Constant) or type(value.value) is not kind:
                raise _unreadable(name, f'not a plain {kind.__name__} literal')
            return value.value
    raise _unreadable(name, 'not a plain module-level assignment')


def read_mise_constants(source):
    return {name: read_constant(source, name, int if name == 'MISE_BINARY_SIZE' else str)
            for name in CI_MISE_NAMES}


def own_mise_constants():
    return {'MISE_URL': MISE_URL, 'MISE_ARCHIVE_SHA': MISE_ARCHIVE_SHA, 'MISE_BINARY_SHA': MISE_BINARY_SHA,
            'MISE_MEMBER': MISE_MEMBER, 'MISE_BINARY_SIZE': MISE_BINARY_SIZE}


def ci_pin_differences(source):
    """One reason per tools/ci mise constant that differs from the dashboard's copy (unreadable raises)."""
    theirs = read_mise_constants(source)
    mine = own_mise_constants()
    return [f'{name} differs: dashboard {mine[name]!a}, tools/ci {theirs[name]!a}'
            for name in CI_MISE_NAMES if not exact_equal(mine[name], theirs[name])]


def origin_notices(ci_toolchain, ci_supervisor):
    notices = []
    for path, data in ((CI_TOOLCHAIN, ci_toolchain), (CI_SUPERVISOR, ci_supervisor)):
        if data is None:
            notices.append(f'origin: {path} is missing; the dashboard copy comes from {ORIGIN_COMMIT[:12]}')
        elif blob_id(data) != ORIGIN_BLOBS[path]:
            notices.append(f'origin: {path} differs from the blob recorded in ORIGIN_BLOBS of tools/dashboard/toolchain.py '
                           f'(origin commit {ORIGIN_COMMIT[:12]}; tools/ci/supervisor.py with its cleanup handler narrowed in PR 235); '
                           'read the diff and port a fix by hand')
    return notices


def _read_optional(path, limit):
    try:
        return config_bytes(path, limit)
    except CheckError:
        return None


def ci_notices(repo_root):
    root = Path(repo_root)
    toolchain = _read_optional(root / CI_TOOLCHAIN, SOURCE_LIMIT)
    supervisor_source = _read_optional(root / CI_SUPERVISOR, SOURCE_LIMIT)
    notices = []
    if toolchain is None:
        notices.append('mise pin: tools/ci/toolchain.py is missing or unreadable')
    else:
        try:
            notices.extend(f'mise pin: {reason}' for reason in ci_pin_differences(toolchain))
        except CheckError as exc:
            notices.append(f'mise pin: {exc}')
    return notices + origin_notices(toolchain, supervisor_source)


# ---------------------------------------------------------------------------------------------
# validate

def validated_inputs(root):
    base = Path(root) / 'tools' / 'dashboard'
    files = {name: config_bytes(base / name) for name in (MANIFEST_NAME, LOCK_NAME)}
    for name, data in files.items():
        try:
            text = data.decode('utf-8')
        except UnicodeDecodeError as exc:
            raise CheckError(f'{name} is not UTF-8') from exc
        if any(marker in text for marker in TEMPLATE_MARKERS):
            raise CheckError(f'{name} contains template syntax')
    try:
        manifest = tomllib.loads(files[MANIFEST_NAME].decode())
        lock = tomllib.loads(files[LOCK_NAME].decode())
    except tomllib.TOMLDecodeError as exc:
        raise CheckError(f'Invalid mise TOML: {exc}') from exc
    if not exact_equal(manifest, EXPECTED_MANIFEST):
        raise CheckError(f'Invalid dashboard {MANIFEST_NAME}: it must equal EXPECTED_MANIFEST in toolchain.py')
    if not exact_equal(lock, EXPECTED_LOCK):
        raise CheckError(f'Invalid dashboard {LOCK_NAME}: it must equal EXPECTED_LOCK in toolchain.py '
                         '(checksum, url, lockfile_version 3, no other option or platform)')
    return files


def require_platform():
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        raise CheckError('The dashboard toolchain requires Linux x86-64')


def validate(root=None, *, ci_pin_notice=False):
    """Offline checks. Returns the notices; raises CheckError on a violation."""
    root = Path(root) if root is not None else _REPO
    require_platform()
    validated_inputs(root)
    notices = []
    try:
        source = config_bytes(root / CI_TOOLCHAIN, SOURCE_LIMIT)
        reasons = [f'mise pin: {reason}' for reason in ci_pin_differences(source)]
    except CheckError as exc:
        reasons = [f'mise pin: {exc}']
    if reasons:
        if not ci_pin_notice:
            raise CheckError('tools/ci mise pin moved or is unreadable; read the tools/ci diff and re-pin the '
                             'dashboard copy: ' + '; '.join(reasons))
        notices.extend(reasons)
    return notices


# ---------------------------------------------------------------------------------------------
# Bounded process runner (in place of tools.ci.run.run)

def run(command, env, timeout, supervisor, *, scratch, cwd=None, print_output=True):
    # the supervisor is a byte-pinned copy that starts whatever argv it is given, with whatever environment it is given: box.py judges the argv first
    # (toolchain's own rows only: mise in its exact environment, the curl limiter, gpg, node) and puts the latch and its list of lane files into the
    # child's environment, as it does for every other start
    from tools.dashboard import box
    # A file avoids a pipe-reading wait if a descendant keeps the log open.
    with tempfile.TemporaryFile(dir=scratch) as log:
        status = None
        try:
            with box.supervised_start(command, env) as child_env:       # judges `command`, builds the child environment, and opens the one window in which the
                status = supervisor.execute(command, cwd=cwd or scratch, env=child_env, log=log, timeout=timeout)   # pinned supervisor may start exactly that
        finally:
            log.seek(0)
            data = log.read(MAX_LOG_BYTES + 1)
            output = data[:MAX_LOG_BYTES].decode('utf-8', errors='replace')
            if print_output or status != 0:
                for line in output.splitlines():
                    print('  | ' + safe_text(line), flush=True)
        if len(data) > MAX_LOG_BYTES:
            raise CheckError(f'Command exceeded the {MAX_LOG_BYTES}-byte log limit: {command!r}')
        if status != 0:
            raise CheckError(f'Command exited with status {status}: {command!r}')
    return output


# ---------------------------------------------------------------------------------------------
# Copied mise helpers

def extract_mise(archive, executable, supervisor):
    with bounded_regular(archive, ARCHIVE_LIMIT) as source:
        if hashlib.file_digest(source, 'sha256').hexdigest() != MISE_ARCHIVE_SHA:
            raise CheckError('Mise archive SHA-256 does not match the pin')
        source.seek(0)
        binary_digest = None
        try:
            with tarfile.open(fileobj=source, mode='r|xz') as release:
                for member in release:
                    supervisor.check_interrupted()
                    if member.name != MISE_MEMBER:
                        continue
                    if (binary_digest is not None or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
                            or member.sparse is not None or member.size != MISE_BINARY_SIZE):
                        raise CheckError(f'Invalid or duplicate mise archive member {MISE_MEMBER}')
                    binary_digest = hashlib.sha256()
                    with release.extractfile(member) as binary, executable.open('xb') as target:
                        while block := binary.read(1024 * 1024):
                            supervisor.check_interrupted()
                            binary_digest.update(block)
                            target.write(block)
        except tarfile.TarError as exc:
            raise CheckError(f'Could not read verified mise archive: {exc}') from exc
    if binary_digest is None or binary_digest.hexdigest() != MISE_BINARY_SHA:
        raise CheckError('Mise executable SHA-256 does not match the pin')
    executable.chmod(0o700)


def bootstrap_mise(scratch, env, supervisor):
    archive, executable = scratch / 'mise.tar.xz', scratch / 'mise'
    # Older curl needs a kernel limit when the response does not advertise its size.
    command = (SYSTEM_PYTHON, '-I', '-B', '-c', FILE_LIMITED_EXEC, str(ARCHIVE_LIMIT),
               '/usr/bin/curl', '--disable', '--fail', '--silent', '--show-error', '--location',
               '--proto', HTTPS_PROTOCOL, '--proto-redir', HTTPS_PROTOCOL, '--max-redirs', '5',
               '--connect-timeout', '10', '--max-time', '90', '--max-filesize', str(ARCHIVE_LIMIT),
               '--output', str(archive), '--', MISE_URL)
    run(command, env, 95, supervisor, scratch=scratch)
    extract_mise(archive, executable, supervisor)
    return executable


def bounded_download(url, destination, limit, supervisor, env, scratch):
    """Not a copied helper: the same bounded curl for the two small signature inputs of relock-check."""
    command = (SYSTEM_PYTHON, '-I', '-B', '-c', FILE_LIMITED_EXEC, str(limit),
               '/usr/bin/curl', '--disable', '--fail', '--silent', '--show-error', '--location',
               *CURL_HTTPS_ONLY, '--max-redirs', '5',
               '--connect-timeout', '10', '--max-time', '60', '--max-filesize', str(limit),
               '--output', str(destination), '--', url)
    run(command, env, 65, supervisor, scratch=scratch)


def mise_environment(scratch, env, empty_config):
    paths = {key: scratch / name for key, name in MISE_DIRS.items()}
    for path in paths.values():
        path.mkdir(mode=0o700)
    return {
        **env, **{key: str(path) for key, path in paths.items()},
        'MISE_TMP_DIR': env['TMPDIR'],
        'MISE_CEILING_PATHS': str(scratch),
        'MISE_OVERRIDE_CONFIG_FILENAMES': MANIFEST_NAME,
        'MISE_OVERRIDE_TOOL_VERSIONS_FILENAMES': '.oc-ci-disabled-tool-versions',
        'MISE_IDIOMATIC_VERSION_FILE_ENABLE_TOOLS': '',
        'MISE_GLOBAL_CONFIG_FILE': str(empty_config),
        'MISE_SYSTEM_CONFIG_FILE': str(empty_config),
        'MISE_NO_ENV': '1',
        'MISE_NO_HOOKS': '1',
        'MISE_AUTO_INSTALL': '0',
        'MISE_PARANOID': '1',
        'MISE_LOCKED': '1',
    }


def unique_json_object(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise CheckError('Duplicate key in effective mise config output')
    return value


def verify_effective_config(output, project_config, empty_config):
    configs = json.loads(output, object_pairs_hook=unique_json_object)
    expected = {str(project_config): ['node'], str(empty_config): []}
    if not isinstance(configs, list) or len(configs) != len(expected):
        raise CheckError('Unexpected effective mise config files')
    for config in configs:
        if (not isinstance(config, dict) or set(config) != {'path', 'tools', 'override'}
                or not isinstance(config['path'], str) or config['path'] not in expected
                or config['override'] is not False or config['tools'] != expected.pop(config['path'])):
            raise CheckError('Unexpected effective mise config entry')


# ---------------------------------------------------------------------------------------------
# Scratch directories and the persistent directory

def check_scratch_base(base, *, explicit=True):
    """A directory that may hold scratch: absolute, no symlink component (when named by the environment), owned
    by the user or root, private or sticky, and neither inside nor around the sandbox, nor inside the repository."""
    base = Path(base)
    if not base.is_absolute():
        raise CheckError(f'The scratch base must be an absolute path: {ascii(str(base))}')
    try:
        real = Path(os.path.realpath(base, strict=True))
        info = os.stat(real)
    except OSError as exc:
        raise CheckError(f'Cannot use {ascii(str(base))} for scratch: {exc.strerror}') from exc
    if explicit and real != Path(os.path.normpath(base)):
        raise CheckError(f'The scratch base goes through a symlink: {ascii(str(base))}')
    sandbox = Path(os.path.realpath(sandbox_dir()))
    if _inside(real, sandbox) or _inside(sandbox, real):
        raise CheckError(f'The scratch base must not be inside the sandbox directory: {ascii(str(base))}')
    if _inside(real, _REPO):
        raise CheckError(f'The scratch base must not be inside the repository: {ascii(str(base))}')
    shared = bool(stat.S_IMODE(info.st_mode) & 0o022)
    if not stat.S_ISDIR(info.st_mode):
        raise CheckError(f'The scratch base is not a directory: {ascii(str(base))}')
    if shared and not info.st_mode & stat.S_ISVTX:
        raise CheckError(f'The scratch base is group or world writable without the sticky bit: {ascii(str(base))}')
    if not shared and info.st_uid not in (0, os.getuid()):
        # A sticky shared directory such as /tmp may be owned by anyone (a user namespace maps root to nobody).
        raise CheckError(f'The scratch base is not owned by the user or root: {ascii(str(base))}')
    return real


def tmp_base():
    runner = os.environ.get('RUNNER_TEMP')
    base = Path(runner) if runner else Path('/tmp')
    check_scratch_base(base, explicit=bool(runner))
    return base


def scratch_identity(directory):
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.getuid():
        raise CheckError(f'Scratch directory has unsafe ownership or permissions: {ascii(str(directory))}')
    return info.st_dev, info.st_ino


def make_scratch(base=None):
    if base is None:
        base = tmp_base()
    else:
        check_scratch_base(base, explicit=True)
    directory = Path(tempfile.mkdtemp(prefix=SCRATCH_PREFIX, dir=base))
    scratch_identity(directory)
    (directory / SCRATCH_MARKER).touch(mode=0o600)
    return directory


def remove_scratch(directory, identity, supervisor):
    if not supervisor.drained:
        raise CheckError(f'Child exit could not be verified. Retained scratch {ascii(str(directory))}')
    if scratch_identity(directory) != identity or not shutil.rmtree.avoids_symlink_attacks:
        raise CheckError(f'Scratch identity could not be verified. Retained scratch {ascii(str(directory))}')
    shutil.rmtree(directory)


def base_environment(scratch):
    """An explicit allowlist: nothing is inherited, so MISE_*, NODE_*, npm_config_* and proxies cannot leak in."""
    env = {'PATH': SYSTEM_PATH, 'LC_ALL': 'C.UTF-8', 'PYTHONDONTWRITEBYTECODE': '1'}
    for key, name in (('HOME', 'home'), ('XDG_CONFIG_HOME', 'xdg-config'), ('XDG_DATA_HOME', 'xdg-data'),
                      ('XDG_CACHE_HOME', 'xdg-cache'), ('XDG_STATE_HOME', 'xdg-state'), ('TMPDIR', 'tmp')):
        directory = scratch / name
        directory.mkdir(mode=0o700)
        env[key] = str(directory)
    return env


def account_home():
    try:
        return Path(pwd.getpwuid(os.getuid()).pw_dir)
    except KeyError as exc:
        raise CheckError('The account has no password-database entry') from exc


def sandbox_dir():
    return account_home() / SANDBOX_NAME


def refuse_sandbox_paths(*paths):
    """Reject a path reached through either the account home or the caller's HOME sandbox."""
    sandboxes = [sandbox_dir()]
    if os.environ.get('HOME'):
        sandboxes.append(os.path.join(os.environ['HOME'], SANDBOX_NAME))
    roots = {candidate for sandbox in sandboxes for candidate in (os.path.abspath(sandbox), os.path.realpath(sandbox))}
    for path in paths:
        if path is None:
            continue
        candidates = (os.path.abspath(path), os.path.realpath(path))
        for root in roots:
            if any(candidate == root or candidate.startswith(root + '/') for candidate in candidates):
                raise CheckError('Refused: path resolves inside the sandbox directory', status=2)


def _owned_private(path, *, exact_mode=None):
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode):
        raise CheckError(f'Not a directory (or a symlink): {ascii(str(path))}')
    if info.st_uid != os.getuid():
        raise CheckError(f'Not owned by the current user: {ascii(str(path))}')
    mode = stat.S_IMODE(info.st_mode)
    if (exact_mode is not None and mode != exact_mode) or mode & 0o022:
        raise CheckError(f'Unsafe mode {mode:04o}: {ascii(str(path))}')
    return info


ANCESTOR_FLOOR = Path('/')


def _check_ancestors(path):
    """Every ancestor is owned by the user or root and is not group- or world-writable."""
    for ancestor in reversed(path.parents):
        if not _inside(ancestor, ANCESTOR_FLOOR):
            continue
        info = os.stat(ancestor)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.getuid()) or stat.S_IMODE(info.st_mode) & 0o022:
            raise CheckError(f'Unsafe ancestor directory: {ascii(str(ancestor))}')


def persistent_path():
    return account_home() / PERSISTENT_NAME


def _inside(path, parent):
    try:
        Path(path).relative_to(parent)
        return True
    except ValueError:
        return False


def persistent_dir(*, create=False):
    """The validated persistent directory (XDG_DATA_HOME is never consulted)."""
    home = account_home()
    path = home / PERSISTENT_NAME
    if create:
        parent = path.parent
        try:
            parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError as exc:
            raise CheckError(f'Cannot create {ascii(str(parent))}: {exc.strerror}') from exc
        if not path.is_symlink() and not path.exists():
            path.mkdir(mode=0o700)
    try:
        _check_ancestors(Path(os.path.realpath(home)) / PERSISTENT_NAME)
        below = path.relative_to(home).parent.parts
        walked = home
        for part in below:
            walked = walked / part
            _owned_private(walked)
        _owned_private(path, exact_mode=0o700)
        real = Path(os.path.realpath(path))
        if real != Path(os.path.realpath(home)) / PERSISTENT_NAME:
            raise CheckError(f'The persistent directory resolves elsewhere: {ascii(str(real))}')
        sandbox = Path(os.path.realpath(sandbox_dir()))
        if _inside(real, sandbox) or _inside(sandbox, real):
            raise CheckError('The persistent directory must not be inside the sandbox, and the sandbox must not be inside it')
        if _inside(real, _REPO):
            raise CheckError('The persistent directory must not be inside the repository or the app')
    except FileNotFoundError as exc:
        raise CheckError(f'No persistent dashboard directory; run: {PROVISION_COMMAND}') from exc
    except CheckError as exc:
        raise CheckError(f'{exc}. Run: {PROVISION_COMMAND} after removing the problem') from exc
    except OSError as exc:
        raise CheckError(f'Cannot validate the persistent directory: {exc.strerror}') from exc
    return path


def node_root(directory):
    return directory / 'installs' / 'node' / NODE_VERSION


def node_manifest_path(directory=None):
    return (directory or persistent_path()) / f'node-{NODE_VERSION}.manifest.json'


def _marker_text():
    return json.dumps({'schema': 1, 'tool': 'oc-sandbox-dashboard'}, sort_keys=True) + '\n'


def ensure_marker(directory):
    """Mark a persistent directory this tool made, so `clean --persistent` may remove it (never overwrites)."""
    target = Path(directory) / PERSISTENT_MARKER
    if not os.path.lexists(target):
        write_atomic(target, _marker_text().encode())


def _check_marker(directory):
    if config_bytes(directory / PERSISTENT_MARKER, 256) != _marker_text().encode():
        raise CheckError(f'The marker file is wrong in {ascii(str(directory))}')


def _open_walk(directory, components):
    """Open each component with O_NOFOLLOW|O_DIRECTORY from an already validated directory; return the last fd."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(directory, flags)
    try:
        for part in components:
            info = os.stat(part, dir_fd=fd, follow_symlinks=False)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o022):
                raise CheckError(f'Unsafe component {ascii(part)} below the persistent directory')
            child = os.open(part, flags, dir_fd=fd)
            again = os.fstat(child)
            if (again.st_dev, again.st_ino) != (info.st_dev, info.st_ino) or again.st_uid != os.getuid():
                os.close(child)
                raise CheckError(f'Component {ascii(part)} changed while the persistent directory was walked')
            os.close(fd)
            fd = child
    except OSError as exc:
        os.close(fd)
        raise CheckError(f'Cannot walk the persistent Node directory: {exc.strerror}') from exc
    except BaseException:
        os.close(fd)
        raise
    return fd


def _safe_link(path, target):
    if not target or target.startswith('/'):
        return False
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
    return not (resolved == '..' or resolved.startswith('../') or resolved.startswith('/'))


def _directory_entry(fd, name, path, info, mode):
    """(the entry, the open descriptor) of a directory opened without following links and compared with what was listed."""
    child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    again = os.fstat(child)
    if (again.st_dev, again.st_ino) != (info.st_dev, info.st_ino):
        os.close(child)
        raise CheckError(f'Directory was replaced while the root was read: {ascii(path)}')
    return {'path': path, 'type': 'dir', 'mode': mode}, child


def _link_entry(fd, name, path):
    target = os.fsdecode(os.readlink(name, dir_fd=fd))
    if not _safe_link(path, target):
        raise CheckError(f'Symlink leaves the root: {ascii(path)}')
    return {'path': path, 'type': 'symlink', 'target': target}


def _list_directory(fd, prefix, hash_files, pending):
    """[(path, entry)] of what `fd` holds; the directories found are appended to `pending` with their descriptors (opened, to be closed by the caller)."""
    found = []
    for name in os.listdir(fd):
        path = prefix + name
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        kind = stat.S_IFMT(info.st_mode)
        mode = stat.S_IMODE(info.st_mode)
        if kind == stat.S_IFDIR:
            entry, child = _directory_entry(fd, name, path, info, mode)
            found.append((path, entry))
            pending.append((child, path + '/', True))
        elif kind == stat.S_IFLNK:
            found.append((path, _link_entry(fd, name, path)))
        elif kind == stat.S_IFREG:
            found.append((path, _file_entry(fd, name, path, info, mode, hash_files)))
        else:
            raise CheckError(f'Device, FIFO or socket in the Node root: {ascii(path)}')
    return found


def walk_tree(root_fd, *, hash_files):
    """Entries of the tree below `root_fd` by lstat and O_NOFOLLOW: {path: entry}. No path is followed."""
    entries = {}
    pending = []          # the directories found and not listed yet, each opened here and closed here (the root is the caller's, so it is never in it)
    try:
        for path, entry in _list_directory(root_fd, '', hash_files, pending):
            entries[path] = entry
        while pending:
            fd, prefix, _owned = pending.pop()
            try:
                for path, entry in _list_directory(fd, prefix, hash_files, pending):
                    entries[path] = entry
            finally:
                os.close(fd)
    finally:
        for fd, _prefix, _owned in pending:
            os.close(fd)
    return entries


def _file_entry(dir_fd, name, path, info, mode, hash_files):
    if info.st_nlink != 1:
        raise CheckError(f'Hard-linked file in the Node root: {ascii(path)}')
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        again = os.fstat(fd)
        if not stat.S_ISREG(again.st_mode) or (again.st_dev, again.st_ino) != (info.st_dev, info.st_ino):
            raise CheckError(f'File changed while the root was read: {ascii(path)}')
        entry = {'path': path, 'type': 'file', 'size': again.st_size, 'mode': mode, 'mtime_ns': again.st_mtime_ns}
        if hash_files:
            digest = hashlib.sha256()
            total = 0
            while block := os.read(fd, 1024 * 1024):
                digest.update(block)
                total += len(block)
            if total != again.st_size:
                raise CheckError(f'File changed while it was hashed: {ascii(path)}')
            entry['sha256'] = digest.hexdigest()
        return entry
    finally:
        os.close(fd)


def build_manifest(root_fd):
    entries = walk_tree(root_fd, hash_files=True)
    links = sorted(path for path, entry in entries.items() if entry['type'] == 'symlink')
    if links != list(NODE_SYMLINKS):
        raise CheckError(f'The Node root must contain exactly the symlinks {list(NODE_SYMLINKS)}, found {links}')
    return {'schema': 1, 'node': NODE_VERSION, 'entries': [entries[path] for path in sorted(entries)]}


def _unique_pairs(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise CheckError('Duplicate key in the Node manifest')
    return value


def read_manifest(directory):
    data = config_bytes(node_manifest_path(directory), MANIFEST_LIMIT)
    try:
        manifest = json.loads(data.decode('utf-8'), object_pairs_hook=_unique_pairs)
    except ValueError as exc:                    # (UnicodeDecodeError and json.JSONDecodeError are ValueErrors)
        raise CheckError(f'The Node manifest is not valid JSON: {exc}') from exc
    if (not isinstance(manifest, dict) or set(manifest) != {'schema', 'node', 'entries'} or type(manifest['schema']) is not int or manifest['schema'] != 1
            or manifest['node'] != NODE_VERSION or not isinstance(manifest['entries'], list)):
        raise CheckError('The Node manifest has an unexpected shape')
    table = {}
    for entry in manifest['entries']:
        if not isinstance(entry, dict) or not isinstance(entry.get('path'), str) or entry['path'] in table:
            raise CheckError('The Node manifest has a malformed or duplicate entry')
        table[entry['path']] = entry
    return table


def compare_tree(expected, actual, *, hashed):
    problems = []
    for path in sorted(set(expected) | set(actual)):
        want, have = expected.get(path), actual.get(path)
        if want is None:
            problems.append(f'extra path {ascii(path)}')
        elif have is None:
            problems.append(f'missing path {ascii(path)}')
        else:
            keys = ['type', 'mode', 'size', 'target'] + (['sha256'] if hashed else ['mtime_ns'])
            for key in keys:
                if want.get(key) != have.get(key):
                    problems.append(f'{key} differs for {ascii(path)}')
                    break
    return problems


def node_dir(verify='full'):
    """The validated persistent Node root, walked with O_NOFOLLOW, its manifest checked per `verify`."""
    if verify not in ('full', 'quick', 'none'):
        raise ValueError(verify)
    directory = persistent_dir()
    try:
        check_not_provisioning(directory)            # first: its message names the recovery, which a missing marker's would not
        _check_marker(directory)
        fd = _open_walk(directory, ('installs', 'node', NODE_VERSION))
    except OSError as exc:
        raise CheckError(f'No provisioned Node: {exc.strerror}. Run: {PROVISION_COMMAND}') from exc
    try:
        if verify != 'none':
            expected = read_manifest(directory)
            problems = compare_tree(expected, walk_tree(fd, hash_files=verify == 'full'), hashed=verify == 'full')
            if problems:
                raise CheckError('The Node root does not match its manifest: ' + '; '.join(problems[:8]) +
                                 f'. Remove the install with: {RECOVER_COMMAND} and re-provision with: {PROVISION_COMMAND}')
    finally:
        os.close(fd)
    return node_root(directory)


# ---------------------------------------------------------------------------------------------
# the provisioning sentinel (RR2-P3-1)
#
# `<persistent>/.provisioning` names the process that is provisioning the Node root: its pid and its start time (a reused pid has another one).
# `node_dir`, and so the executor's `box.verify_node_root` for the persistent root, refuse a root whose sentinel names any other process, or
# this process when it is not provisioning right now. It is written before the install and removed last, after the probe, the `GITHUB_PATH`
# append, the output and the scratch removal have all succeeded, so a crash or a failure anywhere in between never leaves a root that verifies.
# The guard is not involved: `verify_node_root` already calls `node_dir('full')`.
#
# Recovery (RR3-P3-1): the marker is written first, when provisioning begins, so a directory with an unfinished root is always marked. A
# crash leaves the marker, the sentinel and a partly installed tree; `clean --node` (`clean_node`) removes the Node install, its manifest and
# the sentinel, never `images.json`, the session locks or the run directories, and refuses while the process named in the sentinel is alive.

ACTIVE_PROVISIONS = []                  # the persistent directories this process is provisioning right now (a list: no subscript store)


def process_identity():
    """(pid, start time in clock ticks) of this process, from /proc: a pid that was reused by another process has another start time."""
    try:
        with open('/proc/self/stat', 'rb') as stream:
            fields = stream.read(4096).rsplit(b')', 1)[1].split()
        return os.getpid(), int(fields[19])
    except (OSError, IndexError, ValueError) as exc:
        raise CheckError('Cannot read the identity of this process from /proc/self/stat') from exc


def _sentinel_text():
    pid, start = process_identity()
    return json.dumps({'schema': 1, 'pid': pid, 'start': start}, sort_keys=True) + '\n'


def begin_provisioning(directory):
    """Mark the directory and name this process in it, before anything else is written.

    The marker comes first: from here on the directory is this tool's, so `clean --persistent` works on it and a crash cannot leave a
    half-made Node root in an unmarked directory. The sentinel follows and stays until `end_provisioning`.
    """
    ensure_marker(directory)
    write_atomic(directory / PROVISIONING_SENTINEL, _sentinel_text().encode())
    ACTIVE_PROVISIONS.append(directory)


def end_provisioning(directory):
    os.unlink(directory / PROVISIONING_SENTINEL)


def check_not_provisioning(directory):
    """Refuse a persistent directory whose sentinel names another process, or this one outside its own provisioning."""
    path = directory / PROVISIONING_SENTINEL
    try:
        os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise CheckError(f'Cannot examine the provisioning sentinel: {exc.strerror}') from exc
    try:
        named = json.loads(config_bytes(path, 256).decode('utf-8'))
    except ValueError as exc:
        raise CheckError(f'The provisioning sentinel is not valid: {PROVISIONING_SENTINEL}') from exc
    if isinstance(named, dict) and named == json.loads(_sentinel_text()) and directory in ACTIVE_PROVISIONS:
        return                                   # this process, provisioning right now: the probe's own check of the root
    shown = named.get('pid') if isinstance(named, dict) else None
    raise CheckError(f'A provisioning run did not finish or is still running (pid {ascii(shown)}): the Node root is not trusted. '
                     f'Remove the unfinished install with: {RECOVER_COMMAND} (it refuses while that process is alive), '
                     f'then provision again with: {PROVISION_COMMAND}')


def sentinel_owner(path):
    """(pid, start) named by the sentinel at `path`; anything this tool does not write (a link, a directory, other JSON) is refused."""
    return _read_sentinel(path)


def _read_sentinel(path):
    try:
        named = json.loads(config_bytes(path, 256).decode('utf-8'))
    except ValueError as exc:
        raise CheckError(f'The provisioning sentinel is not valid: {ascii(str(path))}') from exc
    if (not isinstance(named, dict) or set(named) != {'schema', 'pid', 'start'} or any(type(value) is not int for value in named.values())
            or named['schema'] != 1 or named['pid'] < 1 or named['start'] < 0):
        raise CheckError(f'The provisioning sentinel does not name a process: {ascii(str(path))}. '
                         'Check that no provisioning run is active, then remove that one file by hand')
    return named['pid'], named['start']


def process_is_running(pid, start):
    """True if process `pid` exists and has this start time; False if there is no such process or the pid was reused (another start time).

    Anything else (a /proc that cannot be read or parsed) is an error: not knowing is never "gone".
    """
    try:
        with open(f'/proc/{pid}/stat', 'rb') as stream:
            fields = stream.read(4096).rsplit(b')', 1)[1].split()
        return int(fields[19]) == start
    except (FileNotFoundError, ProcessLookupError):
        return False
    except (OSError, IndexError, ValueError) as exc:
        raise CheckError(f'Cannot tell whether process {pid} is still running, so nothing was removed') from exc


# The provisioning lock (RR4-P3-1)
#
# A sentinel read once and unlinked later does not serialise anything: a provision that began between the read and the unlink lost its
# sentinel. The serialisation is a kernel lock, `flock(LOCK_EX)` on `<persistent>/.provisioning.lock`. `provision node --persistent` takes it
# (non-blocking) before it validates `--into` and keeps it until the sentinel is gone; `clean --node` and `clean --persistent` take it
# (non-blocking) before they change anything and keep it until they are done. Whoever cannot get it refuses and changes nothing, so a
# provision cannot begin in the directory that a recovery is working on, and a recovery cannot run during a provision, whatever the sentinel
# says. (A provision can begin in a *new* directory once `clean --persistent` has renamed the old one away: see below.) The kernel drops the lock
# when the process dies, so it is also a liveness test that a pid reuse cannot fool.
#
# The lock file is opened inside the persistent directory (relative to a directory descriptor) with O_NOFOLLOW, and must be a regular file
# of this user with no other link. Nobody unlinks it while the name can still be opened (RR5-P3-1): `clean --node` never touches it, and
# `clean --persistent` first renames the whole directory away, under the lock, to a unique sibling and removes that tree. A command that
# opens the persistent directory after the rename finds no directory (or a fresh one with a lock of its own, which shares nothing with
# the tree being removed); one that opened it before the rename is refused by the lock, or, if the lock file is already gone, by the check
# that `directory` still names the directory it opened. The descriptor is O_CLOEXEC, so no child that a provision starts holds it. The
# sentinel and `/proc` check stay as a second layer (a provision of an older version did not take the lock) and as the record that tells
# `node_dir` that a root is not trusted.

@contextmanager
def provisioning_lock(directory):
    """Hold the exclusive lock of the persistent `directory` for the `with` block, or refuse at once (never wait) when someone else has it.

    Yields the (st_dev, st_ino) of the directory the lock belongs to. The lock is only taken when it is still the directory's lock afterwards:
    that `directory` still names the directory that was opened, and that the lock file is still linked in it. Without that, an opener that
    resolved the directory just before a `clean --persistent` renamed it away would create a lock in the tree being removed and get it.
    """
    try:
        parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise CheckError(f'Cannot open the persistent directory: {exc.strerror}') from exc
    try:
        try:
            fd = os.open(PROVISIONING_LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
        except OSError as exc:
            raise CheckError(f'Cannot open the provisioning lock {PROVISIONING_LOCK}: {exc.strerror}. Remove that one file by hand if it is a link or a directory') from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) & 0o022:
                raise CheckError(f'The provisioning lock {PROVISIONING_LOCK} is not a plain file of yours: remove that one file by hand')
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise CheckError(f'A provision or a `clean` of this directory is running (it holds the provisioning lock{_holder_note(directory)}): '
                                 'nothing was changed. Wait for it to end, or end it, and run this again') from exc
            here = os.fstat(parent)
            try:
                named = os.lstat(directory)
                linked = os.stat(PROVISIONING_LOCK, dir_fd=parent, follow_symlinks=False)
            except OSError as exc:
                raise CheckError(f'The persistent directory changed while its lock was taken ({exc.strerror}): this command did nothing else. Run this again') from exc
            if (named.st_dev, named.st_ino) != (here.st_dev, here.st_ino) or (linked.st_dev, linked.st_ino) != (info.st_dev, info.st_ino) \
                    or os.fstat(fd).st_nlink != 1:
                raise CheckError('The persistent directory or its lock was replaced or removed while the lock was taken: this command did nothing else. Run this again')
            yield here.st_dev, here.st_ino
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def _holder_note(directory):
    """", `.provisioning` names pid N" when the sentinel can be read (the holder may also be a `clean`, which has none), else nothing."""
    try:
        return f', {PROVISIONING_SENTINEL} names pid {_read_sentinel(directory / PROVISIONING_SENTINEL)[0]}'
    except (CheckError, OSError):
        return ''


def node_identity(root):
    """(st_dev, st_ino) of the Node root by lstat: box.py compares it right before `podman run` (walk-then-mount window)."""
    info = os.lstat(root)
    if not stat.S_ISDIR(info.st_mode):
        raise CheckError(f'The Node root is not a directory: {ascii(str(root))}')
    return info.st_dev, info.st_ino


def write_atomic(path, data):
    temporary = path.with_name(f'.{path.name}.tmp-{os.getpid()}')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


# ---------------------------------------------------------------------------------------------
# provision, lock, relock-check

def empty_directory_or_absent(path):
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or os.listdir(path):
        raise CheckError(f'--into must be absent or an empty directory owned by the user: {ascii(str(path))}')
    if stat.S_IMODE(info.st_mode) != 0o700:
        raise CheckError(f'--into must be mode 0700 when it exists: {ascii(str(path))}')


def _check_into_ancestors(into, top, installs, persistent):
    sandbox = Path(os.path.realpath(sandbox_dir()))
    for candidate in (into, top):
        resolved = Path(os.path.realpath(candidate))
        if _inside(resolved, sandbox) or _inside(sandbox, resolved):
            raise CheckError('--into must not be under the sandbox directory')
    for ancestor in (top, installs, into.parent):
        if ancestor.is_symlink():
            raise CheckError(f'--into must not go through a symlink: {ascii(str(ancestor))}')
    for ancestor in (top, installs, into.parent):
        if os.path.lexists(ancestor):
            _owned_private(ancestor, exact_mode=0o700 if ancestor == top and persistent else None)


def check_into(into, persistent):
    """Validate --into; returns the mise installs directory (the part before node/<version>)."""
    into = Path(into)
    if not into.is_absolute() or into.parts[-3:] != ('installs', 'node', NODE_VERSION) or '..' in into.parts:
        raise CheckError(f'--into must be an absolute path ending in installs/node/{NODE_VERSION}')
    installs = into.parents[1]
    top = installs.parent
    _check_into_ancestors(into, top, installs, persistent)
    for ancestor in (into, *into.parents):
        if os.path.lexists(ancestor / SCRATCH_MARKER):
            raise CheckError(f'--into must not be inside a scratch directory, which `clean` and the end of a command remove: {ascii(str(ancestor))}')
    empty_directory_or_absent(into)
    return installs


def check_bin_paths(output, installs):
    paths = [line for line in output.splitlines() if line]
    if not paths:
        raise CheckError('Mise reported no bin path for node')
    resolved = []
    root = installs.resolve(strict=True)
    for text in paths:
        path = Path(text)
        if (not path.is_absolute() or not path.is_relative_to(installs)
                or not path.resolve(strict=True).is_relative_to(root) or not path.is_dir()):
            raise CheckError(f'Mise selected a bin directory outside {ascii(str(installs))}: {ascii(text)}')
        resolved.append(path)
    return resolved


def probe_versions(bins, supervisor, scratch, env):
    # the executor runs node and npm only from a Node root it verified itself (the strict manifest of this module's walk, and for the persistent
    # root node_dir('full')): nothing about a path called `node` under an `installs` directory is a reason to run it
    from tools.dashboard import box
    try:
        box.verify_node_root(bins[0].parent)
    except box.BoxError as exc:
        raise CheckError(f'The Node root could not be verified before it was run: {exc}') from exc
    probe_env = {**env, 'PATH': ':'.join([*(str(path) for path in bins), SYSTEM_PATH])}
    for tool, want in (('node', f'v{NODE_VERSION}'), ('npm', NPM_VERSION)):
        executable = bins[0] / tool
        try:
            output = run((str(executable), '--version'), probe_env, 30, supervisor, scratch=scratch, print_output=False)
        except CheckError as exc:
            raise CheckError(f'{tool} --version failed (Node 26 needs libatomic.so.1 on the host): {exc}') from exc
        if output.strip() != want:
            raise CheckError(f'{tool} --version expected {want}, observed {ascii(output.strip())}')


def provision_node(supervisor, *, into=None, persistent=False, github_path=False, root=None):
    root = Path(root) if root is not None else _REPO
    require_platform()
    files = validated_inputs(root)
    github_target = None
    if github_path:
        github_target = os.environ.get('GITHUB_PATH')
        runner = os.environ.get('RUNNER_TEMP')
        if not github_target or not runner or not Path(os.path.realpath(github_target)).is_relative_to(
                os.path.realpath(runner)):
            raise CheckError('--github-path requires $GITHUB_PATH to be a file under $RUNNER_TEMP')
        if into is None and not persistent:
            raise CheckError(INTO_REQUIRED)
    if into is not None and not persistent and Path(into) == node_root(persistent_path()):
        persistent = True                       # the persistent root is provisioned only the persistent way: marker, manifest, executor check
    if not persistent:
        installs = check_into(into, False) if into else None
        install_node(supervisor, files, installs, directory=None, github_target=github_target)
        return
    directory = persistent_dir(create=True)
    into = node_root(directory)
    # The lock is taken before `--into` is looked at and kept until the sentinel is gone, so a `clean --node` can neither start during this
    # provision nor remove the sentinel it writes (RR4-P3-1). It refuses at once when someone else has it.
    with provisioning_lock(directory):
        installs = check_into(into, True)
        # The sentinel names this process and is taken away only when everything, the probe and the scratch removal included, has succeeded: a
        # SIGKILL, an out-of-memory kill or any failure anywhere after it leaves a root that `node_dir` (and so the executor) refuses.
        begin_provisioning(directory)
        try:
            install_node(supervisor, files, installs, directory=directory, github_target=github_target)
        finally:
            ACTIVE_PROVISIONS.pop()
        end_provisioning(directory)


def _remove_after_failure(exc, scratch, identity, supervisor):
    """The scratch directory goes with a failed command. A failure of the removal becomes a note on the error that is raised; an interrupt is not swallowed."""
    try:
        remove_scratch(scratch, identity, supervisor)
    except Exception as cleanup:
        exc.add_note(str(cleanup))


def _prepare_installs(installs, default):
    """The mise installs directory: the one asked for (made private), or `default`, the scratch directory's own."""
    if installs is None:
        return Path(default)
    installs.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    installs.mkdir(mode=0o700, exist_ok=True)
    return installs


def _probe_installed_node(bins, supervisor, scratch, env, directory, persistent, github_target):
    # For the persistent root the executor's `box.verify_node_root` (called by probe_versions) holds the root to the marker and the manifest
    # on disk, so they are written first and taken away again if anything after them fails: no record may outlive a provision that failed.
    written = write_persistent_records(directory) if persistent else []
    try:
        probe_versions(bins, supervisor, scratch, base_environment_for_probe(env))
        if github_target:
            with open(github_target, 'a', encoding='utf-8') as target:
                target.write(f'{bins[0]}\n')
    except BaseException:
        remove_persistent_records(written)
        raise


def _announce_node(kept, bins):
    if kept:
        print(f'Pinned Node v{NODE_VERSION}, npm {NPM_VERSION} at {bins[0].parent}', flush=True)
    else:
        print(f'Verified Node v{NODE_VERSION}, npm {NPM_VERSION} in a scratch directory that was removed with this command; '
              'pass --into DIR to keep the install', flush=True)


def install_node(supervisor, files, installs, *, directory, github_target):
    persistent = directory is not None
    kept = installs is not None                 # without --into the install lives in the scratch directory and goes with it
    scratch = make_scratch()
    identity = scratch_identity(scratch)
    try:
        env = dict(base_environment(scratch))
        mise = bootstrap_mise(scratch, env, supervisor)
        project = scratch / 'project'
        project.mkdir(mode=0o700)
        for name, content in files.items():
            (project / name).write_bytes(content)
        manifest_file = project / MANIFEST_NAME
        empty_config = scratch / 'empty.toml'
        empty_config.touch()
        env = dict(mise_environment(scratch, env, empty_config))
        env['MISE_NODE_DEFAULT_PACKAGES_FILE'] = str(empty_config)
        asked = installs is not None
        installs = _prepare_installs(installs, env['MISE_INSTALLS_DIR'] if not asked else None)
        if asked:
            env['MISE_INSTALLS_DIR'] = str(installs)

        def call(*args, timeout=30, print_output=True):
            command = (str(mise), '--cd', str(project), *args)
            return run(command, env, timeout, supervisor, scratch=scratch, print_output=print_output)

        def check_copies():
            for name, content in files.items():
                if config_bytes(project / name) != content:
                    raise CheckError(f'Private mise input changed: {name}')
            if config_bytes(empty_config):
                raise CheckError('Private empty mise config changed')

        def check_config():
            check_copies()
            output = call('config', 'ls', '--json', print_output=False)
            check_copies()
            verify_effective_config(output, manifest_file, empty_config)

        call('trust', str(manifest_file))
        check_config()
        call('install', '--locked', 'node', timeout=240)
        check_config()
        bins = check_bin_paths(call('bin-paths', 'node', print_output=False), installs)
        check_config()
        _probe_installed_node(bins, supervisor, scratch, env, directory, persistent, github_target)
        _announce_node(kept, bins)
    except BaseException as exc:
        _remove_after_failure(exc, scratch, identity, supervisor)
        raise
    else:
        remove_scratch(scratch, identity, supervisor)


def base_environment_for_probe(env):
    keep = ('HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME', 'XDG_STATE_HOME', 'TMPDIR', 'LC_ALL')
    return {key: env[key] for key in keep}


def write_persistent_records(directory):
    """Write the manifest and the marker of the persistent Node root; returns the paths a failure must take away again
    (the manifest always, the marker only when this call made it)."""
    fd = _open_walk(directory, ('installs', 'node', NODE_VERSION))
    try:
        manifest = build_manifest(fd)
    finally:
        os.close(fd)
    marker = directory / PERSISTENT_MARKER
    written = [node_manifest_path(directory)] + ([] if os.path.lexists(marker) else [marker])
    try:
        write_atomic(node_manifest_path(directory), (json.dumps(manifest, sort_keys=True, separators=(',', ':')) + '\n').encode())
        write_atomic(marker, _marker_text().encode())
    except BaseException:
        remove_persistent_records(written)
        raise
    return written


def remove_persistent_records(paths):
    for path in paths:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass


def lock_scratch(supervisor, root):
    """Run the pinned mise with MISE_LOCKED=0 for this call only; return (lock bytes, scratch cleanup)."""
    files = validated_manifest_only(root)
    scratch = make_scratch()
    identity = scratch_identity(scratch)
    try:
        env = base_environment(scratch)
        mise = bootstrap_mise(scratch, env, supervisor)
        project = scratch / 'project'
        project.mkdir(mode=0o700)
        (project / MANIFEST_NAME).write_bytes(files[MANIFEST_NAME])
        empty_config = scratch / 'empty.toml'
        empty_config.touch()
        env = mise_environment(scratch, env, empty_config)
        locked_off = {**env, 'MISE_LOCKED': '0'}

        def call(environment, *args, timeout=120):
            command = (str(mise), '--cd', str(project), *args)
            return run(command, environment, timeout, supervisor, scratch=scratch)

        call(env, 'trust', str(project / MANIFEST_NAME))
        call(locked_off, 'lock')
        generated = config_bytes(project / LOCK_NAME)
        if config_bytes(project / MANIFEST_NAME) != files[MANIFEST_NAME]:
            raise CheckError('Private mise manifest changed during lock')
    except BaseException as exc:
        _remove_after_failure(exc, scratch, identity, supervisor)
        raise
    remove_scratch(scratch, identity, supervisor)
    return generated


def validated_manifest_only(root):
    path = Path(root) / 'tools' / 'dashboard' / MANIFEST_NAME
    data = config_bytes(path)
    try:
        manifest = tomllib.loads(data.decode('utf-8'))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise CheckError(f'Invalid dashboard {MANIFEST_NAME}: {exc}') from exc
    if not exact_equal(manifest, EXPECTED_MANIFEST) or any(marker in data.decode() for marker in TEMPLATE_MARKERS):
        raise CheckError(f'Invalid dashboard {MANIFEST_NAME}: it must equal EXPECTED_MANIFEST in toolchain.py')
    return {MANIFEST_NAME: data}


def lock_command(supervisor, root=None):
    root = Path(root) if root is not None else _REPO
    require_platform()
    generated = lock_scratch(supervisor, root)
    try:
        lock = tomllib.loads(generated.decode('utf-8'))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise CheckError(f'mise wrote an unreadable lock: {exc}') from exc
    if not exact_equal(lock, EXPECTED_LOCK):
        raise CheckError('The generated lock does not equal EXPECTED_LOCK; nothing was written. '
                         'Review the difference, then change the constants and the pin together.')
    write_atomic(root / 'tools' / 'dashboard' / LOCK_NAME, generated)
    print(f'Wrote tools/dashboard/{LOCK_NAME} ({len(generated)} bytes)', flush=True)


SHASUMS_NAME = 'SHASUMS256.txt'
GNUPG_STATUS = '[GNUPG:]'
GNUPG_BAD_STATUSES = ('BADSIG', 'ERRSIG', 'EXPKEYSIG', 'REVKEYSIG')


def parse_signature_status(status_text, signer):
    """Require exactly one VALIDSIG by `signer` (as the signing key or its primary key) and no BADSIG."""
    valid = []
    for line in status_text.splitlines():
        fields = line.split()
        if fields[:1] == [GNUPG_STATUS] and fields[1:2] and fields[1] in GNUPG_BAD_STATUSES:
            raise CheckError(f'gpg reported {fields[1]}')
        if fields[:2] == [GNUPG_STATUS, 'VALIDSIG']:
            valid.append(fields)
    if len(valid) != 1:
        raise CheckError(f'Expected exactly one valid signature, found {len(valid)}')
    fields = valid[0]
    if signer not in (fields[2], fields[-1]):
        raise CheckError(f'The SHASUMS256.txt signer is not {signer}')


def shasums_line(text, archive_name, expected):
    lines = [line.split() for line in text.splitlines() if line.endswith(f'  {archive_name}')]
    if len(lines) != 1 or lines[0][0] != expected:
        raise CheckError(f'SHASUMS256.txt does not list {archive_name} with {expected}')


def locked_checksum(lock_bytes):
    """The Node archive checksum written in a committed lock, which must be EXPECTED_LOCK exactly."""
    try:
        lock = tomllib.loads(lock_bytes.decode('utf-8'))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise CheckError(f'The committed {LOCK_NAME} is not readable: {exc}') from exc
    if not exact_equal(lock, EXPECTED_LOCK):
        raise CheckError(f'The committed {LOCK_NAME} is not EXPECTED_LOCK; refusing to compare it with a signature')
    value = lock['tools']['node'][0][f'platforms.{PLATFORM}']['checksum']
    return value.removeprefix('sha256:')


def resolve_keyring(keyring):
    """The keyring as an absolute path of a regular file: the executor judges gpg's argv with absolute paths only, and a relative
    name means the caller's directory, which the command does not run in."""
    refuse_sandbox_paths(keyring)
    try:
        path = os.path.realpath(keyring, strict=True)
        if not stat.S_ISREG(os.stat(path).st_mode):
            raise CheckError(f'The keyring is not a regular file: {ascii(str(keyring))}', status=2)
    except OSError as exc:
        raise CheckError(f'Cannot use the keyring {ascii(str(keyring))}: {exc.strerror}', status=2) from exc
    return path


def relock_check(supervisor, root=None, keyring=None):
    root = Path(root) if root is not None else _REPO
    require_platform()
    if keyring is not None:
        keyring = resolve_keyring(keyring)
    generated = lock_scratch(supervisor, root)
    committed = config_bytes(root / 'tools' / 'dashboard' / LOCK_NAME)
    if generated != committed:
        raise CheckError('A fresh mise lock differs from the committed mise.lock (byte compare)')
    checksum = locked_checksum(committed)
    print('Fresh lock equals the committed lock', flush=True)
    gpg = shutil.which('gpg', path=SYSTEM_PATH)
    if keyring is None or gpg is None:
        raise CheckError('The signer check needs gpg and --keyring PATH (the nodejs/release-keys pubring.kbx); '
                         'the byte compare passed', status=2)
    scratch = make_scratch()
    identity = scratch_identity(scratch)
    try:
        env = base_environment(scratch)
        home = scratch / 'gnupg'
        home.mkdir(mode=0o700)
        base = f'https://nodejs.org/dist/v{NODE_VERSION}'
        for name in (SHASUMS_NAME, SHASUMS_NAME + '.sig'):
            bounded_download(f'{base}/{name}', scratch / name, 1024 * 1024, supervisor, env, scratch)
        command = (gpg, '--batch', '--no-default-keyring', '--keyring', str(keyring), '--homedir', str(home),
                   '--status-fd', '1', '--verify', str(scratch / (SHASUMS_NAME + '.sig')), str(scratch / SHASUMS_NAME))
        status = run(command, env, 60, supervisor, scratch=scratch, print_output=False)
        parse_signature_status(status, NODE_SIGNER)
        shasums_line((scratch / SHASUMS_NAME).read_text(), f'node-v{NODE_VERSION}-linux-x64.tar.gz', checksum)
        print(f'SHASUMS256.txt signed by {NODE_SIGNER}; its line for the archive equals the checksum in the lock', flush=True)
    except BaseException as exc:
        _remove_after_failure(exc, scratch, identity, supervisor)
        raise
    remove_scratch(scratch, identity, supervisor)


# ---------------------------------------------------------------------------------------------
# clean

def clean_scratch(base=None):
    """Remove only directories this tool created: dashboard-* owned by the user, 0700, carrying the scratch marker."""
    removed = []
    base = Path(base) if base else tmp_base()
    for path in sorted(base.glob(f'{SCRATCH_PREFIX}*')):
        try:
            scratch_identity(path)
            if not (path / SCRATCH_MARKER).is_file() or (path / SCRATCH_MARKER).is_symlink():
                continue
        except (CheckError, OSError):
            continue
        shutil.rmtree(path)
        removed.append(path)
    return removed


def clean_persistent():
    """Remove the whole persistent directory (renamed away first, then removed); refuses while a provision or a `clean --node` holds the provisioning lock."""
    directory = persistent_dir()
    _check_marker(directory)
    with provisioning_lock(directory) as identity:
        remove_locked_directory(directory, identity)
    return directory


REMOVAL_ATTEMPTS = 4          # one removal, and up to three more when a refused late opener has made a lock file in the tree meanwhile


def remove_locked_directory(directory, identity):
    """Under the lock: rename the persistent `directory` atomically to a unique sibling, then remove that tree (RR5-P3-1).

    `shutil.rmtree` unlinks the lock file before it reaches the rest, and a lock file that is unlinked while it is held lets the next opener
    create a new one and "hold" it. The rename makes the name free at one instant, before anything is removed: a command that begins now
    sees no directory, or a new one that is not part of the tree being removed. Everything is relative to a descriptor of the parent
    directory (O_NOFOLLOW), the sibling is created by `mkdir` first, which refuses a name that exists, and the directory is renamed only if the
    name still has the identity of the directory that was locked.
    """
    if not shutil.rmtree.avoids_symlink_attacks:
        raise CheckError('This platform cannot remove a tree safely, so nothing was removed')
    try:
        up = os.open(directory.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise CheckError(f'Cannot open the directory that holds the persistent directory: {exc.strerror}') from exc
    try:
        sibling = f'{directory.name}.removing-{os.getpid()}-{identity[1]}'
        try:
            named = os.stat(directory.name, dir_fd=up, follow_symlinks=False)
            if (named.st_dev, named.st_ino) != tuple(identity):
                raise CheckError('The persistent directory is not the one that was locked: nothing was removed')
            os.mkdir(sibling, 0o700, dir_fd=up)                         # refuses a name that exists; the rename then replaces this empty directory
        except OSError as exc:
            raise CheckError(f'Cannot prepare the removal of the persistent directory ({sibling}): {exc.strerror}') from exc
        try:
            os.replace(directory.name, sibling, src_dir_fd=up, dst_dir_fd=up)
        except OSError as exc:
            try:
                os.rmdir(sibling, dir_fd=up)                           # the empty directory made above: `rmdir` cannot remove anything that is in it
            except OSError as again:
                raise CheckError(f'Cannot rename the persistent directory away: {exc.strerror}. Nothing was removed, and the directory '
                                 f'{ascii(str(directory.parent / sibling))} made for the rename could not be removed either ({again.strerror}): remove it by hand') from exc
            raise CheckError(f'Cannot rename the persistent directory away: {exc.strerror}. Nothing was removed') from exc
        try:
            moved = os.stat(sibling, dir_fd=up, follow_symlinks=False)
        except OSError as exc:
            raise CheckError(f'Cannot check what was renamed to {ascii(str(directory.parent / sibling))}: {exc.strerror}. Nothing was removed') from exc
        if (moved.st_dev, moved.st_ino) != tuple(identity):                # the name was swapped for another directory after the check above
            raise CheckError(f'{ascii(str(directory.parent / sibling))} is not the directory that was locked (another one was at the name when it was '
                             'renamed): nothing was removed. Look at it and remove it by hand if it is yours')
        attempt = 0
        while True:
            try:
                shutil.rmtree(sibling, dir_fd=up)
                break
            except OSError as exc:
                # A late opener (refused by `provisioning_lock`) may have made a new lock file in this tree after rmtree listed it, so the final
                # `rmdir` fails with "Directory not empty". Remove the same tree again, through the same descriptor, a bounded number of times.
                attempt += 1
                if attempt >= REMOVAL_ATTEMPTS:
                    raise CheckError(f'The persistent directory was renamed to {ascii(str(directory.parent / sibling))} and could not be removed '
                                     f'completely: {exc.strerror}. Remove that directory by hand') from exc
    finally:
        os.close(up)


def clean_node():
    """Recovery after a provision that did not finish: remove the Node install, its manifest and the sentinel, and nothing else.

    `images.json`, the session locks, the run directories and the marker stay. Refuses while the process named in the sentinel is alive
    (same pid and start time; a sentinel that cannot be read, or an unreadable /proc, is "alive": not knowing never removes anything),
    and while this process is itself provisioning. The sentinel goes last, so an interrupted recovery leaves the root refused.
    Returns the paths removed (empty when there was nothing). A run on another host or in another pid namespace cannot see the process,
    so run it where the provision ran.
    """
    directory = persistent_dir()
    if directory in ACTIVE_PROVISIONS:
        raise CheckError('This process is provisioning that directory right now')
    if os.path.lexists(directory / PERSISTENT_MARKER):
        _check_marker(directory)                         # a marker that is there must be exactly this tool's
    # The lock is held from before the sentinel is read until the last removal: a provision cannot begin in between (it would refuse), and one
    # that began earlier holds the lock and makes this refuse, whatever its sentinel says (RR4-P3-1).
    with provisioning_lock(directory):
        return _clean_node_locked(directory)


def _clean_node_locked(directory):
    sentinel = directory / PROVISIONING_SENTINEL
    if os.path.lexists(sentinel):
        owner = sentinel_owner(sentinel)
        # `process_identity()` raises when /proc cannot be read, so a /proc that is not there is never taken for "no such process"
        if owner == process_identity() or process_is_running(*owner):
            raise CheckError(f'Process {owner[0]} is still provisioning (or is this process): nothing was removed. '
                             'Wait for it to end, or end it, and run this again')
    removed = []
    root = node_root(directory)
    if os.path.lexists(root):
        fd = _open_walk(directory, ('installs', 'node'))
        try:
            info = os.stat(NODE_VERSION, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISDIR(info.st_mode):
                os.unlink(NODE_VERSION, dir_fd=fd)       # a link or a file at the Node root's name: the name goes, nothing is followed
            elif info.st_uid != os.getuid() or not shutil.rmtree.avoids_symlink_attacks:
                raise CheckError(f'Not removing {ascii(str(root))}: it is not owned by you, or this platform cannot remove a tree safely')
            else:
                shutil.rmtree(NODE_VERSION, dir_fd=fd)
        finally:
            os.close(fd)
        removed.append(root)
    for path in (node_manifest_path(directory), sentinel):
        if os.path.lexists(path):
            os.unlink(path)
            removed.append(path)
    return removed


# ---------------------------------------------------------------------------------------------
# Command line

OK_REMOVED = 'OK removed'


def safe_text(text):
    """Printable ASCII only, so no hostile string can start a line of its own or inject a workflow command."""
    return ''.join(ch if ' ' <= ch <= '~' else ascii(ch)[1:-1] for ch in str(text))


def emit(prefix, message):
    print(f'{prefix} {safe_text(message)}', flush=True)


def notes_of(exc):
    """The notes added with add_note(), read without getattr or __dict__, which read_constant refuses."""
    try:
        return tuple(exc.__notes__)
    except AttributeError:
        return ()


def refusal_status(exc):
    """The command line's answer to a refusal of the executor (box.BoxError, which `run` lets through unchanged): one FAIL line, status 1."""
    emit('FAIL', f'The executor refused to start a command: {exc}')
    return 1


def run_supervised(phase):
    from tools.dashboard import box
    sup = None
    try:
        with sv.supervise() as sup:
            phase(sup)
            sup.check_interrupted()
        sup.check_interrupted()
    except CheckError as exc:
        emit('FAIL', exc)
        for note in notes_of(exc):
            emit('NOTE', note)
        return 128 + sup.pending if sup and sup.pending else exc.status
    except box.BoxError as exc:
        return refusal_status(exc)
    except OSError as exc:
        emit('ERROR', exc.strerror or exc)
        return 2
    return 0


def run_plain(action):
    from tools.dashboard import box
    try:
        action()
    except CheckError as exc:
        emit('FAIL', exc)
        return exc.status
    except box.BoxError as exc:
        return refusal_status(exc)
    except OSError as exc:
        emit('ERROR', exc.strerror or exc)
        return 2
    return 0


def _build_parser():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--repo-root', type=Path, default=_REPO, help=argparse.SUPPRESS)
    commands = parser.add_subparsers(dest='command', required=True)
    check = commands.add_parser('validate')
    check.add_argument('--ci-pin-notice', action='store_true',
                       help='report a tools/ci mise pin difference as a notice instead of a failure')
    commands.add_parser('ci-notices')
    provision = commands.add_parser('provision')
    provision.add_argument('what', choices=['node'])
    provision.add_argument('--github-path', action='store_true')
    target = provision.add_mutually_exclusive_group()
    target.add_argument('--into', type=Path)
    target.add_argument('--persistent', action='store_true')
    commands.add_parser('lock')
    relock = commands.add_parser('relock-check')
    relock.add_argument('--keyring', type=Path)
    clean = commands.add_parser('clean')
    scope = clean.add_mutually_exclusive_group()
    scope.add_argument('--persistent', action='store_true', help='remove the whole persistent directory')
    scope.add_argument('--node', action='store_true',
                      help='recover from a provision that did not finish: remove only the Node install, its manifest and the sentinel')
    verify = commands.add_parser('verify-node')
    verify.add_argument('--quick', action='store_true')
    return parser


def _clean_node_action():
    removed = clean_node()
    for path in removed:
        emit(OK_REMOVED, path)
    if not removed:
        emit('OK', 'nothing to remove: no Node install, manifest or provisioning sentinel')
    print(f'Provision again with: {PROVISION_COMMAND}', flush=True)


def _clean_persistent_action():
    emit(OK_REMOVED, clean_persistent())
    print('Stop any dashboard session first: podman ps --filter label=oc-dashboard-mcp', flush=True)
    print('The dashboard images stay in Podman storage until: podman rmi <id from images.json>', flush=True)


def _clean_scratch_action():
    for path in clean_scratch():
        emit(OK_REMOVED, path)


def _clean_action(args):
    if args.node:
        return _clean_node_action
    if args.persistent:
        return _clean_persistent_action
    return _clean_scratch_action


def _validate_action(root, ci_pin_notice):
    for notice in validate(root, ci_pin_notice=ci_pin_notice):
        emit('NOTICE', notice)
    print('OK toolchain validate', flush=True)


def _ci_notices_action(root):
    for notice in ci_notices(root):
        emit('NOTICE', notice)


def main(argv=None):
    args = _build_parser().parse_args(argv)
    root = args.repo_root

    try:
        into = args.into if args.command == 'provision' else None
        keyring = args.keyring if args.command == 'relock-check' else None
        refuse_sandbox_paths(__file__, os.getcwd(), root, into, keyring)
    except CheckError as exc:
        emit('FAIL', exc)
        return exc.status

    if args.command == 'validate':
        return run_plain(lambda: _validate_action(root, args.ci_pin_notice))
    if args.command == 'ci-notices':
        return run_plain(lambda: _ci_notices_action(root))
    if args.command == 'verify-node':
        return run_plain(lambda: emit('OK', node_dir('quick' if args.quick else 'full')))
    if args.command == 'clean':
        return run_plain(_clean_action(args))
    if args.command == 'provision':
        return run_supervised(lambda sup: provision_node(
            sup, into=args.into, persistent=args.persistent, github_path=args.github_path, root=root))
    if args.command == 'lock':
        return run_supervised(lambda sup: lock_command(sup, root))
    return run_supervised(lambda sup: relock_check(sup, root, args.keyring))


if __name__ == '__main__':
    sys.exit(main())
