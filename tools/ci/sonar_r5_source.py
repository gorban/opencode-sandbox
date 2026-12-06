"""R5's one materialized tree, bounded source custody and scope preflight."""

from collections.abc import Mapping
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import stat
import time
from types import MappingProxyType

from core_coverage import open_directory
from sonar_checkout import FILE_COUNT_LIMIT, FILE_LIMIT, PATH_PART
from sonar_exec import PublishError


MAX_PARTS = 16
SCOPE_NS = 120_000_000_000
LEAF_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
READ_CHUNK = 64 * 1024
TOPS = ('apps', 'docs')
OWNERS = frozenset((
    'oc_claude/native_namespace.c',
    'docs/prds/spikes/e1/clients/go_tls.go',
    *('apps/dashboard/src/lib/fixtures/generate/' + name + '.mjs' for name in (
        'commands', 'common', 'crew-parts', 'crew-views', 'crew', 'design', 'events', 'gaps',
        'host', 'hostile', 'lib', 'main', 'mergemap', 'meta', 'mini', 'negative', 'policy',
    )),
))

SOURCE_RULES = (
    'tests/**',
    'tools/dashboard/tests/**',
    'apps/dashboard/package-lock.json',
    'apps/dashboard/.claude/**',
    'apps/dashboard/svelte-docs/**',
    'apps/dashboard/src/lib/contract/generated/**',
)
COVERAGE_RULES = (
    '.github/**',
    'apps/*',
    'apps/dashboard/*',
    'apps/dashboard/src/*',
    'apps/dashboard/src/lib/*',
    'apps/dashboard/src/lib/fixtures/*',
    'apps/dashboard/src/lib/contract/**',
    'apps/dashboard/src/lib/fixtures/commands/**',
    'apps/dashboard/src/lib/fixtures/conformance/**',
    'apps/dashboard/src/lib/fixtures/crew/**',
    'apps/dashboard/src/lib/fixtures/design/**',
    'apps/dashboard/src/lib/fixtures/events/**',
    'apps/dashboard/src/lib/fixtures/host/**',
    'apps/dashboard/src/lib/fixtures/hostile/**',
    'apps/dashboard/src/lib/fixtures/mini/**',
    'apps/dashboard/src/lib/fixtures/negative/**',
    'apps/dashboard/src/lib/fixtures/session/**',
    'docs/*',
    'docs/prds/*',
    'docs/prds/spikes/*',
    'docs/prds/spikes/e1/*',
    'docs/prds/spikes/d/**',
    'docs/prds/spikes/d1/**',
    'docs/prds/spikes/f/**',
    'docs/prds/spikes/g1/**',
    'docs/prds/spikes/i4/**',
    'docs/prds/spikes/i4c/**',
    'docs/prds/spikes/i4f/**',
    'docs/prds/spikes/k1/**',
    'docs/prds/spikes/l/**',
    'docs/prds/spikes/l1a/**',
    'docs/prds/spikes/l_m_profile/**',
    'docs/prds/spikes/m/**',
    'docs/prds/spikes/n/**',
    'docs/prds/spikes/o/**',
    'docs/prds/spikes/e1/clients/chromium.sh',
    'docs/prds/spikes/e1/clients/curl.sh',
    'docs/prds/spikes/e1/clients/node_tls.mjs',
    'docs/prds/spikes/e1/clients/node_tls_probe.mjs',
    'docs/prds/spikes/e1/clients/nss_certutil.sh',
    'docs/prds/spikes/e1/clients/openssl_verify.sh',
    'docs/prds/spikes/e1/clients/psql.sh',
    'docs/prds/spikes/e1/clients/py_tls.py',
    'docs/prds/spikes/e1/clients/sclient.sh',
    'docs/prds/spikes/e1/clients/servers.sh',
    'examples/**',
    'tests/**',
    'tools/dashboard/**/*.mjs',
    'tools/dashboard/tests/**',
)
SOURCE_EXCLUSIONS = ','.join(SOURCE_RULES)
COVERAGE_EXCLUSIONS = ','.join(COVERAGE_RULES)
RECURSIVE_PREFIXES = frozenset(rule[:-3] for rule in (*SOURCE_RULES, *COVERAGE_RULES)
                               if rule.endswith('/**') and '*' not in rule[:-3])


def require(condition, reason):
    if not condition:
        raise PublishError(reason)


def validate_parts(parts):
    require(0 < len(parts) <= MAX_PARTS and all(PATH_PART.fullmatch(token)
            and token.lower() not in ('.', '..', '.git') for token in parts),
            'Unsupported materialized source path or depth')


def matches(path, rule):
    if rule.endswith('/**'):
        return path.startswith(rule[:-2])
    if rule.endswith('/*'):
        return path.rpartition('/')[0] == rule[:-2]
    if rule == 'tools/dashboard/**/*.mjs':
        return path.startswith('tools/dashboard/') and path.endswith('.mjs')
    return path == rule


def excluded(path):
    return any(matches(path, pattern) for pattern in SOURCE_RULES) or any(
        matches(path, pattern) for pattern in COVERAGE_RULES)


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def same_state(previous, current):
    return os.path.samestat(previous, current) and stamp(previous) == stamp(current)


def named_state(fd, name):
    return os.stat(name, dir_fd=fd, follow_symlinks=False)


def regular_leaf(info, limit):
    return (stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) in (0o644, 0o755)
            and info.st_nlink == 1 and 0 <= info.st_size <= limit)


@dataclass(frozen=True)
class LeafBinding:
    stamp: tuple
    sha256: str
    line_limit: int


@dataclass(frozen=True)
class VerifiedSource:
    line_limits: Mapping[str, int]
    bindings: Mapping[str, LeafBinding]
    counted_entries: int


class SourceBudget:
    """Charge only source scope, capture and recheck against the shared role allowance."""

    def __init__(self):
        self.clock = time.monotonic_ns
        self.remaining = SCOPE_NS
        self.last = None
        self.deadline = None

    def sample(self):
        observed = self.clock()
        require(type(observed) is int and observed >= 0
                and (self.last is None or self.last <= observed), 'Source clock is not monotonic')
        self.last = observed
        return observed

    def check(self):
        observed = self.sample()
        require(self.deadline is not None and observed <= self.deadline, 'Shared source budget expired')
        return observed

    @contextmanager
    def charge(self):
        require(self.deadline is None and self.remaining > 0, 'Shared source work cannot start')
        self.deadline = self.sample() + self.remaining
        try:
            yield
            self.remaining = self.deadline - self.check()
        finally:
            self.deadline = None


class MaterializedSource:
    def __init__(self, location, root_fd, budget):
        self.location = location
        self.root_fd = root_fd
        self.budget = budget
        self.root_state = os.fstat(root_fd)
        self.seen = set()
        self.scope = {}
        self.leaves = {}
        self.parents = {}
        self.closed = self.finalized = self.failed = False

    @contextmanager
    def operation(self):
        require(not (self.closed or self.finalized or self.failed), 'Materialized source capture is unavailable')
        try:
            with self.budget.charge():
                yield
        except (OSError, ValueError) as error:
            self.failed = True
            raise PublishError('Materialized source I/O or identity failed') from error
        except BaseException:
            self.failed = True
            raise

    def check_root(self):
        self.budget.check()
        require(same_state(self.root_state, os.fstat(self.root_fd))
                and same_state(self.root_state, self.location.lstat()), 'Materialized root changed')

    def count(self, name):
        self.budget.check()
        if name not in self.seen:
            require(len(self.seen) < FILE_COUNT_LIMIT, 'Shared materialized entry budget exceeded')
            self.seen.add(name)

    @contextmanager
    def checked_directory(self, parent, name, initial):
        child = open_directory(name, parent, 'materialized path component')
        try:
            self.check_child(parent, name, child, initial)
            yield child
            self.check_child(parent, name, child, initial)
        finally:
            os.close(child)

    def check_child(self, parent, name, fd, initial):
        self.budget.check()
        require(same_state(initial, os.fstat(fd)) and same_state(initial, named_state(parent, name)),
                'Held materialized directory changed')

    @contextmanager
    def parent_for(self, parts):
        self.check_root()
        with ExitStack() as held:
            parent = self.root_fd
            for depth, name in enumerate(parts[:-1], start=1):
                initial = named_state(parent, name)
                path = '/'.join(parts[:depth])
                signature = stamp(initial)
                require(self.parents.get(path, signature) == signature
                        and self.scope.get(path, signature) == signature, 'Materialized parent identity changed')
                parent = held.enter_context(self.checked_directory(parent, name, initial))
                self.parents[path] = signature
            yield parent

    def observe_leaf(self, name, info):
        require(regular_leaf(info, FILE_LIMIT), 'Materialized source leaf is not an admitted regular file')
        require(excluded(name) or name in OWNERS, 'Materialized docs/apps leaf has no exact coverage owner')

    def walk(self, parent, parts, initial, observed):
        validate_parts(parts)
        path = '/'.join(parts)
        require(path not in observed, 'Materialized scope repeated a path')
        self.count(path)
        observed[path] = stamp(initial)
        if not stat.S_ISDIR(initial.st_mode):
            self.observe_leaf(path, initial)
        elif path not in RECURSIVE_PREFIXES:
            with self.checked_directory(parent, parts[-1], initial) as current:
                self.walk_children(current, parts, observed)

    def walk_children(self, directory, parents, observed):
        # Use a fresh description so a later census cannot inherit a consumed directory offset.
        current = os.fstat(directory)
        probe = open_directory('.', directory, 'materialized scope census')
        try:
            require(same_state(current, os.fstat(probe)), 'Scope census directory changed')
            with os.scandir(probe) as children:
                for child in children:
                    parts = (*parents, child.name)
                    self.walk(directory, parts, child.stat(follow_symlinks=False), observed)
            require(same_state(current, os.fstat(probe)) and same_state(current, os.fstat(directory)),
                    'Scope census directory changed')
        finally:
            os.close(probe)

    def inventory(self):
        self.check_root()
        observed = {}
        for branch in TOPS:
            info = named_state(self.root_fd, branch)
            require(stat.S_ISDIR(info.st_mode), 'Materialized scope root is not a directory')
            self.walk(self.root_fd, (branch,), info, observed)
        expected = {name for name in OWNERS if name.split('/', 1)[0] in TOPS}
        require(expected <= observed.keys(), 'A reviewed docs/apps owner is missing')
        for name in expected:
            require(stat.S_ISREG(observed[name][2]), 'A reviewed docs/apps owner is not a regular file')
        for name in OWNERS - expected:
            self.count(name)
            parts = name.split('/')
            with self.parent_for(parts) as parent:
                info = named_state(parent, parts[-1])
                require(regular_leaf(info, FILE_LIMIT), 'External coverage owner is not an admitted regular file')
                observed[name] = stamp(info)
            self.check_root()
        self.check_root()
        return observed

    def read_chunks(self, fd, size):
        buffer = bytearray()
        while len(buffer) <= size:
            self.budget.check()
            chunk = os.read(fd, min(READ_CHUNK, size + 1 - len(buffer)))
            if not chunk:
                break
            buffer.extend(chunk)
        self.budget.check()
        require(len(buffer) == size, 'Materialized source size changed during read')
        return bytes(buffer)

    def bounded_leaf(self, parent, name, initial, limit):
        require(regular_leaf(initial, limit), 'Materialized file mode, links or size are invalid')
        fd = os.open(name, LEAF_FLAGS, dir_fd=parent)
        try:
            require(same_state(initial, os.fstat(fd)), 'Materialized leaf changed before its read')
            data = self.read_chunks(fd, initial.st_size)
            require(same_state(initial, os.fstat(fd)) and same_state(initial, named_state(parent, name)),
                    'Materialized leaf changed during its read')
            return data
        finally:
            os.close(fd)

    def read_bound(self, path, limit):
        parts = path.split('/')
        with self.parent_for(parts) as parent:
            initial = named_state(parent, parts[-1])
            require(path not in self.scope or self.scope[path] == stamp(initial),
                    'Materialized leaf differs from the held inventory')
            data = self.bounded_leaf(parent, parts[-1], initial, limit)
            signature = LeafBinding(stamp(initial), sha256(data).hexdigest(), len(data.splitlines()))
        self.check_root()
        require(path not in self.leaves or self.leaves[path] == signature, 'Captured materialized bytes changed')
        self.leaves[path] = signature
        return data

    def reader(self, declared_paths):
        """Bind the language adapter to an already reviewed set of materialized paths."""
        allowed = set()
        with self.operation():
            for path in declared_paths:
                self.budget.check()
                require(type(path) is str and path not in allowed and len(allowed) < FILE_COUNT_LIMIT,
                        'Invalid source read authority')
                validate_parts(path.split('/'))
                allowed.add(path)
            require(bool(allowed), 'Invalid source read authority')

        def read_source(path, limit):
            with self.operation():
                require(type(path) is str and path in allowed, 'Materialized path is outside the read authority')
                require(type(limit) is int and 0 < limit <= FILE_LIMIT, 'Invalid materialized source read limit')
                self.count(path)
                return self.read_bound(path, limit)

        return read_source

    def recheck(self):
        """Seal the captured source report inputs and return exact owner line limits."""
        with self.operation():
            require(OWNERS <= self.leaves.keys(), 'A reviewed owner has no captured source bytes')
            require(self.inventory() == self.scope, 'Materialized coverage scope changed')
            for path, previous in self.leaves.items():
                self.read_bound(path, previous.stamp[4])
            limits = {path: self.leaves[path].line_limit for path in OWNERS}
            result = VerifiedSource(MappingProxyType(limits), MappingProxyType(dict(self.leaves)), len(self.seen))
        self.finalized = True
        return result


@contextmanager
def materialized_source(source, owners, *, source_exclusions=None, coverage_exclusions=None):
    """Preflight exactly once before any shared native store starts."""
    if not owners:
        yield None
        return
    require(frozenset(owners) == OWNERS and len(owners) == len(OWNERS), 'Reviewed materialized ownership differs')
    require(source_exclusions == SOURCE_EXCLUSIONS and coverage_exclusions == COVERAGE_EXCLUSIONS,
            'Trusted scanner exclusion settings differ from the reviewed frontier')
    require(not any(excluded(path) for path in OWNERS), 'A reviewed owner is excluded by trusted settings')
    budget = SourceBudget()
    with ExitStack() as held:
        try:
            with budget.charge():
                location = Path(source)
                require(location.is_absolute() and '..' not in location.parts, 'Materialized checkout root is not absolute')
                root_fd = open_directory(location, None, 'checkout root')
                held.callback(os.close, root_fd)
                captured = MaterializedSource(location, root_fd, budget)
                captured.scope = captured.inventory()
        except (OSError, ValueError) as error:
            raise PublishError('Materialized scope preflight failed') from error
        try:
            yield captured
        finally:
            captured.closed = True
