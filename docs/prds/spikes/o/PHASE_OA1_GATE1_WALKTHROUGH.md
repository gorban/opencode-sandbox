# Phase O-A Item 1 Gate 1 Walkthrough — `pr.yml` Parallelism, Concurrency & Process-Isolated Suite Workers (`O1-A1 + O1-C1`)

Parents: [prd_o](../../prd_o.md), [prd_o1](../../prd_o1.md) · [PRD index](../../README.md)

- **Owner decision (2026-12-02):** Selected **Option 1 (`O1-A1 + O1-C1`)** — decouple `quality` from `needs: tests`, add non-colliding PR-only `concurrency` cancellation, and run all portable suites in process-isolated parallel workers inside `tools/ci/run.py`, keeping 100% of suites and 100% coverage intact.
- **Files planned for the implementation PR (after Gate 1 clears):**
  - `.github/workflows/pr.yml`
  - `tools/ci/run.py`
  - `tests/test_ci.py`
  - `docs/prds/prd_o.md` and `docs/prds/prd_o1.md` (recording implementation commit and before/after hosted timings; `Human review` stays unchecked)
- **Explicitly untouched seams:**
  - `tools/ci/supervisor.py`, `tests/test_ci_supervisor.py`, `tools/ci/sonar-project.properties`, `.github/workflows/dashboard.yml`, `tools/dashboard/**` (PR `#235`)
  - `tools/ci/core_coverage.py`, `tools/ci/coverage_check.py`, `tools/ci/sonar_ci.py`, `.github/workflows/sonar-coverage.yml`, `.github/workflows/sonar-analysis.yml`, `.github/workflows/ci-baselines.yml`
  - `tests/security.sh` (Option `O1-C2` sharding deferred until post-parallelism tail timings are measured)
  - `tools/mise.{toml,lock}` and `tools/ci/mise.{toml,lock}`

---

## 1. Motivation & Live Baseline

On `origin/main` (`b3ac4354`), `tools/ci/run.py` runs **131 suites** strictly serially on a single core. Recent `oc-sandbox PR` runs (for example PR `#293` at `8b22837d`) take **~7m 13s** (`tests`: **6m 48s**, followed serially by `quality`: **20s** via `needs: tests`, with no `concurrency` group to cancel superseded pushes on the same pull request).

---

## 2. Proposed Changes & Pseudocode Walkthrough

### 2.1 `.github/workflows/pr.yml` (`O1-A1`)

1. Add top-level non-colliding PR-only `concurrency`:
   ```yaml
   concurrency:
     group: ci-pr-${{ github.event.pull_request.number || github.run_id }}
     cancel-in-progress: ${{ github.event_name == 'pull_request' }}
   ```
   - On `pull_request` (same-repo or fork), a newer push to PR `#N` cancels any superseded in-progress run for PR `#N`.
   - On any non-PR trigger (for example if `push` to `main` is added later under `O1-D`), the group falls back to unique `github.run_id` and `cancel-in-progress` evaluates to `false`.
2. Remove `needs: tests` from the `quality` job so `tests` and `quality` run in parallel.
3. Preserve all existing security invariants verbatim:
   - Workflow-level `permissions: {}`; job-level `permissions: { contents: read }` on `tests` and `quality`; `permissions: {}` on `required`.
   - `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1` with `ref: ${{ github.sha }}` and `persist-credentials: false` on both `tests` and `quality`.
   - Independent `[[ "$checked_sha" == "$GITHUB_SHA" ]]` verification in both `tests` and `quality`.
   - Zero `${{` interpolation inside `run:` blocks; zero secrets.
   - `required` (`oc-sandbox / required`) stays `needs: [tests, quality]`, `if: ${{ always() }}`, asserting `[[ "$TESTS_RESULT" == success && "$QUALITY_RESULT" == success ]]`.

### 2.2 `tools/ci/run.py` (`O1-C1` — Process-Per-Worker Suite Parallelism)

Why process-per-worker (never threads): `tools/ci/supervisor.py` requires a single-threaded process (`PR_SET_CHILD_SUBREAPER`, Linux `/proc/thread-self/children`, process-global `os.waitid(os.P_ALL, ...)`, and per-suite `supervisor.drained` gating `shutil.rmtree`). `tools/ci/run.py` imports `CheckError`, `Children`, `signal_child`, and `supervise` from `supervisor` without modifying `tools/ci/supervisor.py`.

#### Constants & CLI contract
- `DEFAULT_MAX_WORKERS = 4`
- `MAX_WORKERS = 8`
- `WORKER_LOG_LIMIT = MAX_LOG_BYTES + 64 * 1024` (per-worker poll-time and read-time cap on each coordinator `suite-*.log`; each worker still enforces `MAX_LOG_BYTES = 1 MiB` on suite output)
- `TOTAL_LOG_BUDGET = 32 * 1024 * 1024` (poll-time aggregate budget over coordinator `suite-*.log` files inside `coord_scratch` — active plus queued-unprinted; does **not** meter multi-file worker scratch under `/tmp/oc-ci-*`, and active coordinator logs can temporarily burst above `TOTAL_LOG_BUDGET` before the next `25 ms` poll check up to a hard worst-case peak of `TOTAL_LOG_BUDGET + jobs * WORKER_FSIZE_LIMIT`, i.e., `<= 96 MiB` at default `jobs = 4` and `<= 160 MiB` at `MAX_WORKERS = 8`)
- `WORKER_FSIZE_LIMIT = 16 * 1024 * 1024` (per-file kernel `RLIMIT_FSIZE` cap applied at `--suite` worker startup, preserving stricter inherited soft/hard limits; bounds any single file written by a worker or its descendants — including `suite-*.log`, internal `run()` temp logs, and files inside worker scratch — to `<= 16 MiB`, though not a multi-file directory quota)
- `WORKER_STOP_GRACE = 4.0` (strictly greater than `supervisor.TERM_GRACE + supervisor.KILL_GRACE = 3.0s` so workers finish draining their own suite descendants and removing their own `/tmp/oc-ci-*` scratch before coordinator escalation)
- `WORKER_TIMEOUT_SLACK = 30` (outer coordinator failsafe above `suite_timeout`)
- `WORKER_POLL_INTERVAL = 0.025`
- CLI (`parse_args(argv=None)`):
  - `python3 -B tools/ci/run.py tests` — runs all `SUITES` with `jobs = default_jobs()` (`min(DEFAULT_MAX_WORKERS, max(1, os.cpu_count() or 2))`).
  - `python3 -B tools/ci/run.py tests --jobs N` — runs all `SUITES` with `1 <= N <= MAX_WORKERS` (`--jobs 1` runs strictly serially in-process).
  - `python3 -B tools/ci/run.py tests --suite INDEX` — targeted worker mode: lowers `RLIMIT_FSIZE` to `min(current, WORKER_FSIZE_LIMIT)`, then runs **only** `SUITES[INDEX]` (`0 <= INDEX < len(SUITES)`) in-process under its own `supervise()`, printing `== <name> ==` + suite output and verifying the positive unittest count.
  - `python3 -B tools/ci/run.py quality` — unchanged; passing `--jobs` or `--suite` with `quality` is rejected via `parser.error(...)` (exit 2).
  - Combining `--suite` with `--jobs` is rejected via `parser.error(...)` (exit 2); non-integer or out-of-range `--jobs` / `--suite` is rejected via `argparse` custom type validators (exit 2).

#### Pseudocode: Single-suite execution (shared by serial mode and `--suite` worker)
```python
def apply_worker_fsize_limit(limit=WORKER_FSIZE_LIMIT):
    # Kernel write-time backstop: lower RLIMIT_FSIZE without relaxing stricter inherited limits.
    soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    hard = limit if hard == resource.RLIM_INFINITY else min(hard, limit)
    soft = hard if soft == resource.RLIM_INFINITY else min(soft, hard)
    resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))


def run_suite(suite, supervisor):
    supervisor.check_interrupted()
    file_required(suite.path)
    print(f'== {suite.name} ==', flush=True)
    with suite_scratch(supervisor) as directory:
        env = suite_environment(directory)
        if suite.stub_security:
            env['OC_TEST_NO_PODMAN'] = '1'
        timeout = SECURITY_SUITE_TIMEOUT if suite.stub_security else SUITE_TIMEOUT
        output = run(suite.command, env, timeout, supervisor, scratch=directory)
    if suite.unittest:
        counts = re.findall(r'^Ran (\d+) tests? in [\d.]+s$', output, re.ASCII | re.MULTILINE)
        if len(counts) != 1 or int(counts[0]) < 1:
            raise CheckError(f'{suite.name} did not report a positive unittest count')


def single_suite(supervisor, index):
    apply_worker_fsize_limit()
    for name in ('python3', 'bash', 'git'):
        tool_required(name, SYSTEM_PATH)
    run_suite(SUITES[index], supervisor)


def tests(supervisor, *, jobs=1):
    # Direct Python callers default to jobs=1 (preserving existing PortableTests);
    # main() passes args.jobs (defaulting to default_jobs()).
    if jobs < 1 or jobs > MAX_WORKERS:
        raise CheckError(f'Invalid worker count {jobs}; expected 1..{MAX_WORKERS}')
    for name in ('python3', 'bash', 'git'):
        tool_required(name, SYSTEM_PATH)
    if jobs == 1:
        for suite in SUITES:
            run_suite(suite, supervisor)
    else:
        run_parallel_tests(supervisor, jobs)
    print_portable_skips()
```

#### Pseudocode: Worker helpers (low cognitive complexity, 100% branch-clean)
```python
@dataclass
class ActiveWorker:
    index: int
    suite: Suite
    proc: subprocess.Popen
    log_path: Path
    log_fd: int | None
    deadline: float

    def close_log_fd(self):
        if self.log_fd is not None:
            fd, self.log_fd = self.log_fd, None
            os.close(fd)


@dataclass(frozen=True)
class WorkerFailure:
    index: int
    log_path: Path
    message: str
    status: int


def exit_status(code):
    return 128 - code if code < 0 else code


def dispatch_order():
    # Start known-slow stub_security suites first at t=0; preserve SUITES order for all others.
    slow = [i for i, s in enumerate(SUITES) if s.stub_security]
    rest = [i for i, s in enumerate(SUITES) if not s.stub_security]
    return slow + rest


def worker_environment():
    # Scrubbed 3-key env for worker process (strips PYTHONPATH, PYTHONSTARTUP,
    # PYTHONUSERBASE, PYTHONHOME, GITHUB_TOKEN, BASH_ENV, LD_PRELOAD, HOME, TMPDIR).
    return {'PATH': SYSTEM_PATH, 'LC_ALL': 'C.UTF-8', 'PYTHONDONTWRITEBYTECODE': '1'}


def spawn_worker(python, script_path, index, env, coord_scratch, supervisor):
    # Invoke with -B (not -I) so tools/ci/run.py can import sibling tools/ci/supervisor.py;
    # worker_environment() strips all PYTHON* / token / host authority variables.
    suite = SUITES[index]
    path = coord_scratch / f'suite-{index}.log'
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    monitor_fd = None
    try:
        # Pin the exact newly created inode for live write-time size monitoring without path re-lookup.
        monitor_fd = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 0)
        supervisor.drained = False
        proc = subprocess.Popen(
            (python, '-B', script_path, 'tests', '--suite', str(index)),
            cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
            stdout=fd, stderr=subprocess.STDOUT, start_new_session=True,
        )
    except BaseException:
        if monitor_fd is not None:
            os.close(monitor_fd)
        raise
    finally:
        os.close(fd)
    timeout = SECURITY_SUITE_TIMEOUT if suite.stub_security else SUITE_TIMEOUT
    return ActiveWorker(index, suite, proc, path, monitor_fd,
                        time.monotonic() + timeout + WORKER_TIMEOUT_SLACK)


def read_bounded_log(path, *, unlink=True):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise CheckError(f'Worker log has unsafe type or ownership: {path}')
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, 'rb') as stream:
        data = stream.read(WORKER_LOG_LIMIT + 1)
    if unlink:
        path.unlink()
    return data


def flush_ready_logs(completed, next_to_print):
    while next_to_print in completed:
        path, _size = completed.pop(next_to_print)
        suite = SUITES[next_to_print]
        data = read_bounded_log(path)
        print(data[:WORKER_LOG_LIMIT].decode('utf-8', errors='replace'), end='', flush=True)
        if len(data) > WORKER_LOG_LIMIT:
            raise CheckError(f'Worker log exceeded the {WORKER_LOG_LIMIT}-byte limit: {suite.name}')
        next_to_print += 1
    return next_to_print


def flush_failure_log(path, exc, *, unlink):
    # Skip unlinking inside a retained coord_scratch when supervisor.drained is False.
    # Never let log-inspection or stdout I/O errors replace the primary timeout/signal/exit failure.
    try:
        data = read_bounded_log(path, unlink=unlink)
        print(data[:WORKER_LOG_LIMIT].decode('utf-8', errors='replace'), end='', flush=True)
    except FileNotFoundError:
        return
    except (CheckError, OSError) as log_error:
        exc.add_note(f'Failure log could not be reported: {log_error}')
        return
    if len(data) > WORKER_LOG_LIMIT:
        exc.add_note(f'Worker log exceeded the {WORKER_LOG_LIMIT}-byte limit: {path.name}')


def flush_pending_on_failure(completed, next_to_print, failure, exc, *, unlink):
    flushed = set()
    while next_to_print in completed:
        path, _size = completed.pop(next_to_print)
        flush_failure_log(path, exc, unlink=unlink)
        flushed.add(path)
        next_to_print += 1
    if failure.log_path not in flushed:
        flush_failure_log(failure.log_path, exc, unlink=unlink)


def check_active_worker(worker, now):
    code = worker.proc.poll()
    size = os.fstat(worker.log_fd).st_size
    if code is None:
        if size > WORKER_LOG_LIMIT:
            return size, None, WorkerFailure(
                worker.index, worker.log_path,
                f'Worker log exceeded the {WORKER_LOG_LIMIT}-byte limit: {worker.suite.name}', 1,
            )
        if now >= worker.deadline:
            return size, None, WorkerFailure(
                worker.index, worker.log_path,
                f'Worker timed out for {worker.suite.name}', 124,
            )
        return size, None, None
    worker.close_log_fd()
    if code == 0:
        if size > WORKER_LOG_LIMIT:
            return size, code, WorkerFailure(
                worker.index, worker.log_path,
                f'Worker log exceeded the {WORKER_LOG_LIMIT}-byte limit: {worker.suite.name}', 1,
            )
        return size, code, None
    status = exit_status(code)
    return size, code, WorkerFailure(
        worker.index, worker.log_path,
        f'Suite {worker.suite.name} failed with status {status}', status,
    )


def check_total_log_budget(active, completed, active_bytes):
    total_bytes = active_bytes + sum(size for _path, size in completed.values())
    if total_bytes <= TOTAL_LOG_BUDGET:
        return None
    if active:
        first_idx = min(active)
        log_path = active[first_idx].log_path
    else:
        first_idx = min(completed)
        log_path = completed[first_idx][0]
    return WorkerFailure(
        first_idx, log_path,
        f'Parallel worker logs exceeded the {TOTAL_LOG_BUDGET}-byte total budget', 1,
    )


def poll_active_workers(active, completed):
    now = time.monotonic()
    failure = None
    active_bytes = 0
    for idx in sorted(active):
        worker = active[idx]
        size, code, worker_failure = check_active_worker(worker, now)
        if code is not None:
            active.pop(idx)
            if code == 0 and worker_failure is None:
                completed[idx] = (worker.log_path, size)
        else:
            active_bytes += size
        if worker_failure is not None and failure is None:
            failure = worker_failure
    return failure or check_total_log_budget(active, completed, active_bytes)


def confirm_drained(supervisor):
    # Happy-path check without signalling: succeed only when Linux confirms zero
    # live or unreaped children; fail closed if any leaked child exists.
    while True:
        state = supervisor.reap(None, set())
        if state is Children.DRAINED:
            return
        if state is Children.LIVE:
            raise CheckError('Parallel workers exited with live children')


def stop_workers(active, supervisor):
    if not active and supervisor.drained:
        return
    signalled = set()
    deadline = time.monotonic() + WORKER_STOP_GRACE
    while active and time.monotonic() < deadline:
        for idx in list(active):
            worker = active[idx]
            if worker.proc.poll() is not None:
                worker.close_log_fd()
                active.pop(idx)
                continue
            if worker.proc.pid not in signalled:
                signal_child(worker.proc.pid, signal.SIGTERM)
                signalled.add(worker.proc.pid)
        if active:
            time.sleep(WORKER_POLL_INTERVAL)
    try:
        supervisor.drain(None)
    finally:
        for worker in active.values():
            worker.close_log_fd()
            if supervisor.drained and worker.proc.returncode is None:
                worker.proc.returncode = -signal.SIGKILL
        if supervisor.drained:
            active.clear()


def run_parallel_tests(supervisor, jobs):
    for suite in SUITES:
        file_required(suite.path)
    python = tool_required('python3', SYSTEM_PATH)
    script_path = str(Path(__file__).resolve())
    env = worker_environment()
    pending = deque(dispatch_order())
    active = {}
    completed = {}
    next_to_print = 0
    failure = None

    with suite_scratch(supervisor) as coord_scratch:
        try:
            while pending or active:
                supervisor.check_interrupted()
                while pending and len(active) < jobs:
                    idx = pending.popleft()
                    active[idx] = spawn_worker(python, script_path, idx, env, coord_scratch, supervisor)
                failure = poll_active_workers(active, completed)
                if failure is not None:
                    raise CheckError(failure.message, status=failure.status)
                next_to_print = flush_ready_logs(completed, next_to_print)
                if active:
                    time.sleep(WORKER_POLL_INTERVAL)
            confirm_drained(supervisor)
        except BaseException as exc:
            try:
                stop_workers(active, supervisor)
            except BaseException as cleanup:
                exc.add_note(f'Worker cleanup could not be verified: {cleanup}')
            if failure is not None:
                flush_pending_on_failure(completed, next_to_print, failure, exc, unlink=supervisor.drained)
            raise
```

---

## 3. Trust Boundaries, Failure Modes & Recovery Paths

1. **Fork PR trust boundary (`.github/workflows/pr.yml`):**
   - `tests` and `quality` remain zero-secret, `contents: read`, `persist-credentials: false`, pinned checkout SHA, independent `GITHUB_SHA` verification.
   - `oc-sandbox / required` stays `permissions: {}` and fails closed unless both `tests` and `quality` report `success`.
   - `concurrency` uses `github.event.pull_request.number || github.run_id` and `cancel-in-progress: ${{ github.event_name == 'pull_request' }}`, preventing cross-PR interference and preventing cancellation of non-PR runs.
2. **Process & scratch isolation (two-layer subreaper):**
   - Coordinator runs under `supervise()` (`PR_SET_CHILD_SUBREAPER = 1`, single-threaded, `SIGINT`/`SIGTERM`/`SIGHUP` latched).
   - `spawn_worker` explicitly sets `supervisor.drained = False` before `subprocess.Popen`.
   - Each worker runs `tools/ci/run.py tests --suite <idx>` with scrubbed 3-key env, `cwd=ROOT`, `start_new_session=True`, `stdin=DEVNULL`, lowers `RLIMIT_FSIZE` to `min(current, WORKER_FSIZE_LIMIT)`, and acquires its own `supervise()` (`PR_SET_CHILD_SUBREAPER = 1`) and its own `0o700` `/tmp/oc-ci-*` scratch.
   - Happy path requires `confirm_drained(supervisor)` to observe `Children.DRAINED` with zero live children (never silently killing leaked descendants); if `Children.LIVE` is observed, it raises `CheckError` and fails closed after draining via `stop_workers`.
   - If `stop_workers` / `supervisor.drain(None)` fails to prove zero live children, `supervisor.drained` remains `False`, `flush_failure_log` skips unlinking inside the retained `coord_scratch` (`unlink=supervisor.drained`), `remove_scratch()` refuses `shutil.rmtree(coord_scratch)` (preventing live-child symlink races), and `supervise()` keeps `PR_SET_CHILD_SUBREAPER` and signal latches intact.
3. **Coordinator-log budgets, per-file kernel cap, and scope boundaries:**
   - **Per-worker poll-time & read-time cap (`WORKER_LOG_LIMIT = 1 MiB + 64 KiB`):** `spawn_worker` pins `monitor_fd = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 0)` on the newly created regular file inode; every `25 ms`, `check_active_worker` calls `worker.proc.poll()` first and then `os.fstat(worker.log_fd).st_size` (guaranteeing exact final post-exit size when `code is not None`). Both live workers (`code is None`) and fast-exiting `code == 0` workers exceeding `WORKER_LOG_LIMIT` immediately trigger a `WorkerFailure` on that same poll cycle (`except BaseException:` -> `stop_workers` -> `SIGTERM`/drain -> bounded preview -> `coord_scratch` cleanup) rather than lingering queued in `completed`.
   - **Aggregate coordinator-log poll-time budget (`TOTAL_LOG_BUDGET = 32 MiB`) and exact maximum:** `check_total_log_budget` sums active `suite-*.log` sizes plus queued-unprinted `completed` log sizes inside `coord_scratch` on every `25 ms` poll cycle and stops all active workers immediately if the sum exceeds `32 MiB`. Because active workers write between poll ticks up to the per-file kernel cap (`WORKER_FSIZE_LIMIT = 16 MiB`), coordinator logs inside `coord_scratch` can temporarily overshoot `TOTAL_LOG_BUDGET` before the next poll check up to a hard worst-case peak of **`TOTAL_LOG_BUDGET + jobs * WORKER_FSIZE_LIMIT`** (`<= 96 MiB` at default `jobs = 4`; `<= 160 MiB` at `MAX_WORKERS = 8`), at which point the next poll check trips, stops all workers, and removes `coord_scratch`.
   - **Per-file kernel cap (`WORKER_FSIZE_LIMIT = 16 MiB`) & explicit non-goal for multi-file worker scratch:** `apply_worker_fsize_limit()` lowers `RLIMIT_FSIZE` inside `--suite` worker startup without relaxing stricter inherited limits (`SIGXFSZ` / `EFBIG`). This bounds **each individual file** written by a worker or its descendants (including `suite-*.log`, internal `run()` temp logs, and files inside worker scratch) to `<= 16 MiB`, but is **not** a directory-tree disk quota: multi-file worker scratch and nested logs outside `coord_scratch` are not metered by `TOTAL_LOG_BUDGET` and rely on per-suite timeouts and scratch cleanup, matching existing serial `tools/ci/run.py`.
   - **Bounded monitor descriptors:** At most `jobs` (`<= DEFAULT_MAX_WORKERS = 4` by default; `<= MAX_WORKERS = 8` maximum) monitor descriptors are open at once; every monitor descriptor is closed when a worker exits, on `Popen`/setup error, or in `stop_workers`'s `finally:` block.
4. **Failure modes handled fail-closed & primary-error preservation:**
   - **Suite exits non-zero / negative signal / fails unittest count / exceeds `MAX_LOG_BYTES`:** Worker exits non-zero (negative return codes normalized to `128 - code`); coordinator raises `CheckError(failure.message, status=failure.status)` **before** calling `flush_ready_logs`, runs `stop_workers` once in `except BaseException:`, flushes any ready prefix logs and the failing log via `flush_pending_on_failure` (using `flush_failure_log`), and exits with the failing status (lowest failing `SUITES` index chosen deterministically when multiple fail in one poll).
   - **Primary failure preservation on ready-log and failure-log I/O errors:** Because `failure is not None` raises before `flush_ready_logs`, and `flush_pending_on_failure` routes both ready prefix logs and `failure.log_path` through `flush_failure_log` (catching `FileNotFoundError` silently and catching `(CheckError, OSError)` around both `read_bounded_log` and `print`, attaching errors via `exc.add_note(...)` without raising), no ready-log or failure-log reporting error can ever replace the primary timeout (`124`), signal (`128 + sig`), or non-zero worker exit status.
   - **Worker hangs beyond outer deadline (`suite_timeout + 30s`):** Coordinator treats it as timeout (`status=124`), stops all active workers once, flushes bounded failure log, and fails closed.
   - **Coordinator receives `SIGINT`/`SIGTERM`/`SIGHUP`:** Latched by `supervisor.latch`; `supervisor.check_interrupted()` raises `CheckError(status=128+sig)`; `except BaseException:` calls `stop_workers` once (letting workers drain cleanly within `4.0s` before `supervisor.drain(None)`) and exits `128 + sig`.
   - **Spawn failure (`OSError` on `os.open`, `fcntl`, or `subprocess.Popen`):** Both `fd` and `monitor_fd` are closed cleanly; `except BaseException:` calls `stop_workers` once and cleans up `coord_scratch`.
   - **Missing suite file:** Detected in canonical `SUITES` order before any worker spawns.
   - **Shared-resource interference check:** Before Gate 2, run `python3 -B tools/ci/run.py tests --jobs 4` three consecutive times locally and assert 0 failures and `git status --porcelain` completely clean (proving all 131 suites are parallel-safe).
5. **Open implementation choices resolved:**
   - **Dispatch vs print order:** Dispatch `stub_security` suites first at `t=0` while printing completed logs in canonical `SUITES` index order (flushing each ready prefix from `coord_scratch` and unlinking immediately).
   - **Log storage & coordinator-log budget:** Closed `O_CREAT|O_EXCL|O_NOFOLLOW` files in coordinator's `0o700` `coord_scratch` with up to `jobs` (`<= 4` default, `<= 8` max) pinned `F_DUPFD_CLOEXEC` live size monitors (`WORKER_LOG_LIMIT`), poll-time coordinator-log aggregate budget `TOTAL_LOG_BUDGET = 32 MiB` (worst-case burst peak `<= 96 MiB` at `jobs = 4`, `<= 160 MiB` at `jobs = 8`), and worker-side per-file `RLIMIT_FSIZE` (`WORKER_FSIZE_LIMIT = 16 MiB`; multi-file worker scratch remains outside the coordinator-log counter).
   - **`--suite` addressing:** Strict non-negative integer index into `SUITES` (`0 <= index < len(SUITES)`), rejected with `quality` or `--jobs`.
   - **Default parallelism:** CLI `tests` defaults to `min(4, max(1, os.cpu_count() or 2))`; `ci.tests(supervisor, jobs=1)` defaults to `1` for direct Python callers so existing `PortableTests` remain intact while new `ParallelTests` cover every parallel path.
   - **No `supervisor.py` edits:** Keep `tools/ci/supervisor.py` untouched by importing `Children` and `signal_child` in `tools/ci/run.py`.

---

## 4. Verification & Test Plan (Gate 2)

1. **Workflow contract tests (`tests/test_ci.py` — new `PrWorkflowTests`):**
   - Assert `.github/workflows/pr.yml` has top-level `permissions: {}`, PR-only non-colliding `concurrency` (`group: ci-pr-${{ github.event.pull_request.number || github.run_id }}`, `cancel-in-progress: ${{ github.event_name == 'pull_request' }}`), `quality` has NO `needs:` key, `required` has `needs: [tests, quality]` and `if: ${{ always() }}`, pinned 40-hex action SHAs with `# vX.Y.Z` comments, `persist-credentials: false`, `ref: ${{ github.sha }}`, zero `${{` inside `run:` blocks, zero `secrets.`, `[[ "$checked_sha" == "$GITHUB_SHA" ]]` in both `tests` and `quality`, and `[[ "$TESTS_RESULT" == success && "$QUALITY_RESULT" == success ]]` in `required`.
2. **Runner unit & edge tests (`tests/test_ci.py` — `ParallelTests` + `tests/test_ci_module_edges.py`):**
   - **100.0% statement AND 100.0% branch coverage** of every added line/branch in `tools/ci/run.py` (no `pragma: no cover`), verified via `tools/ci/core_coverage.py` / `coverage_check.py`.
   - CLI argument validation (`--jobs` default / valid / 0 / >`MAX_WORKERS` / with `quality`, `--suite` valid / negative / out-of-range / with `quality` / with `--jobs`), plus direct `tests(supervisor, jobs=0)` and `tests(supervisor, jobs=MAX_WORKERS + 1)` calls covering both sides of the range guard.
   - Dispatch order puts `stub_security` first; output flushes strictly in canonical `SUITES` order even when workers finish out-of-order; all `suite-*.log` files and `coord_scratch` are removed.
   - Worker invocation verifies `[python, '-B', script_path, 'tests', '--suite', str(idx)]`, `cwd=ROOT`, `start_new_session=True`, `stdin=DEVNULL`, scrubbed 3-key `worker_environment()`, and both `fd` and `monitor_fd` closed on success and on `Popen`/`fcntl` failure.
   - **Write-time disk budget & cleanup tests:**
     - Live runaway worker exceeding `WORKER_LOG_LIMIT` while still running (never exiting on its own) AND fast-exiting `code == 0` burst worker exceeding `WORKER_LOG_LIMIT` within one poll cycle: coordinator polls before `fstat`, detects `st_size > WORKER_LOG_LIMIT` on that same poll cycle (without queueing the over-limit log in `completed`), immediately stops all active workers via `stop_workers`, prints bounded preview, removes `coord_scratch`, and fails closed.
     - Aggregate `TOTAL_LOG_BUDGET` exceeded across active + queued-unprinted logs (covering both `active` non-empty and `active` empty / `completed`-only paths in `check_total_log_budget`): coordinator immediately stops active workers, cleans up `coord_scratch`, and fails closed.
     - `apply_worker_fsize_limit()` covers both `RLIM_INFINITY` and finite branches for both `soft` and `hard` limits, preserves stricter inherited limits, and kernel-caps a runaway child write (`SIGXFSZ` / `EFBIG`) with cleanup verified.
   - **Primary-failure preservation tests:**
     - Inject `OSError` (for example `PermissionError` / `EIO`) and `CheckError` in both `read_bounded_log` and `print` during `flush_pending_on_failure` (covering **both** ready-prefix log flushing when a sibling worker fails in the same poll cycle AND `failure.log_path` flushing) on worker timeout (`124`), signal (`143`), and non-zero exit (`7`) failures; assert the original `CheckError` message and exit status are preserved verbatim with every secondary reporting error recorded in `__notes__`.
   - `supervisor.drained` explicitly cleared to `False` before `Popen`; happy-path `confirm_drained` loops on `REAP_PENDING`, succeeds on `DRAINED`, and raises `CheckError` (failing closed + draining) on `LIVE`; failed `stop_workers` leaves `supervisor.drained == False` so `flush_failure_log` preserves the failure log without unlinking and `remove_scratch` refuses deletion while attaching its note.
   - Fail-fast on non-zero exit AND negative signal (`returncode = -9` -> status `137`), lowest-index deterministic selection, `stop_workers` called once (idempotent), `Popen` returncode synced after `drain(None)`, `flush_failure_log` handling normal, missing (`FileNotFoundError`), unsafe (`CheckError`), `OSError`, and overlong failure logs.
   - Outer worker timeout (`status=124`), overlong success log (`WORKER_LOG_LIMIT`), `read_bounded_log` closing raw `fd` on directory/wrong-uid before `os.fdopen`, and `SIGINT`/`SIGTERM` interruption during parallel run returning `128 + sig`.
   - Real subprocess end-to-end test invoking `tools/ci/run.py tests --suite <idx>` and a 2-worker parallel run verifying real `PR_SET_CHILD_SUBREAPER` isolation and zero leftover children or `/tmp/oc-ci-*` dirs.
3. **Full local gates before PR review:**
   - `git diff --check`
   - `python3 -B tools/ci/run.py tests --jobs 4` (3 consecutive runs, recording exact wall-clock timing vs `--jobs 1`, confirming 0 flakes and clean `git status --porcelain`)
   - `python3 -B tools/ci/run.py quality`
   - `python3 -B -m unittest discover -s tests -p test_ci.py`, `test_ci_module_edges.py`, `test_ci_toolchain.py`, `test_sonar_ci.py`
   - Real Podman `bash tests/security.sh` (reporting exact pass/fail count)
   - Coverage verification: 100.0% statements and branches on `tools/ci/run.py`, SonarCloud Quality Gate `OK` (`<= 15` cognitive complexity per function, `<= 13` non-self params, `0` violations).
