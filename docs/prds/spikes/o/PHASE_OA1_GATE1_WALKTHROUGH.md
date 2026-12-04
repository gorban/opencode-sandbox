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

On `origin/main` (`6c87e9df`), `tools/ci/run.py` runs **135 suites** strictly serially on a single core (up from `131` in the earlier PR `#302` profile `47076596404`, which showed `400.5 s` total serial suite time: `tests/security.sh` `138.7 s`, remaining `130` suites combined `261.8 s`, plus `20 s` serial `quality` via `needs: tests` and no `concurrency` group to cancel superseded pushes on the same pull request — ~`7m 13s` end-to-end). Dispatching `stub_security` first across 4 workers overlaps all remaining suites (`~87 s` across 3 cores) underneath `tests/security.sh` (`138.7 s`) and runs `quality` concurrently, cutting `oc-sandbox PR` wall clock to ~`2m 25s` (~3x speedup).

### Empirical Implementation Refinements (Addendum to PR `#302`)

Pre-Gate-2 local testing against all suites surfaced three concrete host/suite incompatibilities in the initial file-log + `RLIMIT_FSIZE` draft, leading to a simpler, strictly stronger design:

1. **Non-blocking bounded pipes (`os.pipe()` + `O_NONBLOCK` + `select.poll()`) replace coordinator log files + worker `RLIMIT_FSIZE`:**
   - `tools/ci/sonar_checkout.py:106` runs `/usr/bin/prlimit --fsize=64000000:64000000` (fails if worker hard `RLIMIT_FSIZE < 64,000,000`), and `docs/prds/spikes/i4f/stock-text-envelope/check_musl_intake.py:69` calls `stream.truncate(348_703_232)` (`~333 MiB` sparse file, failing under `RLIMIT_FSIZE`).
   - Switching worker stdout/stderr capture to non-blocking pipes drained by the coordinator eliminates all `RLIMIT_FSIZE` interference with test suites, removes coordinator disk writes and symlink/UID file-read surface entirely, and enforces **exact** coordinator capture/print memory budgets (`<= WORKER_LOG_LIMIT + 1` per worker, `<= TOTAL_LOG_BUDGET + 1` aggregate across all active and queued-unprinted worker buffers; printed output `<= WORKER_LOG_LIMIT`). Separately, in-flight kernel pipe memory per active worker is bounded by the OS kernel rather than the coordinator (calling `F_SETPIPE_SZ` in `spawn_worker` would not cap a worker holding `write_fd`, which can raise its own pipe up to `/proc/sys/fs/pipe-max-size`): on Linux x86_64 (`4 KiB` pages), the measured unmodified default via `fcntl.F_GETPIPE_SZ` is `65,536` B (`64 KiB`, i.e. `256 KiB` at `jobs = 4` / `512 KiB` at `MAX_WORKERS = 8`), and the kernel-enforced unprivileged ceiling `/proc/sys/fs/pipe-max-size` is measured at `1,048,576` B (`1 MiB` per pipe, i.e. `<= 4 MiB` at `jobs = 4` / `<= 8 MiB` at `MAX_WORKERS = 8`, further bounded per-UID by `/proc/sys/fs/pipe-user-pages-soft`, measured `16,384` pages = `64 MiB`). Unread kernel-buffered bytes never enter coordinator userspace memory beyond the capture cap and are discarded immediately when `close_pipe()` closes `read_fd` (halting further writes via `EPIPE`/`SIGPIPE`). Closing `pipe_fd` immediately on `worker.proc.poll() is not None` guarantees zero pipe deadlock even if a leaked grandchild keeps the write end open.
2. **CLI `tests` defaults to `--jobs 1`; `.github/workflows/pr.yml` passes `--jobs auto`:**
   - `tests/test_ci_supervisor.py:33-80` monkey-patches `ci.SUITES`, `ci.ROOT`, `ci.SUITE_TIMEOUT`, `ci.tempfile.mkdtemp`, and `Supervisor.{drain,reap}` in-process and calls `ci.main()` with `sys.argv = ['ci', 'tests']`. Keeping `tests` defaulting to `--jobs 1` preserves 100% compatibility with `tests/test_ci_supervisor.py` (untouched seam) and existing callers, while `--jobs auto` (used in `.github/workflows/pr.yml`) selects `min(4, max(1, os.cpu_count() or 2))` parallel workers.
3. **`serial=True` on `Suite` for `tests/test_google_text_relay.py` (`0.24 s`):**
   - `tests/test_google_text_relay.py` creates fixtures directly under `dir="/tmp"` and `oc_google/text_relay.py:53,72` asserts that `/tmp`'s `st_nlink` stays unchanged; concurrent sibling workers creating/removing `/tmp/oc-ci-*` trigger `pinned parent changed`. Marking `serial=True` on that single `0.24 s` suite runs it sequentially via `run_suite(suite, supervisor)` after the parallel pool drains (`confirm_drained(supervisor)`), leaving `oc_google/` and `tests/test_google_text_relay.py` untouched.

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
3. Update the `tests` step command to `exec python3 -B tools/ci/run.py tests --jobs auto`.
4. Preserve all existing security invariants verbatim:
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
- `WORKER_LOG_LIMIT = MAX_LOG_BYTES + 64 * 1024` (exact per-worker coordinator capture/print budget on worker stdout/stderr: coordinator captures at most `WORKER_LOG_LIMIT + 1` bytes and prints at most `WORKER_LOG_LIMIT` bytes; each worker still enforces `MAX_LOG_BYTES = 1 MiB` on suite output)
- `TOTAL_LOG_BUDGET = 32 * 1024 * 1024` (exact aggregate coordinator memory budget across all active and queued-unprinted worker buffers: coordinator captures at most `TOTAL_LOG_BUDGET + 1` bytes total because it reads pipes in bounded chunks and closes `pipe_fd` immediately upon hitting either limit; separately, in-flight kernel pipe memory per active worker is bounded by the Linux kernel rather than the coordinator — measured unmodified default `fcntl.F_GETPIPE_SZ = 65,536` B on `4 KiB` pages (`256 KiB` at `jobs = 4`, `512 KiB` at `MAX_WORKERS = 8`), and kernel-enforced unprivileged ceiling `/proc/sys/fs/pipe-max-size = 1,048,576` B (`<= 4 MiB` at `jobs = 4`, `<= 8 MiB` at `MAX_WORKERS = 8`, further bounded by `/proc/sys/fs/pipe-user-pages-soft = 16,384` pages) — and is discarded by the kernel when `close_pipe()` closes `read_fd`; multi-file worker scratch under `/tmp/oc-ci-*` remains outside this counter, matching serial `tools/ci/run.py`)
- `PIPE_READ_CHUNK = 65536`
- `WORKER_STOP_GRACE = 4.0` (strictly greater than `supervisor.TERM_GRACE + supervisor.KILL_GRACE = 3.0s` so workers finish draining their own suite descendants and removing their own `/tmp/oc-ci-*` scratch before coordinator escalation)
- `WORKER_TIMEOUT_SLACK = 30` (outer coordinator failsafe above `suite_timeout`)
- `WORKER_POLL_INTERVAL = 0.025`
- `Suite` adds `serial: bool = False`, set to `True` only on `tests/test_google_text_relay.py`.
- CLI (`parse_args(argv=None)`):
  - `python3 -B tools/ci/run.py tests` — runs all `SUITES` serially in-process (`jobs = 1`, preserving backwards compatibility with `tests/test_ci_supervisor.py` and in-process test harnesses).
  - `python3 -B tools/ci/run.py tests --jobs auto` — runs all non-serial `SUITES` with `jobs = default_jobs()` (`min(DEFAULT_MAX_WORKERS, max(1, os.cpu_count() or 2))`), then runs `serial=True` suites sequentially after `confirm_drained(supervisor)`.
  - `python3 -B tools/ci/run.py tests --jobs N` — runs with `1 <= N <= MAX_WORKERS` (`--jobs 1` runs strictly serially in-process).
  - `python3 -B tools/ci/run.py tests --suite INDEX` — targeted worker mode: runs **only** `SUITES[INDEX]` (`0 <= INDEX < len(SUITES)`) in-process under its own `supervise()`, printing `== <name> ==` + suite output and verifying the positive unittest count.
  - `python3 -B tools/ci/run.py quality` — unchanged; passing `--jobs` or `--suite` with `quality` is rejected via `parser.error(...)` (exit 2).
  - Combining `--suite` with `--jobs` is rejected via `parser.error(...)` (exit 2); non-integer (other than `auto`) or out-of-range `--jobs` / `--suite` is rejected via `argparse` custom type validators (exit 2).

#### Pseudocode: Single-suite execution (shared by serial mode and `--suite` worker)
```python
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
    for name in ('python3', 'bash', 'git'):
        tool_required(name, SYSTEM_PATH)
    run_suite(SUITES[index], supervisor)


def tests(supervisor, *, jobs=1):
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

#### Pseudocode: Bounded-pipe worker coordinator (every function Cognitive Complexity `<= 12`)
```python
@dataclass
class ActiveWorker:
    index: int
    suite: Suite
    proc: subprocess.Popen
    pipe_fd: int | None
    output: bytearray
    deadline: float

    def close_pipe(self):
        if self.pipe_fd is not None:
            fd, self.pipe_fd = self.pipe_fd, None
            os.close(fd)


@dataclass(frozen=True)
class WorkerFailure:
    index: int
    output: bytearray
    message: str
    status: int


def default_jobs():
    return min(DEFAULT_MAX_WORKERS, max(1, os.cpu_count() or 2))


def exit_status(code):
    return 128 - code if code < 0 else code


def dispatch_order(parallel_indices):
    # Start known-slow stub_security suites first at t=0; preserve canonical order for all others.
    slow = [index for index in parallel_indices if SUITES[index].stub_security]
    rest = [index for index in parallel_indices if not SUITES[index].stub_security]
    return slow + rest


def worker_environment():
    # Scrubbed 3-key env for worker process (strips PYTHONPATH, PYTHONSTARTUP,
    # PYTHONUSERBASE, PYTHONHOME, GITHUB_TOKEN, BASH_ENV, LD_PRELOAD, HOME, TMPDIR).
    return {'PATH': SYSTEM_PATH, 'LC_ALL': 'C.UTF-8', 'PYTHONDONTWRITEBYTECODE': '1'}


def spawn_worker(python, script_path, index, env, supervisor):
    # Invoke with -B (not -I) so tools/ci/run.py can import sibling tools/ci/supervisor.py;
    # worker_environment() strips all PYTHON* / token / host authority variables.
    suite = SUITES[index]
    read_fd, write_fd = os.pipe()
    try:
        os.set_blocking(read_fd, False)
        supervisor.drained = False
        proc = subprocess.Popen(
            (python, '-B', script_path, 'tests', '--suite', str(index)),
            cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
            stdout=write_fd, stderr=subprocess.STDOUT, start_new_session=True,
        )
    except BaseException:
        os.close(read_fd)
        raise
    finally:
        os.close(write_fd)
    timeout = SECURITY_SUITE_TIMEOUT if suite.stub_security else SUITE_TIMEOUT
    return ActiveWorker(index, suite, proc, read_fd, bytearray(),
                        time.monotonic() + timeout + WORKER_TIMEOUT_SLACK)


def drain_worker_pipe(worker, max_extra):
    added = 0
    while worker.pipe_fd is not None:
        per_worker_left = WORKER_LOG_LIMIT + 1 - len(worker.output)
        limit = min(PIPE_READ_CHUNK, per_worker_left, max_extra - added)
        if limit <= 0:
            break
        try:
            chunk = os.read(worker.pipe_fd, limit)
        except BlockingIOError:
            break
        if not chunk:
            worker.close_pipe()
            break
        worker.output.extend(chunk)
        added += len(chunk)
        if len(worker.output) > WORKER_LOG_LIMIT:
            worker.close_pipe()
            return added, True, False
        if added >= max_extra:
            worker.close_pipe()
            return added, False, True
    return added, False, False


def flush_ready_logs(completed, parallel_indices, next_pos):
    freed = 0
    while next_pos < len(parallel_indices) and parallel_indices[next_pos] in completed:
        data = completed.pop(parallel_indices[next_pos])
        freed += len(data)
        print(data[:WORKER_LOG_LIMIT].decode('utf-8', errors='replace'), end='', flush=True)
        next_pos += 1
    return next_pos, freed


def flush_failure_output(data, exc):
    try:
        print(data[:WORKER_LOG_LIMIT].decode('utf-8', errors='replace'), end='', flush=True)
    except OSError as log_error:
        exc.add_note(f'Failure log could not be reported: {log_error}')


def flush_pending_on_failure(completed, parallel_indices, next_pos, failure, exc):
    while next_pos < len(parallel_indices) and parallel_indices[next_pos] in completed:
        idx = parallel_indices[next_pos]
        flush_failure_output(completed.pop(idx), exc)
        next_pos += 1
    flush_failure_output(failure.output, exc)


def check_active_worker(worker, now, max_extra):
    code = worker.proc.poll()
    added, over_worker, over_total = drain_worker_pipe(worker, max_extra)
    if code is not None:
        worker.close_pipe()
    if over_worker:
        return added, code, WorkerFailure(
            worker.index, worker.output,
            f'Worker log exceeded the {WORKER_LOG_LIMIT}-byte limit: {worker.suite.name}', 1,
        )
    if over_total:
        return added, code, WorkerFailure(
            worker.index, worker.output,
            f'Parallel worker logs exceeded the {TOTAL_LOG_BUDGET}-byte total budget', 1,
        )
    if code is None:
        if now >= worker.deadline:
            return added, None, WorkerFailure(
                worker.index, worker.output,
                f'Worker timed out for {worker.suite.name}', 124,
            )
        return added, None, None
    if code == 0:
        return added, 0, None
    status = exit_status(code)
    return added, code, WorkerFailure(
        worker.index, worker.output,
        f'Suite {worker.suite.name} failed with status {status}', status,
    )


def poll_active_workers(active, completed, total_bytes):
    now = time.monotonic()
    failure = None
    for idx in sorted(active):
        worker = active[idx]
        max_extra = TOTAL_LOG_BUDGET + 1 - total_bytes
        added, code, worker_failure = check_active_worker(worker, now, max_extra)
        total_bytes += added
        if code is not None:
            active.pop(idx)
            if code == 0 and worker_failure is None:
                completed[idx] = worker.output
        if worker_failure is not None and failure is None:
            failure = worker_failure
    return failure, total_bytes


def wait_for_workers(active, pending, jobs):
    # Skip waiting whenever an idle slot can immediately spawn the next pending suite.
    if not active or (pending and len(active) < jobs):
        return
    # select.poll() avoids FD_SETSIZE=1024 limits and wakes immediately on worker output or EOF.
    poller = select.poll()
    count = 0
    for worker in active.values():
        if worker.pipe_fd is not None:
            poller.register(worker.pipe_fd, select.POLLIN)
            count += 1
    if count:
        poller.poll(int(WORKER_POLL_INTERVAL * 1000))
    else:
        time.sleep(WORKER_POLL_INTERVAL)


def confirm_drained(supervisor):
    # Happy-path check without signalling: succeed only when Linux confirms zero
    # live or unreaped children; fail closed if any leaked child exists.
    while True:
        state = supervisor.reap(None, set())
        if state is Children.DRAINED:
            return
        if state is Children.LIVE:
            raise CheckError('Parallel workers exited with live children')


def _signal_or_reap_active(active, signalled):
    for idx in list(active):
        worker = active[idx]
        if worker.proc.poll() is not None:
            active.pop(idx)
        elif worker.proc.pid not in signalled:
            signal_child(worker.proc.pid, signal.SIGTERM)
            signalled.add(worker.proc.pid)


def _finalize_stopped_workers(active, drained):
    for worker in active.values():
        if drained and worker.proc.returncode is None:
            worker.proc.returncode = -signal.SIGKILL
    if drained:
        active.clear()


def stop_workers(active, supervisor):
    if not active and supervisor.drained:
        return
    # Close all active worker pipe read ends BEFORE sending SIGTERM so sibling workers
    # blocked on or filling their stdout pipe in run()'s finally: unwind immediately
    # via EPIPE/BrokenPipeError and delete their /tmp/oc-ci-* scratch dirs cleanly.
    for worker in active.values():
        worker.close_pipe()
    signalled = set()
    deadline = time.monotonic() + WORKER_STOP_GRACE
    while active and time.monotonic() < deadline:
        _signal_or_reap_active(active, signalled)
        if active:
            time.sleep(WORKER_POLL_INTERVAL)
    try:
        supervisor.drain(None)
    finally:
        _finalize_stopped_workers(active, supervisor.drained)


def _cleanup_parallel_failure(active, completed, parallel_indices, next_pos, failure, supervisor, exc):
    try:
        stop_workers(active, supervisor)
    except BaseException as cleanup:
        exc.add_note(f'Worker cleanup could not be verified: {cleanup}')
    if failure is not None:
        flush_pending_on_failure(completed, parallel_indices, next_pos, failure, exc)


def run_parallel_tests(supervisor, jobs):
    for suite in SUITES:
        file_required(suite.path)
    python = tool_required('python3', SYSTEM_PATH)
    script_path = str(Path(__file__).resolve())
    env = worker_environment()
    parallel_indices = [index for index, suite in enumerate(SUITES) if not suite.serial]
    serial_suites = [suite for suite in SUITES if suite.serial]
    pending = deque(dispatch_order(parallel_indices))
    active = {}
    completed = {}
    next_pos = 0
    total_bytes = 0
    failure = None

    try:
        while pending or active:
            supervisor.check_interrupted()
            while pending and len(active) < jobs:
                idx = pending.popleft()
                active[idx] = spawn_worker(python, script_path, idx, env, supervisor)
            failure, total_bytes = poll_active_workers(active, completed, total_bytes)
            if failure is not None:
                raise CheckError(failure.message, status=failure.status)
            next_pos, freed = flush_ready_logs(completed, parallel_indices, next_pos)
            total_bytes -= freed
            wait_for_workers(active, pending, jobs)
        confirm_drained(supervisor)
    except BaseException as exc:
        _cleanup_parallel_failure(active, completed, parallel_indices, next_pos, failure, supervisor, exc)
        raise

    for suite in serial_suites:
        run_suite(suite, supervisor)
```

---

## 3. Trust Boundaries, Failure Modes & Recovery Paths

1. **Fork PR trust boundary (`.github/workflows/pr.yml`):**
   - `tests` (`--jobs auto`) and `quality` remain zero-secret, `contents: read`, `persist-credentials: false`, pinned checkout SHA, independent `GITHUB_SHA` verification.
   - `oc-sandbox / required` stays `permissions: {}` and fails closed unless both `tests` and `quality` report `success`.
   - `concurrency` uses `github.event.pull_request.number || github.run_id` and `cancel-in-progress: ${{ github.event_name == 'pull_request' }}`, preventing cross-PR interference and preventing cancellation of non-PR runs.
2. **Process & scratch isolation (two-layer subreaper):**
   - Coordinator runs under `supervise()` (`PR_SET_CHILD_SUBREAPER = 1`, single-threaded, `SIGINT`/`SIGTERM`/`SIGHUP` latched) and writes zero log files of its own to `/tmp`.
   - `spawn_worker` explicitly sets `supervisor.drained = False` before `subprocess.Popen`.
   - Each worker runs `tools/ci/run.py tests --suite <idx>` with scrubbed 3-key env, `cwd=ROOT`, `start_new_session=True`, `stdin=DEVNULL`, and acquires its own `supervise()` (`PR_SET_CHILD_SUBREAPER = 1`) and its own `0o700` `/tmp/oc-ci-*` scratch.
   - Happy path requires `confirm_drained(supervisor)` to observe `Children.DRAINED` with zero live children (never silently killing leaked descendants); if `Children.LIVE` is observed, it raises `CheckError` and fails closed after draining via `stop_workers`.
   - `serial=True` suites (`tests/test_google_text_relay.py`) execute sequentially via `run_suite(suite, supervisor)` only after `confirm_drained(supervisor)` confirms all parallel workers have exited and cleaned up their `/tmp/oc-ci-*` scratches.
   - If `stop_workers` / `supervisor.drain(None)` fails to prove zero live children, `supervisor.drained` remains `False`, and `supervise()` keeps `PR_SET_CHILD_SUBREAPER` and signal latches intact.
3. **Bounded coordinator capture/print budgets, in-flight kernel pipe bounds & FD bounds:**
   - **Per-worker coordinator budget (`WORKER_LOG_LIMIT = 1 MiB + 64 KiB`):** `drain_worker_pipe` reads non-blocking chunks strictly bounded by `WORKER_LOG_LIMIT + 1 - len(worker.output)`. On capturing `WORKER_LOG_LIMIT + 1` bytes (whether live `code is None` or exited `code == 0`), the coordinator immediately closes `pipe_fd` (discarding any unread kernel-buffered bytes and causing further writes to fail with `EPIPE`/`SIGPIPE`), stops all active workers, prints a bounded preview (`<= WORKER_LOG_LIMIT`), and fails closed.
   - **Aggregate coordinator budget (`TOTAL_LOG_BUDGET = 32 MiB`) & OS-enforced in-flight kernel pipe bounds:** `drain_worker_pipe` also bounds reads by `TOTAL_LOG_BUDGET + 1 - total_bytes`, guaranteeing total captured coordinator memory across all active and queued-unprinted workers never exceeds `32 MiB + 1 byte` (freed immediately when `flush_ready_logs` prints ready prefix outputs). Separately, bytes already written by active workers into Linux kernel pipe buffers before `close_pipe()` are bounded by the OS kernel rather than `spawn_worker` (setting `F_SETPIPE_SZ` before `Popen` would not prevent a worker holding `write_fd` from resizing its own pipe up to `/proc/sys/fs/pipe-max-size`): on Linux x86_64 (`4 KiB` pages), the measured unmodified default via `fcntl.F_GETPIPE_SZ` is `65,536` B per pipe (`256 KiB` at `jobs = 4`, `512 KiB` at `MAX_WORKERS = 8`), while the kernel-enforced unprivileged ceiling `/proc/sys/fs/pipe-max-size` is measured at `1,048,576` B (`1 MiB` per pipe: `<= 4 MiB` at `jobs = 4`, `<= 8 MiB` at `MAX_WORKERS = 8`, further bounded per-UID by `/proc/sys/fs/pipe-user-pages-soft`, measured `16,384` pages = `64 MiB`). All unread kernel-buffered bytes are discarded immediately when `close_pipe()` closes the read end. Multi-file worker scratch under `/tmp/oc-ci-*` remains outside the coordinator output budget and is bounded by per-suite timeouts and scratch cleanup, matching serial `tools/ci/run.py`.
   - **Zero pipe-deadlock guarantee on leaked grandchildren:** Whenever `worker.proc.poll() is not None`, `check_active_worker` drains available non-blocking bytes and immediately calls `worker.close_pipe()` without waiting for EOF; any leaked grandchild holding `write_fd` is caught and failed closed by `confirm_drained(supervisor)`.
   - **Bounded pipe descriptors & deadlock-free shutdown:** At most `jobs` (`<= DEFAULT_MAX_WORKERS = 4` under `--jobs auto`; `<= MAX_WORKERS = 8` maximum) pipe read descriptors are open at once (`os.pipe()` creates `O_CLOEXEC` descriptors; `write_fd` closes in `finally:` on spawn; `read_fd` closes on spawn error, EOF, limit breach, worker exit, and at the top of `stop_workers` **before** sending `SIGTERM` so sibling workers whose stdout pipe is full or whose `run()` `finally:` writes beyond the pipe capacity unwind immediately via `EPIPE`/`BrokenPipeError` and delete their `/tmp/oc-ci-*` scratch directories rather than blocking on a full pipe and being `SIGKILL`ed). Using `select.poll()` avoids `FD_SETSIZE = 1024` limits.
4. **Failure modes handled fail-closed & primary-error preservation:**
   - **Suite exits non-zero / negative signal / fails unittest count / exceeds `MAX_LOG_BYTES`:** Worker exits non-zero (negative return codes normalized to `128 - code`); coordinator raises `CheckError(failure.message, status=failure.status)` strictly **before** calling `flush_ready_logs`, runs `stop_workers` once in `except BaseException:`, flushes any ready prefix logs and `failure.output` via `flush_pending_on_failure`, and exits with the failing status (lowest failing `SUITES` index chosen deterministically when multiple fail in one poll).
   - **Primary failure preservation on stdout I/O errors:** `flush_failure_output` wraps `print(...)` in `try/except OSError` attaching errors via `exc.add_note(...)` without raising, guaranteeing no reporting error can ever replace the primary timeout (`124`), signal (`128 + sig`), or non-zero worker exit status.
   - **Worker hangs beyond outer deadline (`suite_timeout + 30s`):** Coordinator treats it as timeout (`status=124`), stops all active workers once, flushes bounded output, and fails closed.
   - **Coordinator receives `SIGINT`/`SIGTERM`/`SIGHUP`:** Latched by `supervisor.latch`; `supervisor.check_interrupted()` raises `CheckError(status=128+sig)`; `except BaseException:` calls `stop_workers` once (letting workers drain cleanly within `4.0s` before `supervisor.drain(None)`) and exits `128 + sig`.
   - **Spawn failure (`OSError` on `os.pipe`, `os.set_blocking`, or `subprocess.Popen`):** Both pipe descriptors are closed cleanly; `except BaseException:` calls `stop_workers` once.
   - **Missing suite file:** Detected in canonical `SUITES` order before any worker spawns.
5. **Open implementation choices resolved:**
   - **Dispatch vs print order:** Dispatch `stub_security` suites first at `t=0` while printing completed parallel logs in canonical `parallel_indices` order, then run `serial=True` suites sequentially after `confirm_drained(supervisor)`.
   - **Output capture:** Non-blocking `os.pipe()` + `select.poll()` with exact coordinator capture/print budgets (`WORKER_LOG_LIMIT = 1 MiB + 64 KiB`, `TOTAL_LOG_BUDGET = 32 MiB`), separately OS-bounded in-flight kernel pipe capacity (measured Linux `4 KiB`-page default `F_GETPIPE_SZ = 65,536` B; kernel-enforced unprivileged ceiling `/proc/sys/fs/pipe-max-size = 1,048,576` B per pipe, discarded on `close_pipe()`), zero coordinator disk files, and zero `RLIMIT_FSIZE` interference with test suites (`test_sonar_ci.py`, `check_musl_intake.py`).
   - **`--suite` & `--jobs` addressing:** Strict non-negative integer index for `--suite` (`0 <= index < len(SUITES)`), `1..8` or `auto` for `--jobs`, rejected with `quality` or when combined; plain `tests` defaults to `--jobs 1` (`--jobs auto` in `.github/workflows/pr.yml`).
   - **No `supervisor.py` or `test_ci_supervisor.py` edits:** Keep `tools/ci/supervisor.py` and `tests/test_ci_supervisor.py` untouched (PR `#235` seam).

---

## 4. Verification & Test Plan (Gate 2)

1. **Workflow contract tests (`tests/test_ci.py` — new `PrWorkflowTests`):**
   - Assert `.github/workflows/pr.yml` has top-level `permissions: {}`, PR-only non-colliding `concurrency` (`group: ci-pr-${{ github.event.pull_request.number || github.run_id }}`, `cancel-in-progress: ${{ github.event_name == 'pull_request' }}`), `quality` has NO `needs:` key, `tests` invokes `exec python3 -B tools/ci/run.py tests --jobs auto`, `required` has `needs: [tests, quality]` and `if: ${{ always() }}`, pinned 40-hex action SHAs with `# vX.Y.Z` comments, `persist-credentials: false`, `ref: ${{ github.sha }}`, zero `${{` inside `run:` blocks, zero `secrets.`, `[[ "$checked_sha" == "$GITHUB_SHA" ]]` in both `tests` and `quality`, and `[[ "$TESTS_RESULT" == success && "$QUALITY_RESULT" == success ]]` in `required`.
2. **Runner unit & edge tests (`tests/test_ci.py` — `ParallelTests`):**
   - **100.0% statement AND 100.0% branch coverage** of every added line/branch in `tools/ci/run.py` (no `pragma: no cover`), verified via `tools/ci/core_coverage.py` / `coverage_check.py`.
   - CLI argument validation (`tests` default `jobs=1`, `--jobs auto`, `--jobs 1..8`, invalid/0/>`MAX_WORKERS`/`quality --jobs`, `--suite` valid/negative/out-of-range/non-int/`quality --suite`/`--suite --jobs`), plus direct `tests(supervisor, jobs=0)` and `tests(supervisor, jobs=MAX_WORKERS + 1)` calls covering both sides of the range guard.
   - Dispatch order puts `stub_security` first; parallel output flushes strictly in canonical `parallel_indices` order even when workers finish out-of-order; `serial=True` suites run sequentially after `confirm_drained(supervisor)`.
   - Worker invocation verifies `[python, '-B', script_path, 'tests', '--suite', str(idx)]`, `cwd=ROOT`, `start_new_session=True`, `stdin=DEVNULL`, scrubbed 3-key `worker_environment()`, and both pipe FDs closed on spawn error and worker completion.
   - **Coordinator capture/print budget & shutdown cleanup tests:**
     - Live runaway worker exceeding `WORKER_LOG_LIMIT` while still running AND fast-exiting `code == 0` burst worker exceeding `WORKER_LOG_LIMIT`: coordinator captures at most `WORKER_LOG_LIMIT + 1` bytes, closes `pipe_fd` immediately (discarding unread kernel-buffered bytes and halting further writes with `EPIPE`/`SIGPIPE`), stops all active workers via `stop_workers`, prints bounded preview (`<= WORKER_LOG_LIMIT`), and fails closed.
     - Aggregate `TOTAL_LOG_BUDGET` exceeded across active + queued-unprinted buffers (including two concurrent workers where the second hits `limit <= 0` in the same poll loop): coordinator captures at most `TOTAL_LOG_BUDGET + 1` bytes total, closes `pipe_fd` immediately, stops active workers, and fails closed.
     - **Deadlock-free `stop_workers()` regression test (saturated pipe on `SIGTERM`):** Rather than assuming a fixed byte count fills the pipe, verify the live pipe capacity via `fcntl.F_GETPIPE_SZ` (`pipe_sz > 0`) and exercise a genuinely saturated kernel pipe: (a) a worker fills its undrained stdout pipe under `O_NONBLOCK` (bulk chunks until `BlockingIOError`, followed by `1`-byte `os.write(1, b'F')` writes until a `1`-byte write itself raises `BlockingIOError` / `EAGAIN`, proving zero free bytes remain in the pipe buffer because a `1`-byte non-blocking write cannot fail while any space remains), restores blocking mode, and blocks on `os.write(1, ...)` while installing a `SIGTERM` cleanup handler; and (b) in `run_parallel_tests`, an active sibling catching `SIGTERM` writes strictly more than the measured live capacity (`2 * fcntl.fcntl(1, fcntl.F_GETPIPE_SZ)` bytes) in its `finally:` cleanup. In both cases, `stop_workers()` closing `pipe_fd` before sending `SIGTERM` immediately unblocks the worker via `EPIPE`/`BrokenPipeError`, completes graceful cleanup (no `SIGKILL` escalation), and deletes its `/tmp/oc-ci-*` scratch directory cleanly.
     - Leaked grandchild holding pipe `write_fd` open after worker exits `0`: `check_active_worker` closes `pipe_fd` without blocking, and `confirm_drained` detects `Children.LIVE`, drains via `stop_workers`, and fails closed.
     - `wait_for_workers` covers empty/refill early return, `count > 0` (`select.poll()`), and `count == 0` (`time.sleep`) paths.
   - **Primary-failure preservation tests:**
     - Inject `OSError` in `print` during `flush_pending_on_failure` (covering both ready-prefix flushing and `failure.output` flushing) on worker timeout (`124`), signal (`143`), and non-zero exit (`7`) failures; assert the original `CheckError` message and exit status are preserved verbatim with secondary errors in `__notes__`.
   - `supervisor.drained` explicitly cleared to `False` before `Popen`; happy-path `confirm_drained` loops on `REAP_PENDING`, succeeds on `DRAINED`, and raises `CheckError` on `LIVE`; failed `stop_workers` leaves `supervisor.drained == False` and attaches cleanup note.
   - Fail-fast on non-zero exit AND negative signal (`returncode = -9` -> status `137`), lowest-index deterministic selection, `stop_workers` idempotent and called once, `Popen` returncode synced after `drain(None)`, and `SIGINT`/`SIGTERM` interruption during parallel run returning `128 + sig`.
   - Real subprocess end-to-end test invoking `tools/ci/run.py tests --suite <idx>` and a 2-worker parallel run verifying real `PR_SET_CHILD_SUBREAPER` isolation and zero leftover children or `/tmp/oc-ci-*` dirs.
3. **Full local & hosted gates before Gate 2 merge:**
   - `git diff --check`
   - `python3 -B tools/ci/run.py quality`
   - `python3 -B -m unittest discover -s tests -p test_ci.py`, `test_ci_module_edges.py`, `test_ci_toolchain.py`, `test_ci_supervisor.py`, `test_sonar_ci.py`
   - Local parallel stability runs (`--jobs 4` across all host-compatible suites + hosted `ubuntu-24.04` full `SUITES` inventory `--jobs auto` runs at the reviewed baseline — `138` suites at `263c7876` — showing exact before/after wall-clock speedup)
   - Real Podman `bash tests/security.sh` (reporting exact pass/fail count)
   - Coverage verification: 100.0% statements and branches on `tools/ci/run.py`, SonarCloud Quality Gate `OK` (`<= 15` cognitive complexity per function, `<= 13` non-self params, `0` violations).
