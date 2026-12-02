# Draft harness for the Shared UI contract lane

The contract lane drafts `apps/dashboard/src/lib/contract/` and `apps/dashboard/src/lib/fixtures/`
before the foundation lane seeds `apps/dashboard/` ([prd_m3a3 order of work](../../../../prd_m3a3.md#order-of-work)).
Until then there is no `package.json` to run tests with, so this directory holds a temporary one.
It is never shipped. When the base is seeded, the lane asks the foundation lane for these
dev dependencies and deletes this directory in the same change.

`run.sh` runs Node in a digest-pinned `node:24-alpine` Podman container. Tests execute
third-party code, so the container gets as little as possible and SELinux confinement stays on:

- **Source:** the checkout is never mounted.
  - Each run copies only the paths the specs and the generator read into a private 0700
    staging directory under the cache, and mounts that copy read-only with a private SELinux
    label.
  - The paths are `apps/dashboard`, this directory, and the two spike fixture sources under
    `docs/prds/spikes/m/`. `apps/dashboard` includes the hand-written corpus,
    `src/lib/fixtures/conformance/`, which `test_run_stage.sh` proves is staged, tracked and untracked
    files alike; no writer ever writes there (see `copy_back.py` below).
  - The copy holds tracked files and untracked files that are not ignored, and never `.git`.
  - The run exits non-zero before Podman starts, and never skips or follows, for each of these among
    the staged files: a symlink (committed, untracked, or a tracked file turned into one), a symlink
    as any parent directory or as a staged root (even one whose own name is ignored), a mode-120000
    index entry, and an existing entry that is not a regular file (for example a directory where a
    file is listed).
  - Three cases pass without a report, and none can carry bytes in: an untracked FIFO or other special
    file (git does not list it, so it is never staged), a gitlink with no directory, and a tracked
    file that has been deleted (rsync ignores a missing source).
  - The check runs again after the copy, so a link still present after the copy is refused. A parent
    directory swapped to a link and back during the copy is not detected. That is an accepted
    residual: anything able to do it can already write the checkout, and the bytes it brings in
    still face every spec. `contract/line-endings.spec.ts` refuses a CR byte in `contract/`,
    `fixtures/` and both spike source directories, and `schema-index.spec.ts` checks the committed
    `index.json` and `DIGEST`.
  - Untracked files elsewhere in the checkout are not visible.
- **Dependency cache:** mounted as an overlay, so anything written there is discarded.
- **Container:** `HOME` and `/tmp` are `nosuid,nodev,noexec` tmpfs, and the root filesystem is
  read-only. Every capability is dropped, `no-new-privileges` is set, process count and memory
  are capped, and the host proxy is not passed in.
- **Install:** `run.sh install` runs `npm ci --ignore-scripts` of the committed lockfile into a
  cache outside the repository (`$OC_UIC_CACHE`, default `~/.cache/oc-ui-contract-harness`).
  - It is the only step with network access, and the host's npm configuration is never read.
  - Every other command fails if the cache is missing or stale. It never installs implicitly.

Only two commands change the checkout, and neither mounts it. Each mounts the staged tree
read-only and binds one host-made output directory, a copy of the fixtures or schema directory,
read-write in its place, so the container cannot replace any ancestor. After the container exits,
`copy_back.py` runs on the host with `python3 -I -B`. It treats the output as hostile:

- It walks the output without following links and makes every entry owner-readable, so nothing
  can hide below an unreadable directory.
- Before anything else it refuses a target directory, or any directory from the repository root down
  to it, that is a symlink or not a directory. Only then are targets checked below it.
  That chain is checked once, before writing. A directory above the target swapped for a link between
  that check and the writes is not re-checked: an accepted residual, since anything able to do that can
  already write the checkout.
- It refuses any entry that is not a regular file or a directory, any file with more than one
  link, and output beyond 4,096 entries, 4 MiB per file or 64 MiB in total.
- It reads only the expected files, each opened with `O_NOFOLLOW`:
  - `write-fixtures`: `manifest.json` and the files it lists, each name checked against the
    fixture path rule. Files the previous manifest listed and the new one does not are deleted.
    `conformance/` and tool configuration names are never written or deleted.
  - `write-schema-index`: `schema/index.json` and `schema/DIGEST`. With `--check` the command runs
    read-only.

Stale staging directories from killed runs are found by `flock` on each stage's lock file and
removed at start. `copy_back.py` refuses unless the stage's lock is held and its own inherited fd 9 is
that lock file (same device and inode) and is the descriptor that holds the lock (a `LOCK_EX|LOCK_NB`
on fd 9 succeeds only through the open file description that already holds it), so it runs only for the
`run.sh` that holds the stage, not for any other live run or for a process that merely opened the file.
`run.sh` checks only that fd 9 is the same file (`-ef`) before it calls it; the lock itself is
`copy_back.py`'s check.

`test_copy_back.py` holds adversarial tests for the copy-back. Run it with:

```bash
python3 -I -B -m unittest discover -s docs/prds/spikes/m/ui-contract/harness -p test_copy_back.py
```

`test_run_stage.sh` checks that refusal, and the refusal of a symlinked `package.json` or
`package-lock.json` by `install`, in a scratch repository under `$TMPDIR` (else `~/.cache`), with a
stub in place of Podman and a scratch dependency cache, so no container starts and nothing is installed. To run it
against another copy of `run.sh`, pass its path:

```bash
docs/prds/spikes/m/ui-contract/harness/test_run_stage.sh [path/to/run.sh]
```

Known limits:

- The writable output directory has no size quota. Third-party code in `write-schema-index` could
  fill the cache filesystem until the run ends; `copy_back.py` still refuses oversized output.
- Hosted CI does not run this harness or `test_copy_back.py`, because the harness is draft-only and
  is removed when the foundation lane owns `package.json`.

```bash
docs/prds/spikes/m/ui-contract/harness/run.sh install              # once, and after a lockfile change
docs/prds/spikes/m/ui-contract/harness/run.sh test                 # all specs
docs/prds/spikes/m/ui-contract/harness/run.sh test contract/parse  # specs matching a filter
docs/prds/spikes/m/ui-contract/harness/run.sh cover                # 100% line, branch, function, statement gate
docs/prds/spikes/m/ui-contract/harness/run.sh cover contract/parse \
  --coverage.include='repo/apps/dashboard/src/lib/contract/parse.ts'
docs/prds/spikes/m/ui-contract/harness/run.sh typecheck
docs/prds/spikes/m/ui-contract/harness/run.sh exec <command>      # read-only, no network
docs/prds/spikes/m/ui-contract/harness/run.sh write-fixtures       # regenerate apps/dashboard/src/lib/fixtures
docs/prds/spikes/m/ui-contract/harness/run.sh write-schema-index   # regenerate index.json and DIGEST
docs/prds/spikes/m/ui-contract/harness/run.sh write-schema-index --check
```

Inside the container the staged copy is at `/work/repo` and dependencies at `/work/node_modules`.
Vitest's root is `/work`, so its caches stay out of the source tree.

Pinned dev dependencies: `ajv` 8.20.0 (the walkthrough's checked version), `vitest` and
`@vitest/coverage-v8` 5.1.0, `typescript` 5.9.3, `tsx` 4.23.15, `@types/node` 24.19.3. The
lockfile is reviewed under [prd_f](../../../../prd_f.md) before anything here is promoted.
