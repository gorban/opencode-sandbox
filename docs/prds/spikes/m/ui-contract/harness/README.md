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
  - The paths are `apps/dashboard`, this directory, `docs/prds/spikes/m/ui-contract/WALKTHROUGH.md`
    (a spec compares its 2.2 keyword list with the loader's), and the two spike fixture sources under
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

Only four commands change the checkout, and none mounts it. Each mounts the staged tree
read-only and binds one host-made output directory, a copy of the fixtures, schema or generated
directory, read-write in its place, so the container cannot replace any ancestor. After the container exits,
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
  - `write-validators`: the three `contract/generated/validators-*.ts` files (requests, responses with the error
    frame, events) and `manifest.json`. `write-types`: `contract/generated/types.ts` and `manifest.json`. The names
    are closed, and the manifest lists the generated files and the type names `types.ts` declares; both writers write the same bytes for it. The
    hand-written vendored `contract/ucs2length.ts` is outside `generated/`, in no list and never written.
  - `write-broad-fixture`: the scratch schema of `contract/broad-fixture.ts` and what both generators render from it, under `harness/broad-fixture/`
    (`schema/` and `generated/`; the generated `.ts` files carry `.txt`). The names are closed (fourteen), the output goes through the same host copy-back as the
    other writers (target chain, `lstat`, `O_NOFOLLOW`, exclusive temporary names, the stage binding), and there is no other tool that writes the directory.
  - With `--check` each command runs read-only and fails when a committed file differs from what the generator
    gives, **and when `generated/` holds any file the generators did not write** (a hand-written file, a link, a
    directory, a leftover) or lacks one. `generated/` is outside the Sonar scan, so its contents are a closed set.
    `generated.spec.ts` runs the same check, so `run.sh test` catches drift.
  - A generated file over 1,800,000 bytes is refused by the writer (the Sonar consumer's per-file cap is
    2,000,000, the copy-back cap 4 MiB). `validators-responses.ts` is about 1.5 MB.
  - `test_generated.py` is the hosted-CI-shaped check: standard library only, it reads the committed files and
    asserts the closed set against the manifest (each entry `lstat`ed, so a link or special file is refused), the
    DIGEST pins, the one `../ucs2length` import, the denied patterns (a denylist: it cannot see string concatenation), an
    identifier allowlist (`contract/generated-identifiers.json`, the one list the generator also reads: it blocks new globals
    and shadowing, names only; the list file is checked on every use, so a broad `locals` pattern is refused, and the five fixed groups are pinned to their exact contents in both suites: adding any name,
    `top` and `open` included, takes a change to the JSON and to both), the byte budget and that `types.ts` only declares the names the schema gives (derived by the test from `schema/index.json`, not read from the generated manifest, which only attests). **It proves which files are in `generated/`, not that their bytes came from the generator.**
    It also refuses, outside string literals, the text `constructor`, `prototype` (but for the one read `Object.prototype.hasOwnProperty`),
    `__proto__` and the accessor hooks (as whole tokens: a property `prototype_id` is fine), any assignment to or increment of a member of
    anything but `validate<N>`, `evaluated<N>` and `vErrors`, a destructuring target (`] =`, `} =`), a `for` head Ajv does not write, and any use of
    `Object`, `Array` or `RegExp` other than the pinned `members` of the list (`Object.keys`, `Object.assign`, `Object.freeze`, `Object.create`, the read
    `Object.prototype.hasOwnProperty`, `Array.isArray`, with the arguments of assign, freeze and create pinned, and `new RegExp(`)
    (the loader refuses a schema property named `constructor`, `prototype` or `__proto__`, so generation can never write them). It does not
    prove there is no way to the function constructor: string concatenation is not a pattern it can see, and a browser CSP does not apply under Node
    (specs, a build, a prerender). Any other edit inside generated code, such as a validator body changed to `return true`, or tampering that slips
    past the lexical rules, is caught only by `--check` at the exact head. It refuses an arrow function and a method shorthand, checks every declarator of a
    `const`/`let`/`var`, and pins computed keys (the only bracket accesses are `data[iN]`, `dataN[iN]` and `schemaN.oneOf[N]`; the `for` heads and the loop
    variables are pinned whole). `validateN` can only be a function declaration, none of the five assignable member targets is on a built-in, and every pinned
    right-hand side is compared as the whole statement, not by prefix. Member access and assignment are an allow-list, not a pattern per receiver shape: a `.` is only between a name (or the `]` of a
    pinned bracket) and a name, with no space on either side (so `(data).x`, `{}.x`, `f().x` and `data .x` are refused at the dot), a `[` that follows a
    name, `]`, `)` or `}` is only one of the pinned accesses and follows its name directly, a `function` keyword is only the one signature at the start of a
    line, a bare name is only assigned, compounded or stepped if the module declares it with `let`, `const` or `var` (so never `isNaN`, `undefined`, a
    parameter or the import), `isNaN` and `isFinite` are only called on the input, a label is refused, and so is any character outside printable ASCII
    (outside a string literal). Assignments to and steps of a member chain are found by one left-to-right scan that parses each chain once, so a chain of
    100,000 segments takes a few tens of milliseconds. The structure of the text is read in one pass over its tokens: every `{` is a statement block (after the signature, a `for` head or an `if` at the start of a
    statement, or `else`) or an object literal (after `=`, `[`, `,`, `:` or `||`, the only tokens Ajv writes before one), an object entry is `key: value` or a
    shorthand key (so no computed key, `*`, method, getter, setter or async method can bind a parameter), and a `:` is a ternary's or an object entry's, never a label.
    `RegExp` is written exactly `new RegExp(` and every `RegExp` token is counted, and `$` is a name character everywhere a name is scanned. `bypass.spec.ts` and `test_generated.py` hold both checks to the same payloads. `types.ts` is read as a structure: no `///` directive or `@ts-` pragma, a property only
    inside an open type, a union row only after a union (one may open after `=`, `:` or `Array<`), each name once.
    **A broad scratch schema stands behind these pins**: `broad-fixture/schema/` uses every shape of the portable subset (an inline `items` of every type,
    nested arrays, a `oneOf` and a long `enum` inside an array, long unions as properties, nested closed objects, optional and required properties), and
    `contract/broad.spec.ts` renders it with both generators on every run, checks the output against every rule, compares it with Ajv's interpreter, and
    fails if `broad-fixture/` is stale; `test_generated.py` then checks those committed files with the Python rules. The generated files are stored with `.txt`
    added (`validators-events.ts.txt`), so no scanner or compiler reads them as source, and nothing imports them. To refresh it after a generator change:
    `./run.sh write-broad-fixture` (below). The lexical check pins the forms Ajv emits (including the right-hand sides of
    `propsN`, `evaluatedN` and `validateN.evaluated`, and every use of `funcN`) so a variable cannot be pointed at a built-in by the routes measured, but it
    cannot prove there is no aliasing route: `--check` at the exact head is the control. **Running `write-validators --check` and `write-types --check` at the
    exact head is a written merge condition.** Hosted CI runs this test: `tools/ci/run.py` has a `Suite` entry for it ('UI contract generated code').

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
python3 -I -B -m unittest discover -s docs/prds/spikes/m/ui-contract/harness -p test_generated.py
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
- Hosted CI does not run this harness (the node specs, `run.sh`, `--check`) or `test_copy_back.py`, because the harness is
  draft-only and is removed when the foundation lane owns `package.json`. It does run `test_generated.py`, through the `run.py` Suite
  'UI contract generated code', which needs only the Python standard library and the committed files.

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
docs/prds/spikes/m/ui-contract/harness/run.sh write-validators      # regenerate contract/generated/validators-*.ts
docs/prds/spikes/m/ui-contract/harness/run.sh write-types           # regenerate contract/generated/types.ts
docs/prds/spikes/m/ui-contract/harness/run.sh write-validators --check
docs/prds/spikes/m/ui-contract/harness/run.sh write-types --check
docs/prds/spikes/m/ui-contract/harness/run.sh write-broad-fixture   # regenerate harness/broad-fixture/
docs/prds/spikes/m/ui-contract/harness/run.sh write-broad-fixture --check
```

After a schema change, run `write-schema-index` first: the generators refuse a schema directory whose
`index.json` or `DIGEST` is stale.

Inside the container the staged copy is at `/work/repo` and dependencies at `/work/node_modules`.
Vitest's root is `/work`, so its caches stay out of the source tree.

Pinned dev dependencies: `ajv` 8.20.0 (the walkthrough's checked version), `vitest` and
`@vitest/coverage-v8` 5.1.0, `typescript` 5.9.3, `tsx` 4.23.15, `@types/node` 24.19.3. The
lockfile is reviewed under [prd_f](../../../../prd_f.md) before anything here is promoted.
