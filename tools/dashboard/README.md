# tools/dashboard

The tooling around `apps/dashboard`: pins, the Node toolchain, the boxes that run package code, the
launcher for the Svelte MCP server, the gates that judge pull requests, and the two workflows that run
the gates. Everything here is standard-library Python run as `/usr/bin/python3 -I -B`, plus one
JavaScript preload. Nothing is imported from `tools/ci/`.

To run a box, a relay, an image build or a Podman command, `box.py`, `generate.py` and the docs refresh must
be able to signal a process group through a descriptor: Linux 6.9 or newer, and no call filter (seccomp) that
blocks `pidfd_open` or `pidfd_send_signal`. They try it first and refuse before they start any of these.
Commands that start nothing work without it.

Do not start a host agent session in a clone under the sandbox directory (`~/opencode-sandbox`).
The launcher and the gates refuse to run from there, but a refusal inside an agent-writable file is a
guard against an easy mistake, not a control.

## What is here

| File | Purpose |
|---|---|
| `toolchain.py` | Node pin (`mise.toml`, `mise.lock`), `validate`, `provision`, `lock`, `relock-check`, `clean`, `verify-node`, `ci-notices`. |
| `supervisor.py` | Whole-tree process supervision used by `provision`. Copied from `tools/ci/supervisor.py`. |
| `treehash.py` | Canonical tree hash used to verify images and trees. Never follows a link. |
| `images.py`, `images.lock`, `images/` | The userspace and browsers images and their locks. |
| `box.py`, `egress.py`, `egress-shim.mjs`, `containers.conf` | The one Podman argv builder, the MCP launcher (`mcp`, `mcp-cli`), `image`, `run`, `canary`, `refresh-docs`, and the confined Placement 4-D `oc_egress` relay (`registries-only`). |
| `generator-fetch.mjs` | Pinned zero-dependency in-box fetcher for `box.py generator-cache` (`sv@1.7.1`, `@sveltejs/sv-utils@1.1.4`, and their full packuments over the confined relay; verified on the host before atomic handover). |
| `mcp_filter.py`, `svelte-docs-preload.mjs` | The stdio filter between the client and the MCP server, and the preload that serves the committed docs. |
| `svelte_docs.py` | Refresh, re-derivation, `check` and `compare` for the docs snapshot (`apps/dashboard/svelte-docs/`). |
| `lock_review.py`, `review-policy.json` | Pre-install review of `package-lock.json` and its stamp. |
| `gate.py` | The seven judges of a pull request (`agent-config`, `exact-pins`, `workflow-pin`, `register`, `svelte-docs`, `plan`, `lock-review`) plus `tree-inventory`, `workflow-template` and `plan --toolchain-changed`. |
| `dashboard.yml.template`, `dashboard-trusted.yml.template` | The two workflows with the action SHA and version comment masked (`gate.py workflow-template --source FILE --out FILE`). `gate.py workflow-pin` holds each workflow to its template; a change to a workflow lands as a tools change to the template first. |
| `sonar-analysis.yml.template` | The pinned copy of the consumer workflow `.github/workflows/sonar-analysis.yml`, kept equal to it. |
| `ci-images-mirror.yml.template` | The pinned copy of the CI image mirror workflow `.github/workflows/ci-images-mirror.yml`, kept equal to it. |
| `tests/` | `unittest` suites, one file per module. `tests/run.py` runs them all. |

`register` also accepts one explicit state before the generator has been seeded: `apps/dashboard/` holds only regular files that a lane owns (`src-tauri/`, and
`src/routes/` and `src/lib/` except the generator's own `+layout.*`, `+page.svelte` and `src/lib/index.ts`), none of them a dot file or a config file, and none of
`GENERATOR.md`, `GENERATOR.manifest`, `DEVIATIONS.md`, `package.json` or a lockfile exists. Anything else without the generator's records, or only some of them, stays red; once
`GENERATOR.manifest` exists every rule applies unchanged. Under `apps/dashboard` a `node_modules` path component at any depth, and a manifest or lockfile name (`package.json`, a lockfile, `pnpm-workspace.yaml`, `.npmrc` and the like) below the app root, are refused in both states of `register` and by `exact-pins`: a committed copy of a package would be resolved by a bare import outside the lockfile and the lock review. `package.yaml`, `package.json5`, `bunfig.toml`, `deno.json` and `deno.jsonc` are refused at any depth under `apps/dashboard`, the app root included. `exact-pins` refuses a `node_modules` path component anywhere in the repository tree, and both judges refuse a `tsconfig` or `jsconfig` file (`tsconfig.json`, `jsconfig.json`, `tsconfig.*.json`) below the app root, because its `paths` setting can redirect an import; the generated root `tsconfig.json` is allowed. The pre-seed state also requires mode 100644 for every lane file and compares dot and config names without regard to case.

The workflows are `.github/workflows/dashboard.yml` (on `pull_request`; jobs `gate`, `toolchain-changed`,
`policy-changed`, `checks`, `required`) and `.github/workflows/dashboard-trusted.yml` (on `pull_request_target`, option D).

`.github/workflows/sonar-analysis.yml` is held byte for byte to the copy `tools/dashboard/sonar-analysis.yml.template`, or while a change is in flight to
`tools/dashboard/sonar-analysis.yml.template.next`, that main's gate carries. Any other content, a mode other than 100644, a symlink, a deletion or a rename is red, and so is any
change to an action pin in it. A change to the file is therefore two pull requests: a tools change that adds the new content as `.template.next`, then the workflow change that equals
it. `workflow_run` is admitted for that file only, in the shape of main's file: it watches the one workflow `oc-sandbox sonar coverage` on `completed`, and it has a `workflow_dispatch` trigger with exactly two declared inputs (`producer_run` and `attempt`) and no other trigger; its top-level `permissions` is `{}`; only the `retry` job has a write, `actions: write` beside `pull-requests: read`, with no checkout and no action, and it may run only a read of the pull request and the dispatch of this workflow on `main` (`--ref main`); only the `scan` job has the environment and `secrets.SONAR_TOKEN`. The workflow name `oc-sandbox sonar coverage`, which it listens for, may be carried only by `.github/workflows/sonar-coverage.yml`,
and that file must carry exactly it. A `workflow_run` trigger in any other workflow is red, and the control-name, `checks` and `statuses` rules apply to both files as to any other
workflow. The current pinned copy `tools/dashboard/sonar-analysis.yml.template` cannot be deleted, and both pinned copies are held to printable ASCII and line feeds, like the
workflow they become.

No workflow other than `sonar-analysis.yml` may name an environment or a secret: a key `environment` or `secrets` at any depth, or an expression that names the `secrets` or
`environment` context, in any spelling, is red. The trigger names and the `on` key are compared after case folding, so `On:`, `Pull_Request_Target:` and `WORKFLOW_RUN:` are the
reserved triggers. A job-level permission of every editable workflow is `read` or `none`; the only writes are the CodeQL job's `security-events: write` in `ci-baselines.yml` and the `retry` job's `actions: write` in `sonar-analysis.yml`, both listed in
`tools/dashboard/gate.py`, and a new write is added to that list in a tools change first.

The code that `sonar-analysis.yml` runs from main's checkout is pinned the same way: `tools/ci/sonar_ci.py` and every file under `tools/ci/` that it imports or names (today `sonar_checkout.py`,
`sonar_cloud.py`, `sonar_coverage.py`, `sonar_exec.py`, `sonar_http.py`, `sonar_publish.py`, `sonar_sandbox.py`, `sonar_state.py`, `sonar_c.py`, `sonar_go.py`, `sonar_js.py`, `sonar_r5_python_copy.py`,
`sonar_r5_roles.py`, `sonar_r5_source.py`, `sonar_r5_stage.py`, `core_coverage.py` and `sonar-project.properties` under
`tools/ci/`) is held to the table of sha256 and mode in `tools/dashboard/gate.py`. Any other content, mode, a symlink, a deletion or a rename of a pinned file is red, and so is a file under `tools/ci/` that the code reaches and the table does not list. The gate follows and pins only files under `tools/ci/`. The external references, including measured sources, reviewed assets and fixed coverage exclusions, are listed and decided in `tests/test_gate_round21.py`. A change to a pinned file is two pull requests: a tools change that adds the new version to the table, then the change to the file.
The advisory `toolchain-changed` job also names a pinned code file that changes and a change to the table in `gate.py`.
The whole listing of `tools/ci/` is pinned as well: the table `SONAR_CI_LISTING` in `tools/dashboard/gate.py` holds every path that may exist under `tools/ci/`, at any depth, with its
type (file, symlink or submodule). A path that is not listed or has another type is red, and so is a path there whose name is a standard-library module, a module the pinned code imports
or the name of a pinned file in any form, even if it is listed; the pinned files themselves are exempt from that name rule (they must still be listed with their type and have the pinned hash). Adding a path is two pull requests: a tools change that lists it, then the file. `coverage_check.py` (new on `main`, run by `ci-baselines.yml`) is in the listing and is not among the pinned code. `gate.py sonar-pins --dir .` prints both
tables, the hashes and the listing, for the tree.

## Running the tests

```
/usr/bin/python3 -I -B tools/dashboard/tests/run.py
/usr/bin/python3 -I -B -m unittest discover -s tools/dashboard/tests -t .
```

A test that needs Podman is skipped unless `OC_DASHBOARD_PODMAN=1`; with it set the test is a real-Podman
probe that creates and removes its own containers. Tests that could reach real state use a scratch `HOME`.

The native run (`tests/run.py`, as CI runs it) is authoritative for the check that no test leaves a child process behind: in the test
container Python is PID 1 and silently reaps any finished orphan, so a child that a test forgot to wait for is only reported natively.

## The box rules

Package code (npm scripts, Vite, Vitest, `svelte-kit sync`, the MCP server) runs only in a throwaway
rootless Podman container started by `box.py`, never on the host.

- One argv builder. A closed set of flags; anything else is refused before Podman starts:
  `--rm --pull=never --cap-drop=all --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,size=2g
  --pids-limit 1024 --memory 4g --http-proxy=false --no-hosts --stop-signal=SIGTERM --stop-timeout=10`, with `HOME=/tmp/home`, a fixed `PATH` and a
  few fixed variables. No host environment, no `NODE_OPTIONS`.
- The image is chosen by its local 64-hex ID, never by a tag. `box.py image verify userspace|browsers` checks an image against `images.lock` (package set, three `InRelease` hashes, tree
  hash). `box.py image build userspace|browsers` runs directly on the host (refused at entry before provisioning if invoked from inside a distrobox via `distrobox-host-exec`) so `box.py` can pass the `--network=none` build shim's pinned namespace descriptor directly to Podman via `pass_fds` (`--network=ns:/proc/self/fd/<fd>`) through a per-session confined Placement 4-D `oc_egress` relay (`registries-only` allowlist), with `images.CanaryListener` guarding against any host reachability. Direct calls to `images.build` default to `--network=none --pull=never`; its commands that need no Podman are `build-args KIND`, `check-record KIND FILE` and `lock-check`.
- Network is `--network=none` for every box in `box.STEPS`. Relayed steps (`resolve`, `refresh-install`, `canary-relay`) stay `--network=none` and reach only their closed per-step registry allowlist through a per-session confined Placement 4-D `oc_egress` relay over a mounted Unix socket (`/run/egress/relay.sock`) and pinned Node loopback shim (`/opt/egress-shim/launch.mjs`), sharing a per-session SELinux MCS pair and socket-family seccomp profile. `box.py image build` uses a `--network=none` shim container whose recorded `SandboxKey` (`--network=ns:<recorded>`) is the only non-`none` build network the guard admits. Direct pasta, `host`, `bridge`, `slirp4netns`, `canary-pasta`, `pull`, and unrecorded `ns:` networks remain refused with one message; no flag or environment variable re-enables them.
- Mounts come from a closed list: the repository only as `:O` (writes vanish), never `:z` or `:Z`; the
  persistent Node root as `:ro,z`; a per-session run directory `:ro,Z`. Never `HOME`, `~/.npmrc`, `~/.ssh`,
  a socket, the runtime directory or the sandbox directory.
- Every npm call carries `--workspaces=false` and runs in a scratch directory that holds copies of
  `package.json`, `.npmrc` and the lock only, so no parent manifest can change what npm installs.
- The host command is started as `PATH=/usr/bin:/bin /usr/bin/distrobox-host-exec /usr/bin/env -i ... /usr/bin/podman`
  (no bare command names, an environment allowlist). Outside a distrobox it calls `/usr/bin/podman` directly.
- `box.py` refuses to run from inside the sandbox directory (found through the password database and through
  `$HOME/opencode-sandbox`).

## Podman safety

Nothing under `tools/dashboard/` (code, tests, test support) may run a host command that can affect a container, pod, image,
volume, store or file it did not create itself. (On 2026-11-29 a test's cleanup ran `podman rm -f -a` against the real store
after its scratch-storage patch had been undone, and removed 425 containers.)

- Every host command is built by `box.host_command` (or `box.podman_run`, which calls it, or `box.git_writer_command`) and started by
  `box.run_command` or `box.spawn`; both judge the command with `box.podman_guard` first, argv and environment, so a hand-built
  `HostCommand` is judged too. The guard is an allowlist and trusts only constants bound at import: it reads no patchable name.
- Podman: the `env -i NAME=value ... /usr/bin/podman` form with the runner's exact environment; subcommands `rm`, `rmi`, `create`,
  `run`, `start`, `init`, `build`, `pull` (by `name@sha256:` only), `tag`, `commit`, `unshare` and read-only `info`, `ps`, `inspect`,
  `image inspect|exists|ls`, `images`. Refused: `-a`/`--all`/`--latest`/`-l` and every cluster holding them, every `prune`, all
  `system` commands, a removal with no target or with `--filter`, `rmi` with any option (never `--force`), and every target that
  is not a container (name or full ID) that Podman confirmed this process created, or an image (ID or tag) that a build or
  commit of this process made. Names carry a random 128-bit suffix (`box.probe_name`), never a process ID; tags likewise
  (`box.probe_tag`); the production tags are never removed. Names and IDs are recorded only after Podman answered the create.
- `run` and `create` are judged against box.py's step table (`STEPS`, its mount slots) or, for a probe, against mounts of scratch
  directories this process made (`box.make_scratch_dir`, `/tmp/oc-box-real-*` or `/tmp/oc-box-scratch-*`, recorded with their
  device and inode, no link on the way): never the home, a store, a socket, `/` or a Podman volume; options `ro`, `rw`, `z`, `Z`,
  `O` only; `--cap-drop=all`, `--pull=never`, `--security-opt no-new-privileges`, and the `none` network only.
- `--root`, `--runroot`, `--tmpdir` and the other storage, remote and connection options are refused, except on a call marked
  `scratch=True` that carries `--root` and `--runroot` literally below a scratch directory. Pass the flags in the argv you build;
  never inject them with a patch.
- `podman unshare` runs only `image mount|unmount <id>` and three pinned programs passed as `-c CODE` whose sha256 is a constant:
  the canary listener, the tree hasher and the remover of a scratch directory (`box.remove_scratch_tree`, which checks the
  directory again on the host side by device and inode, and stops at a directory on another device).
- Every other process starts through the same guarded executor: `box.start` (Popen) and `box.run_program` (subprocess.run, with its own
  timeout). Only `box.py` and the byte-pinned `supervisor.py` import the process module. The executor is an allowlist, a closed table of
  absolute program paths, each with its own argv grammar (`box.check_program`): `/usr/bin/git` (below); `/usr/bin/python3 -I -B` running
  `-c CODE` whose sha256 is a constant of box.py (the tree hasher, the canary listener, toolchain.py's file-size limiter) or one of the lane's
  own files (`tools/dashboard/*.py`, `tests/helpers/*.py`: hashed by the first process that imported box.py and again at the start; a child
  inherits that list through `OC_DASHBOARD_ENTRIES`, which can only NARROW the child's own build of the two directories (an entry stays only with
  the same path and hash; a latched process only), so a file written later or anywhere else is never run, by any process; the helpers take no root from their arguments: each derives it from its own file and asks `box.lane_root()`, and its row fixes its
  exact argv); `/usr/bin/sh` and `/usr/bin/bash` only as `-n -c TEXT` (parse only) or `-c TEXT` with a sha256 listed in
  `box.SHELL_PINS`; `/usr/bin/sleep N`; `/usr/bin/grep -E PATTERN` (stdin); `dpkg-query`; toolchain.py's one `gpg --verify` form, its one
  bounded `curl` form, the pinned mise binary (sha256) with its five subcommands, only for the `project` directory toolchain.py prepared in its
  scratch directory (the committed `mise.toml` byte for byte, which has no hooks, env sources or tasks), and `node|npm --version` only for a Node
  root that `box.verify_node_root` (called by `toolchain.probe_versions` and nothing else) verified in this process. There are no generic wrappers
  (timeout, nice, find, flock, xargs, env, busctl, systemctl, sh or bash with free code), no runtime registration of code, and no engine or
  wrapper word in any argument. `mcp_filter.py` launches only `/usr/bin/python3 -I -B <file of tests/helpers>`.
- The table is applied **per caller**: the rows above belong to the part of the lane whose code asked (`gate`, `svelte_docs`, `toolchain`, `mcp_filter`,
  `generate`, `box`, `tests`), which `box.check_program` reads from the stack (the file of the code that called), never from an argument. toolchain.py
  starts mise, the curl limiter, gpg and node, nothing else; gate.py git and lock_review.py (and its stand-in); mcp_filter.py a probe server; svelte_docs.py git;
  the rest belongs to the tests (a tests frame on the stack adds the tests' rows, which a test could start itself). A row of one caller is refused from
  another. `toolchain.run` hands the byte-pinned supervisor `box.child_env(env)`: the latch variables and the list of lane files are forced into the child's
  environment, as for every other start, and mise is started only in toolchain.py's own environment (`MISE_NO_HOOKS`, `MISE_NO_ENV`, `MISE_PARANOID`,
  `MISE_CEILING_PATHS` the scratch directory, the one config file name, one empty global and system config, nothing else).
- No code outside box.py (and the two files that set the latch before box.py is imported) builds or passes an `OC_DASHBOARD_` name in an environment.
- **Exact types.** Every argv word, environment name and value, and `cwd` is an exact `str` (`type(x) is str`) in the guard, `box.start`, `box.supervised_start`
  and `child_env` (Popen encodes a word with the word's own `encode()`, so a subclass would be judged by its text and run as whatever it returns); the hook refuses a start
  event that carries a `str` or `bytes` subclass, and compares the event's environment with a snapshot of its contents taken when the window opened. The scan fails a class that
  subclasses `str`, `bytes`, `os.PathLike` or `UserString`, and any use of `gc` (`get_objects`, `get_referrers`) outside box.py.
- **The audit hook.** box.py installs `sys.addaudithook` when it is imported (it cannot be removed): every audit event that starts a process or loads
  native code to do it (`subprocess.Popen`, `os.system`, `os.exec*`, `os.posix_spawn`, `os.spawn*`, `os.fork`, `os.forkpty`, `pty.spawn`,
  `_posixsubprocess.fork_exec`, every `ctypes.*` event) is refused in that process unless it comes from the executor's own code: the Python frame that
  issued it, once the standard library's `subprocess` frames are passed over, must be **`box.start`'s code object** (or the byte-pinned supervisor's
  `execute` inside `box.supervised_start(command, env)`), by identity, in a thread that entered that window, and the event's own arguments must be exactly the
  window's: the judged argv (equal) and the very environment object built for it (identity). `supervised_start` is entered by `toolchain.run` only (its code
  object), judges `command` with `check_program` for that caller and builds the child environment itself (`with box.supervised_start(command, env) as child:`
  then `supervisor.execute(command, env=child, ...)`; the scan ties the `execute` to that same argv expression and that `child`). The token lives only in the hook's closure (no attribute of
  `sys` or of any module); a finalizer, a signal handler, a `preexec_fn` or any other code that runs inside the window is not that frame. ctypes is allowed
  for one caller only: the supervisor's own `prctl` function (its code object; the supervisor calls it itself in `supervise()`, which box.py cannot move).
  A second copy of box.py in a process is refused (a script answers for `tools.dashboard.box`). **`box.start` takes only** `stdin`, `stdout`, `stderr`, `cwd`
  (an absolute directory, no link), `text`, `encoding`, `errors`, `start_new_session`, `close_fds=True` and `bufsize=0` (run_oneshot's unbuffered pipes):
  `executable`, `shell`, `preexec_fn`, `pass_fds`, `user`, `group`, `umask`, `process_group`, `restore_signals` and the rest are refused, and the scan
  fails any other keyword on a runner call. So every process start from Python in a lane process goes through the executor, whatever code issued it and
  whether the scan read that code (an archive on `sys.path`, a stray `.pyc` or `.so`). The scan is the second line:
  `sys.path` is written only with a root derived from the file's own `__file__`, `zipimport` is banned, nothing reads a private name of `sys` or writes
  one of its attributes, and a test asserts that `tools/dashboard` holds no importable file but `.py` source (no `.zip`, `.egg`, `.whl`, `.pth`, `.so`, `.pyc`,
  `__pycache__`, link). Code whose file is relative, is not an existing regular file (a member of an archive, a string) or is looked at under another name is
  an **unknown caller**, which the executor judges for no row; what a code object is is decided by the object, never remembered by its file name.
- git runs only as `/usr/bin/git` in the shape `box.git_argv` builds (`-c core.hooksPath=/dev/null -c core.fsmonitor=false
  -c core.pager=cat`, `-C repo`, `--no-pager`, the fixed environment with `GIT_ATTR_NOSYSTEM=1`) with a reader subcommand
  (`rev-parse`, `merge-base`, `ls-tree`, `ls-files`, `cat-file`, `fetch` of https github, never `status`). The repository is the
  repository root, a checkout a gate registered with `box.git_subject` (read only, never the sandbox home), or a scratch directory. The writer
  subcommands (`init`, `add`, `commit`, ...) run only in scratch repositories through `box.git_writer_command`/`box.run_git_writer`.
- Networks: `none` only for every `run`, `create` and step container (except the exact guard-verified confined Placement 4-D `oc_egress` relay create argv), and for `build` either `--network=none` or `--network=ns:<recorded>` referencing a running `--network=none` build egress shim container created by this process (`box.record_build_netns`), and a call must NAME it: exactly one `--network` word on every `run`, `create` and `build` (a call that names no network, or two, is refused). The committed `containers.conf` and `containers-build.conf` both pin `netns = "none"`, so the default of a call that omits the word is no network either (the two files are pinned by `box.CONF_SHA256` and `box.BUILD_CONF_SHA256`). Every other network word (pasta in any form, `host`, `bridge`, an unrecorded `ns:`, a `--net` alias, two words) is refused with the one message; so is a build that carries any unrecorded network, by `host_command`, by the host runner and by the guard itself. There is no fixture, flag or environment variable that admits another network.
  A repeated single-value option (`--pull=never --pull=always`, `-m` and `--memory`, `-f` and `--file`) is refused for every subcommand because Podman lets the last one win; only the list options repeat (environment, mounts, labels, tmpfs, security options, dropped capabilities, build arguments, tags, commit changes, `ps` and `images` filters). `--http-proxy` is `--http-proxy=false` and `--read-only` is never `false` on a generic run. `pull` is refused like every networked step; `load`, `import`, `search`, `manifest`, `push` and the rest that fetch or bring an image from outside are not commands this lane runs. A `--file` whose name ends in `.in` (any case) is refused: Podman runs such a file through `cpp`.
  A build's image ID is read from `--iidfile` only.
- A build reads its Containerfile from one file (`--file PATH`), never from stdin, and the guard reads that file before the build starts and refuses it fail-closed, in
  the text and not in a copy of the builder's parser: a file that is not UTF-8 or has a byte-order mark or another control, format or line-separator character; the words
  `--network` and `--security` anywhere (any case, also split by a line continuation: a RUN option of either is not bound by the build's own `--network=none`); an empty
  line right after a line-continuation backslash; a parser directive (`# syntax=`, `# escape=`); a link or a file over 1 MiB. On top of that, with the guard's best parse,
  which reads one physical line as one instruction (a line continuation is refused outside the body of a `RUN [--mount=...] <<'TAG'` heredoc, where the committed files
  use them; that single-quoted `RUN` form is the only heredoc there is: any other `<<` is refused, a body ends only at a line exactly equal to its tag, and the end of the
  file inside a body is refused): an `ADD` or a `COPY` of a URL or git source (`scheme://`, `git@`, `.git`, `--checksum`, `--keep-git-dir`, or a variable), or with a
  backslash or in the JSON (bracket) form (the builder decodes escapes such as `\/` before it fetches), a `FROM` that is not `scratch`, an earlier stage or an image
  pinned by digest (or a local image ID), a `COPY --from` that is not an earlier stage (a number is ASCII digits without a leading zero and below the current stage's, and
  a stage name is `[a-z][a-z0-9_.-]*`), and a `RUN` option other than `--mount`. Text that is not ASCII is refused before it is parsed (both committed
  Containerfiles are ASCII; the builder and a parser written in Python disagree about Unicode spaces), and every blank and pattern of the parse is ASCII. `ADD` is refused
  whole: it fetches remote and git sources and decodes quotes, escapes and JSON before it decides what a source is, and the committed Containerfiles use none. A `COPY` is
  plain: the closed options `--from` (an earlier stage), `--chown`, `--chmod`, `--link`, `--parents` and `--exclude`, each `--name=value` with a plain value (the two flags may
  be bare), then relative sources and one destination of letters, digits and `_ . / -` (the destination may start with one `/`), with no `..`, quote, `$`, backslash, bracket,
  `:`, wildcard or other character the builder could decode. The only `--mount` accepted is the one the committed Containerfile uses,
  `--mount=type=bind,from=<an earlier stage>,source=/,target=/ctx,ro`, with nothing else, a separate `--mount` word refused and no second option. images.py's Containerfiles pass. The file is read once by the guard and once by Podman: a process of the same user that swaps it in between is outside what the
  guard can see.
- No file outside `tests/` imports anything from `tests/`, reads an attribute `tests`, names `tools.dashboard.tests` in a string, or imports `pydoc`, `mock` or `unittest` (scan tests).
- A test that needs a fake host uses `box.fake_host` (the one fixture: scripts that are exactly one of `box.FAKE_TEMPLATES` (sha256 of the
  text with scratch paths put back to `@P@`), in scratch directories of this process, recorded by device and inode and judged again at every
  start; the code they run is one of box.py's pinned hashes) and `box.isolated_registry` (a registry of its own); it never patches
  the guard, what it trusts, `PODMAN` or the executor.
- A path is judged against the scratch directories recorded by the process that starts the command (or reads the path): a test that isolates the registry
  (`box_support.Scratch`) puts what its children read into its own scratch directory, not into one made before the isolation.
- **A child takes over the scratch directories its parent made and vouched for it, and only those.** `box.child_env` and `box.start` put the scratch
  directories THIS process made into the child's environment (`OC_DASHBOARD_SCRATCH`: a fresh nonce and the list), replacing whatever the caller passed, and
  right after starting a child that is `python3 -I -B <lane file>` (the only kind that imports box.py) write a voucher `.oc-box-child-<child pid>` holding the
  nonce into each listed directory, through a descriptor opened with O_NOFOLLOW|O_DIRECTORY and compared with the recorded device and inode (a directory
  swapped for a link or another directory is not written into); vouchers of dead processes are swept, and the voucher is removed when the child is waited
  on. A child, when box.py is imported, keeps an entry only if its name is exactly `/tmp/oc-box-(real|scratch)-*` (normalised, directly below the plain
  `/tmp`), it is a real directory (no link) of the user with no group or other access, the very directory recorded (device and inode), its owner marker names
  the child's own parent (`os.getppid()`) with that process's start time, and it holds a voucher for the child's own pid with the nonce (content exactly the
  nonce, consumed once, one 5 s deadline for the whole list). A process that inherited the variable through another program, or was reparented to a
  subreaper that owns the directories, has no voucher under its own pid and takes nothing; a process takes what its own parent made for it, never what an
  ancestor made. A failed entry is dropped and named on stderr by entry number and fixed reason, never by the content of the variable. Only `_child_env`
  writes the variable (a scan test).
- `OC_DASHBOARD_NO_REAL_HOST=1` (set by `tests/__init__.py` and `tests/run.py` before box.py is imported) is read once, when box.py is
  imported, from the environment the process started with: later changes to `os.environ` have no effect in either direction, and
  `OC_DASHBOARD_PODMAN=1` counts only if it was there at the start (the real-Podman test classes). While the latch is on, `box.start` refuses the
  real wrapper and the real engine unless a fake host is installed, and puts `OC_DASHBOARD_NO_REAL_HOST=1` into the environment of every child
  (whatever env the caller passed; `OC_DASHBOARD_PODMAN` is removed) together with `OC_DASHBOARD_REAL_HOST_LOG`, the file every latched process
  appends its real-host starts and refusals to. `tests/test_zz_no_real_host.py` asserts that the file is empty: children are covered too.
- Under the kill switch `default_persistent()` is refused unless the password-database home is a scratch directory of this process, `conf_path` then leaves the committed file where it is, and the suite's last tests (`test_zzz_home_sentinel`) prove that nothing in a fake account home, and no write below the real persistent directory or directly in the real home, happened during the run. Residual: gate.py, toolchain.py, svelte_docs.py and lock_review.py resolve the account's home by their own lookups; the suite's sentinel points all of them at the fake home through the one password-database lookup, but a module that looked the home up at its own import keeps the real one (the audit hook of the sentinel is what catches a write there).
- `remove_labelled` validates its session id (32 lower-case hex digits) and the guard refuses a `ps` label filter that has no key or no value: the answer to such a filter is what `remove_labelled` removes.
- `python3 tools/dashboard/box.py clean-scratch [--hours N]` (N is 24 or more) removes `/tmp/oc-box-*` directories whose `.oc-box-owner`
  marker records this user and a process (PID and start time) that is gone, at least 24 hours old, with the pinned remover. A directory
  without a marker is never touched.
- The pinned code objects (the remover, the canary listener, the tree hasher) have **one judgement** wherever they run, under `podman unshare` or on the interpreter
  alone in a test (`box._check_pinned`): the remover only on a scratch directory this process recorded, with its recorded device and inode; the canary listener only
  writing into a scratch directory this process recorded or an image build's own canary directory; the hasher only on a mount `podman image mount` printed to this
  process or a scratch directory. toolchain.py, gate.py and the others have none of them.
- The host's read forms take only what this process was told about: `cat` and `ls` a path of the OCI configuration of a container Podman
  confirmed this process created (`box.record_oci_config`: the path podman inspect named, inside the container's own directory, for a container this
  process created); the tree hasher a mount path `podman image mount` printed to this process. `box.record_oci_config` raises unless the document is the
  one of a container this process created (Name, 64-hex Id, StaticDir ending `<Id>/userdata`, OCIConfigPath exactly `<StaticDir>/config.json`).
- The annotations of a box are Podman's own, key and value (`box.ANNOTATION_VALUES`); three that Podman 6.2 derives from box.py's own flags are accepted only with the value those
  flags imply, computed from `FIXED_FLAGS` and Podman's defaults when box.py is imported: `io.podman.annotations.pids-limit` (the `--pids-limit`),
  `org.systemd.property.KillSignal` (the stop signal: `--stop-signal`, else SIGTERM) and `org.systemd.property.TimeoutStopUSec` (the stop timeout in microseconds:
  `--stop-timeout`, else Podman's 10 s). Any other `org.systemd.property.*`, and any other value, is refused in `podman inspect` and in the final OCI spec alike, and a refusal
  prints every key with its value. The two stop annotations are accepted in exactly the form Podman 6.2.0 was seen to write: `KillSignal` `15` and `TimeoutStopUSec` `uint64 10000000` (the number the flags imply, in that
  form, with no other type word and no bare number). The `Mode` of a labelled bind mount is the empty string or exactly the argv's own letter and nothing else (no `ro`/`rw`, no list).
  `HostConfig.NetworkMode` is `none` exactly (no prefix match). A box states how it is stopped itself (`--stop-signal=SIGTERM --stop-timeout=10`), so the stop annotations Podman writes are the
  argv's own and do not depend on the operator's containers.conf `stop_timeout`; a different value is a refusal.
- The final spec names no namespace by path: a box has no network of its own to join, so any `path` on a namespace is refused.
  A `/run/secrets` mount in the final spec is accepted only as the container's own empty `userdata/run/secrets` (the vendor `mounts.conf` line, accepted while its source copies
  nothing), and `create_box` lists it and requires it empty.
- **The canary runs both `canary-none` and `canary-relay`.** `box.py canary` starts `canary-none` (no network, overlay isolation) and `canary-relay` (still `--network=none`, routed over a per-session confined Placement 4-D `oc_egress` relay with a host `CanaryListener`) on the verified userspace image and judges what they saw: the committed override is in effect, no host proxy variable reached the box, `/dev/shm` is empty, HOME and NODE_OPTIONS are the step's, SELinux separation and matching MCS level are on, `nics` is `lo` only, direct probes fail, all disallowed proxy targets (`127.0.0.1`, host IP, `169.254.1.2`, `169.254.169.254`, `10.0.0.1`, disallowed hostname) return uniform `403`, and the host canary listener records zero hits.
- **Accepted limit.** A non-persistent Node root (CI `--github-path`) is verified against the manifest built from the tree a moment before: there is no
  committed hash of the Node binary to compare it with. The device, inode, size and mtime re-checked at every start close the window after the verification
  (the persistent root is also checked against its manifest on disk).
- `tests/test_podman_safety.py` scans every `.py` file here: a process is started only by `box.start` and the pinned supervisor, only
  `box.py` and `supervisor.py` import the process module, no Python-level route outside box.py (posix, _posixsubprocess, ctypes, cffi, pickle,
  marshal, runpy, timeit, importlib, `__import__`, eval, exec, compile, `__globals__`, `__builtins__`, frames, `sys.modules` except the pop and
  patch of lane modules, os.fork outside the two forking fixtures), no patch, assignment or setattr of a name of the guard or the executor
  (one frozen tuple, compared with box.py), no write to the latch variables, no engine or wrapper word in a runner call, and no
  `prune`/`all` in a Podman argv. Fix the code; do not add an exemption.
- **A frame is judged by its code object, not by its file name.** A frame counts as the code of a file of the lane, or of a library file, only if its globals are the
  namespace of a module the process holds and its code object is, by identity, one that namespace reaches (a function's code and the code nested in it, a class's methods,
  static and class methods, properties, wrapped functions, closures), or, for the code of a module as such, it is equal in content to what the module's file compiles to;
  function code under any other globals, a code object made at run time, and a copy of another one under any file name and any globals are `unknown`, and `unknown` is refused
  by the executor's per-caller rows and by the negative-control fixture alike. The scan (no computed attribute names, no `co_` keyword on a `.replace(` call, no code-object types, and the store
  rule below) stays as a second line.

### Documented residuals of the guard

The guard stops accidents like the 2026-11-29 incident and makes a deliberate bypass visible in review. What it does not close by itself, each one needs deliberate code
that a reviewer reading the diff or the meta-test would see:

- **R-1 The environment between the audit event and Popen's own loop.** The window compares the environment dict's identity and contents at the `subprocess.Popen`
  event; a thread that held a reference to that dict could change it in the few bytecodes before Popen encodes it. Reaching the dict takes `gc`, frame or closure
  introspection, which the scan fails outside box.py.
- **R-2 The low-level spawn events.** `os.posix_spawn` and `_posixsubprocess.fork_exec` are admitted only after the judged Popen event in the same window and are checked for
  exact types, but are not compared with the snapshot again (their argument shapes differ between Python versions).
- **R-3 Five forms the scan cannot tell apart from ordinary code**, all refused at run time by the guard: a shell given code in a variable, a repository file whose path is
  computed at run time, a file written at run time and then run, a child started with an out-of-range `clean-scratch --hours`, and a non-template fake host. Relabelling a code object is refused at run time (the bullet "A frame is judged by its code object, not by its file name"); one case stays under R-3.
  **R-3 (b), the window of a store.** A module's set of code objects is built when the first of its frames is judged (or when the lane's modules are recorded together) and is
  never rebuilt. A store made before that first look can make a relabelled copy count as the module's own: a name in the module's namespace, an attribute of one of its
  classes, `__wrapped__` or `__code__` of one of its functions, or a closure cell. After the first look a store changes nothing. box.py installs no import hook and does not
  touch the import system; what stops such a store is the scan: no file of `tools/dashboard` outside `tests/` assigns, deletes or augments an attribute of anything it imported
  (a module, a class or function of another module), assigns `__wrapped__`, `__code__`, `__dict__` or another function or class slot anywhere, writes into a namespace
  (`__dict__`, `vars()`, `globals()`), uses `setattr` or `delattr` on an imported object (even with a literal name), or calls `__setattr__`. Test files are not subject to it.
- **R-4 The guard's own tests are exempt from the scan** (`tests/test_podman_guard.py`, `tests/test_podman_safety.py`): they patch guard internals and run pinned code in-process.
  Review them as part of the guard.
- **R-5 Fake hosts are pinned templates** (`FAKE_TEMPLATES`, sha256 of the text with scratch paths put back). A new or changed fake is a new pin in review. While a fake is
  installed, the real-host latch is off for that process.
- **R-6 The audit hook is per process.** A child that does not import box.py (the pinned `-c` programs, the probe-server helpers, mise, gpg, curl, node) has no hook; what it
  can be is bounded by its sha256 pin or its exact argv grammar, and every child of a latched process gets the latch and the parent's list of lane files.
- **R-7 The list of lane files is taken at the first process's import, not committed.** An interpreter may run a file of `tools/dashboard/*.py` or `tests/helpers/*.py` that was
  there, with those bytes, when the first process imported box.py; children inherit the list and can only narrow it, and a file written later never runs.
- **R-8 A non-persistent Node root** (CI `--github-path`) is verified against a manifest built from its own tree a moment before; there is no committed hash of the Node binary.
  Device, inode, size and mtime are re-checked at every start.
- **R-9 mise.** Its safety rests on toolchain's exact environment table (`MISE_NO_HOOKS`, `MISE_NO_ENV`, `MISE_PARANOID`, `MISE_CEILING_PATHS`, the empty global and system
  configs, `MISE_OVERRIDE_CONFIG_FILENAMES`) and on the committed `mise.toml` byte for byte; a new toolchain variable needs a reviewed change to that table. It has not been run
  against a real mise.
- **R-10 The byte-pinned supervisor's ctypes.** ctypes is allowed in a lane process only when the innermost frame outside ctypes is `supervisor.prctl`'s code object, and
  `Supervisor.execute` starts processes only inside `supervised_start`, entered by `toolchain.run` with the judged argv and environment.
- **R-11 The owner marker and the voucher are files.** Any code already running as the same user can write a `.oc-box-owner` marker and a voucher, and so make
  a child take over a `/tmp/oc-box-*` directory it created itself. That is outside the threat model (it is the user's own host code, which can do anything the
  user can; the agent sandbox cannot reach host `/tmp`); `clean-scratch` trusts the same marker.
- **R-12 The audit hook's socket refusal.** With the kill switch on the hook refuses a UNIX-socket client (connect, sendto, sendmsg; abstract addresses included) outside a scratch directory of this process. It does not judge other socket families (a TCP service on the loopback), and a socket that was connected before the hook could judge it (a descriptor inherited from the process that started this one, one received over a UNIX socket with SCM_RIGHTS, `socket.socket(fileno=...)`) is not seen. The hook judges the address, not what the socket says its family is: a tuple passes, every other address must be an exact `str` or `bytes` path below a scratch directory with one link only (a hard link into scratch is refused); a subclass of `socket.socket` that lies about its `family`, a path-like object, a bytearray and an abstract address are refused. Deliberate code, like R-1 to R-11.
- **R-13 withdrawn (no-network round), the bound outbound interface:** no box has a network, so there is no bound interface; it returns with the egress relay if the relay needs it.
- **R-14 withdrawn (no-network round), an address that the bound interface owns:** no box has a network, so there is no bound interface; it returns with the egress relay if the relay needs it.
- **R-15 withdrawn (no-network round), a VPN with a routing table of its own:** no box has a network, so there is no bound interface; it returns with the egress relay if the relay needs it.

### Before the real-Podman tests are trusted

- **Supervised run 1 happened on 2026-11-30**, in a Fedora CoreOS 45 virtual machine, on the virtual machine's own system, outside any container (the direct path, not the wrapper), with rootless Podman 6.2.0 and SELinux enforcing. It touched
  nothing it did not create, and the refusals it showed were fixed.
- **Supervised run 2 happened on 2026-12-01**, on the same virtual machine (Fedora CoreOS 45, rootless Podman 6.2.0, SELinux enforcing, on its own system outside any container), resized
  to 3 CPUs. It touched nothing that existed before it, as a sentinel container and the event stream show. It left one exited probe container, the probe image it held and 45 untagged
  intermediate build images; all 47 were removed afterwards by exact ID. The probes now remove their own containers by recorded ID and build with `--layers=false`, as production
  does. Most of its refusals were Podman 6.2's own annotations and mount modes, now accepted exactly as derived from box.py's flags; one was the guard correctly refusing a listing
  a test had not recorded, and the test was fixed.
- **Supervised run 3 happened on 2026-12-01**, on the same virtual machine. The store was identical before and after, with nothing left behind, and nothing that existed before it was
  removed or untagged. The image and MCP probes passed. Two failures remained and were fixed: the pasta network namespace by path, and a test expectation about the vendor secrets mount.
  Those two fixes had run only with Podman stubbed; run 4 observed the pasta network namespace named in the form `<runtime dir>/netns/netns-<uuid>`, the form the guard expects.
- **Supervised run 4 happened on 2026-12-01**, on the same virtual machine (Fedora CoreOS 45, rootless Podman 6.2.0, pasta, SELinux enforcing, on its own system outside any container,
  3 CPUs and 5 GB). The store was identical before and after, with nothing left behind, and nothing that existed before it was removed or untagged. Every dashboard module passed except
  the pasta canary, whose time-out rule reported the host as reachable: the connections the canary tried were refused, the source of the refusals is not established, and a time-out rule
  cannot tell a refusal by the network from one by the host. Run 4 did not establish whether its box reached the host listener.
- **Supervised run 5 happened on 2026-12-01**, on the same virtual machine. `test_box_podman` ran 20 tests, all OK with no skips, including the pasta canary and its positive control. The
  canary that ran was the earlier one, before the wildcard listener, the probes of every host address and the bound pasta network. The canary's verdict: each host probe was refused exactly as its control was, the gateway probes timed out, and the host listener recorded 0 hits over the boxes' whole life; the positive
  control (a plain pasta network) was red, as designed. The store was identical before and after, with nothing left behind, and nothing that existed before it was removed or untagged.
  **The earlier canary has now passed on the Podman-machine virtual machine.** Until a supervised run of the current no-network code has passed on a Linux host, the real-Podman classes,
  `rmi` without `--force`, the `image mount` recording and the read paths recorded from `inspect` are not trusted there; the `--iidfile` build parsing waits for the egress relay, as image builds
  do. Their failure mode is a refusal, not damage. A supervised run is done this
  way: the store backed up; only the real-Podman modules, because `OC_DASHBOARD_PODMAN=1` lifts the latch for the whole process; watched, with no other lane on the store; and a before/after diff of
  `podman ps -a`, `podman images` and `podman volume ls`.
- Supervised runs 6 to 6g were made against the code since removed. Everything in these records about the pasta canary, the pasta network and the outbound binding describes code that was removed in the no-network round (no networked step runs until the egress relay lands); the supervised runs have to be repeated for the relay's network.
- The `:O` overlay on the repository's own file system (`<repo>/apps/dashboard`, which PR 1 does not have) is first tested by PR 2's first `box.py canary` on the operator's host.
- The read-back of what Podman lists for an `:O` mount (`Mounts`, `Binds`) and of its annotations (keys and values) is the best reading of Podman 6 from supervised run 1. The
  forms accepted for the argv-derived annotations and for the `Mode` of a labelled mount are the ones observed in supervised run 3; a refusal prints every key with its value and the
  listed `Mode`.
- The audit hook's event names were checked on Python 3.15; the suite runs on 3.14 (the container).
- `bufsize=0` is the one Popen keyword `box.start` accepts beyond the basic set (the launcher's unbuffered pipes); other values are refused.

## Commands

Run each from the repository root (the launcher from `apps/dashboard`).

```
/usr/bin/python3 -I -B tools/dashboard/toolchain.py validate                 # offline check of the Node pin and the five tools/ci constants
/usr/bin/python3 -I -B tools/dashboard/toolchain.py provision node --persistent   # install the pinned Node into the persistent directory
/usr/bin/python3 -I -B tools/dashboard/toolchain.py provision node --github-path --into DIR   # CI: DIR ends in installs/node/<version>; --into is required with --github-path
/usr/bin/python3 -I -B tools/dashboard/toolchain.py verify-node [--quick]    # check the persistent Node tree against its manifest
/usr/bin/python3 -I -B tools/dashboard/toolchain.py clean --node             # recover from an unfinished or mismatched persistent Node install (see below)
/usr/bin/python3 -I -B tools/dashboard/toolchain.py relock-check             # re-derive mise.lock and compare (needs gpg; maintainers)
/usr/bin/python3 -I -B tools/dashboard/toolchain.py ci-notices               # one line per pin difference or changed original
/usr/bin/python3 -I -B tools/dashboard/box.py image build userspace          # run directly on host (not in devbox): builds via fd-passed shim netns + confined Placement 4-D oc_egress relay + CanaryListener
/usr/bin/python3 -I -B tools/dashboard/box.py image verify userspace
/usr/bin/python3 -I -B tools/dashboard/box.py mcp                            # the one command .mcp.json runs (cwd apps/dashboard); needs an installed package tree
/usr/bin/python3 -I -B tools/dashboard/box.py mcp-cli list-sections          # the skill CLI, closed grammar; needs an installed package tree
/usr/bin/python3 -I -B tools/dashboard/box.py canary                         # canary-none + canary-relay on the verified userspace image; prints what they saw
/usr/bin/python3 -I -B tools/dashboard/box.py generator-cache                # acquire sv@1.7.1 & @sveltejs/sv-utils@1.1.4 via confined relay, verify SRI/SHA-256/ECDSA/7d-age, publish to generator-cache
/usr/bin/python3 -I -B tools/dashboard/gate.py agent-config|exact-pins|workflow-pin|register|svelte-docs --rev REV
/usr/bin/python3 -I -B tools/dashboard/gate.py plan|lock-review --base-rev BASE --rev REV
/usr/bin/python3 -I -B tools/dashboard/lock_review.py --offline|--online --ci --today YYYY-MM-DD --policy tools/dashboard/review-policy.json ...
```

`gate.py` exit codes: 0 pass, 1 policy violation (every `FAIL <RULE-ID>` printed), 2 could not check. Locally,
`lock_review.py --full --explain` shows the detail that CI never prints; run it before a pull request that
changes the lock.

## The persistent Node directory

`provision node --persistent` installs the pinned Node under `~/.local/share/oc-sandbox-dashboard/`
(the home comes from the password database; `XDG_DATA_HOME` is ignored). The directory is 0700 and owned by
you, no ancestor is group or world writable, and it is never under the repository, the app or the sandbox
directory. A manifest of every file (type, size, sha256, link target) sits beside the Node root, and
`box.py` requires set equality with it in both directions before every start. The same directory holds
`images.json` (the local image IDs), session locks and per-session run directories.

It is outside `oc-sandbox`'s state, so `oc-sandbox`'s global teardown never empties it. Remove it with:

```
/usr/bin/python3 -I -B tools/dashboard/toolchain.py clean --persistent
```

`clean` removes only the directory that carries its marker file and refuses anything else. Stop every MCP
session first (`podman ps --filter label=oc-dashboard-mcp` lists the live ones).

The directory also holds `.provisioning`, the provisioning sentinel, and `.oc-dashboard-persistent`, the marker.
`provision node --persistent` writes the marker, then the sentinel, before it installs anything, and removes the
sentinel last, after the probe has passed. While the sentinel exists, `box.py` and `verify-node` refuse the Node
root, so a provision that crashed (a kill, an out-of-memory kill, a lost machine) never leaves a root that runs.
If `.provisioning` is still there and no provision is running, recover with these two commands:

```
/usr/bin/python3 -I -B tools/dashboard/toolchain.py clean --node
/usr/bin/python3 -I -B tools/dashboard/toolchain.py provision node --persistent
```

`clean --node` removes only `installs/node/26.13.1`, its manifest `node-26.13.1.manifest.json` and `.provisioning`.
It never touches `images.json`, the session locks, the run directories or the marker. It refuses while the
process named in `.provisioning` is still alive (same pid and start time), and when `.provisioning` is not a file
this tool wrote; in that case check that no provision is running and remove that one file by hand. Run it on the
host where the provision ran, because it reads that host's `/proc`. `clean --persistent` removes the whole
directory, including `images.json`, and stays the last resort. The same two commands recover a Node root that no
longer matches its manifest.

`.provisioning.lock` is an empty file that a provision, `clean --node` and `clean --persistent` lock (flock) while
they run; a second one refuses at once ("holds the provisioning lock"). `clean --node` and `clean --persistent`
refuse while another process holds the provisioning lock, and change nothing. It is created by the first provision
and kept by `clean --node`; `clean --persistent` removes it with the directory. Do not delete it by hand unless it
is a link or a directory (the message says so).

## Merge checklist

Precondition 1 of the delivery split protects the pull requests that follow this one (`dashboard-base`, then
`dashboard-docs`): they touch nothing under `.github/`, `tools/dashboard/` or `tools/ci/`, and they do not touch
`.sonarcloud.properties`. A required check by name protects nothing by itself, because any workflow file can
emit a job named `oc-sandbox dashboard / required`, so the reviewer runs the command below for the pull request
concerned and pastes its output into the description. Replace `<owner>/<repo>` and the number.

```
n=<pr number>; sha1=$(gh pr view $n --json headRefOid --jq .headRefOid)
gh api --paginate "repos/<owner>/<repo>/pulls/$n/files" --jq '.[] | .filename, (.previous_filename // empty)' > files.txt && test -s files.txt && test "$(wc -l < files.txt)" -lt 3000 && ! grep -E '^(\.github/|tools/dashboard/|tools/ci/|\.sonarcloud\.properties$)' files.txt; rc=$?; sha2=$(gh pr view $n --json headRefOid --jq .headRefOid); echo "exit=$rc files=$(wc -l < files.txt) head=$sha1 same=$([ "$sha1" = "$sha2" ] && echo yes || echo NO)"
```

The paste must show `exit=0`, a non-zero file count below 3000, and the head SHA that is then merged, with
`same=yes`. `same=NO` means the head moved between the two reads of it. `same=yes` shows less than it seems to:
it compares the head at the two reads, not the head in between, so **a head that moves away and comes back to `$sha1`
during the command still prints `same=yes`, and the file list may then be partly read from the other head**. That
window is open: `--match-head-commit` (below) pins what is merged, not what was listed. Until the listing is read from
git objects (not done), compare the paste with the "Files changed" tab of `$sha1`, or run the command twice and require
identical output. The output is valid only for the SHA it records, so it is run again whenever the head changes.
Merge only that SHA, and name the method: `gh pr merge $n --merge --match-head-commit $sha1` refuses when the head is
no longer `$sha1` (the file list is read in pages, and a plain merge takes whatever the head is at the moment of the
click). Never `--rebase`: see "Allowed merge methods" under "Operator items". `exit=0` means `gh` succeeded, the list
is not empty and no path matched.
(A `gh pr diff ... | grep` form would pass for a failed `gh` and for an empty list.) The files API stops at
3000 files, so a pull request that large is refused.

Other items for the merger:

- **Verify the trusted check.** Follow [trusted workflow provenance](#trusted-workflow-provenance)
  beside the precondition-1 check before merging. Record the exact PR head and base it judged.

- **Start a new trusted run if `main` moved after the last one.** "Require branches to be up to date" is off (an
  operator decision, deferred: see "Operator items" below), so a green `oc-sandbox dashboard-trusted / required` was
  judged against the tip of `main` at the time the run started, and it stays green when `main` moves. Verify the judged
  base by matching the bound judge group's `MAIN_SHA` to its `judged` receipt. If `origin/main` is a different commit
  now, close and reopen the pull request and wait for the new run before merging. A rerun keeps the old `main`
  because GitHub uses the original `GITHUB_SHA`. The test merge is git's `merge-ort`. GitHub builds its merge or
  squash with the same intent, and the merger also looks at the merged diff because byte identity is unverified.
- **Merge with a merge commit (`--merge`); a rebase merge is never used.** A rebase replays the pull request's own
  commits onto `main` one by one, so the tree that lands is decided by those intermediate commits, which neither the
  trusted job's test merge nor the file list above reads. The repository settings allow merge commits only (see
  "Allowed merge methods" under "Operator items").
- **A red `toolchain-changed` job needs the operator to read the toolchain diff before anyone merges.** The job is
  not a required check. It prints one reason per line: a changed toolchain or image file, any change between the base and
  the head to one of the five files `tools/ci/toolchain.py`, `tools/ci/run.py`, `tools/ci/supervisor.py`,
  `tools/ci/mise.toml` and `tools/ci/mise.lock` (added, removed, a changed byte or a mode change; the line names the
  file, and for `toolchain.py` which of its five mise constants differ, and says to re-pin this directory's copy if
  needed), any file added under `tools/ci/` (any name, any depth, any kind of entry; the line names the path), a change between the base and the head to
  `tools/dashboard/sonar-analysis.yml.template`, to its `.template.next` or to `.github/workflows/sonar-analysis.yml` (the line says which of the three changed: for the workflow, that the Sonar consumer workflow changes after merge, and for either copy, that the versions of the Sonar consumer workflow that main's gate will accept change), or one of those five constants that differs from this directory's copy. An edit to another existing file under `tools/ci/` or
  the removal of one is not a reason. A red mark means the `checks` job
  ran with the head's toolchain and its judgments are advisory. Merges are often done on "required checks green",
  so look at this mark yourself.
- **A red `policy-changed` job is read the same way, next to a red `toolchain-changed`.** It is red when the pull
  request widens `tools/dashboard/review-policy.json` (a licence, a registry key or an exception), whatever else the
  pull request changes; read the policy diff yourself. It is not a required check either.
- **Age exceptions of a lock pull request.** An age exception has to run until its package leaves the 7-day cooldown:
  the stamp writer refuses (exit 2) an age record that expires sooner, and the way out is a policy-only pull request that
  extends the record, merged before the lock pull request. A record that lapsed anyway (stamped by an earlier writer) is
  dropped with its exclude value, and the R re-resolve of a later dependency pull request then refuses until the cut-off
  passes (at most 7 days after the publish); renewing the record in a policy-only pull request does not bring the exclude
  value back by itself, for example a pull request that also changes that package's allowScripts entry or direct-dependency
  status in package.json, so that the review re-checks it. Not probed with npm.
- **The copied helpers.** `toolchain.py` and `supervisor.py` contain code copied from `tools/ci/toolchain.py` and
  `tools/ci/supervisor.py`; the header of `toolchain.py` names the origin commit (`ORIGIN_COMMIT`, with the blob IDs
  in `ORIGIN_BLOBS`). A security fix to the originals is not picked up: port it by hand, then update the header.
  `toolchain-changed` prints a notice when an original differs from the recorded origin. A real mise pin bump by the
  CI owner turns the job red and fails `validate` on pull requests that touch `tools/dashboard/` or `apps/dashboard/`;
  the re-pin is the five constants, the hand-pin cooldown and a fresh qualification.
- A pull request that edits `.github/workflows/dashboard.yml`, `.github/workflows/dashboard-trusted.yml` or anything
  under `tools/dashboard/` is protected only by review of that diff. `dashboard.yml` is advisory (the pull request
  supplies it); the control is `oc-sandbox dashboard-trusted / required`, which runs main's judges. Read the trusted job's
  result, not only the advisory one. The template files change first in a tools pull request.
- A pull request that changes `apps/dashboard/svelte-docs/` merges only after the operator runs the compare command
  from a checkout of `main` and pastes its output. It reads the committed values from the git objects of the head,
  and refuses a verdict file whose sha256 differs from the one copied from the second session's screen:

```
/usr/bin/python3 -I -B tools/dashboard/svelte_docs.py compare --repo . --head <pr head sha> --verdict <verdict file> --verdict-sha256 <64 hex>
```

  The snapshot is refreshed on the operator's machine only, never in CI. The command that makes it, `box.py refresh-docs --lock F|--inputs F
  --app-lock F --out DIR`, runs `refresh-install` through the confined Placement 4-D `oc_egress` relay (`registries-only` allowlist) and `refresh-sync` with no network; the committed snapshot and its checks (`gate.py svelte-docs`, `svelte_docs.py compare`) stay unchanged. The second party re-derives the values from a checkout of `main` with
  `svelte_docs.py rederive --repo DIR --head <sha> --verdict-out <file>`, which prints `verdict_sha256=<64 hex>` on its last line;
  that hash, read from the second session's screen, is the `--verdict-sha256` above. CI runs neither the refresh nor
  the re-derivation: its judge is `gate.py svelte-docs --rev`.

### Trusted workflow provenance

The job checks out the base selected by the event. In the hosted probe the Actions API attached
the job check run to the PR head. Use the API job metadata and raw judge receipt to bind both.

Use this read-only checklist beside the existing Precondition 1 files check before merging a dashboard PR. It verifies the trusted `oc-sandbox dashboard-trusted / required` job; the ordinary dashboard workflow is advisory. Save API responses privately and report only bounded, validated IDs, SHA values, statuses, counts and the decision. This is a manual evidence review, not an automated validator. Ambiguity is **red**.

Replace the angle-bracket placeholders with the verified values before running the examples.

#### 1. Fix the PR, base and workflow

For PR `<N>` in `gorban/opencode-sandbox`, require open, target `main`, positive decimal PR number and full lowercase 40-hex head. Capture current full `main` SHA. Decode and inspect `.github/workflows/dashboard-trusted.yml` **at that base**, never PR head: reviewed `pull_request_target` job, pinned checkout, named object-only judge step, HEAD/FETCH_HEAD tests, fixed receipt `printf`, and seven gates. A material change returns to Gate 1.

```sh
gh pr view <N> --repo gorban/opencode-sandbox --json state,baseRefName,headRefOid
gh api repos/gorban/opencode-sandbox/branches/main --jq .commit.sha
gh api 'repos/gorban/opencode-sandbox/contents/.github/workflows/dashboard-trusted.yml?ref=<MAIN_SHA>' --jq .content | base64 --decode
```

#### 2. Discover **every** same-head attempt

Page the exact workflow filtered by `pull_request_target` and captured head to completion within 30 pages of 100 records and at most 20 attempts per run; an API error, overflow or incomplete page is red. Fetch each run and attempts `1..run_attempt`. Verify workflow ID, exact path, event, head, run ID/number/attempt consistency; retain each attempt's status, `created_at`, `run_started_at` and available job/check timestamps. `pull_requests` is discovery metadata only, never PR identity or a reason to omit a same-head run.

```sh
gh api repos/gorban/opencode-sandbox/actions/workflows/dashboard-trusted.yml
gh api -i 'repos/gorban/opencode-sandbox/actions/workflows/dashboard-trusted.yml/runs?event=pull_request_target&head_sha=<PR_HEAD_SHA>&per_page=100&page=<P>'
gh api repos/gorban/opencode-sandbox/actions/runs/<RUN_ID>
gh api repos/gorban/opencode-sandbox/actions/runs/<RUN_ID>/attempts/<ATTEMPT>
```

For each paginated example, replace `<P>` with 1, 2, ... up to 30, inspect the HTTP `Link: ... rel="next"` header from `-i`, and stop only when no next page remains. If page 30 still has `next`, any page is missing, or more than 3,000 records appear, the decision is red. Apply the same rule to attempt jobs and both status/check-run sweeps.

#### 3. Classify attempts from the judge group's own environment

For each attempt with jobs, page that attempt's jobs and require one expected `oc-sandbox dashboard-trusted / required` job. Fetch it; verify run ID/attempt, and API steps ordered checkout then `Test-merge the head into main as objects and judge the merge`. Parse `job.check_run_url` **only** if it exactly equals `https://api.github.com/repos/gorban/opencode-sandbox/check-runs/<decimal ID>`; fetch the ID through the fixed namespace, never the returned URL. Require equal job/check ID, name, PR-head SHA, GitHub Actions app ID **15368**, slug `github-actions`, coherent status/conclusion and available timestamps.

```sh
gh api -i 'repos/gorban/opencode-sandbox/actions/runs/<RUN_ID>/attempts/<ATTEMPT>/jobs?per_page=100&page=<P>'
gh api repos/gorban/opencode-sandbox/actions/jobs/<JOB_ID>
gh api repos/gorban/opencode-sandbox/check-runs/<CHECK_ID>
```

Obtain the raw job log with the installed **GitHub CLI v2.105.0** only. In that pinned version, a successful non-JSON `gh api --allow-escape-sequences` response uses `io.Copy` from the HTTP body to stdout, without full-body buffering ([source](https://github.com/cli/cli/blob/v2.105.0/pkg/cmd/api/api.go#L443-L511)). Its auth transport skips token attachment after a hostname-changing redirect ([source](https://github.com/cli/cli/blob/v2.105.0/api/http_client.go#L211-L238)); Go's HTTP client strips sensitive headers on that redirect. Do not pass custom auth headers, enable HTTP debug/verbose output, print a token or signed URL, or reuse this procedure with a changed client without re-review. A JSON/error response is red; the streaming claim applies to the expected successful non-JSON log response.

Use a private scratch directory and `pipefail`. `head` retains at most **8 MiB + 1 byte**; the extra byte is a rejection sentinel. Require the pipeline to exit successfully, `1 <= size <= 8 MiB`, final LF, the expected complete runner envelope and terminal job evidence. `size >= 8 MiB + 1`, a broken pipe, partial/expired log, or any uncertain completion is red. The `head` bound limits bytes delivered to the file; `gh`/Go may read one bounded copy buffer ahead, so do not claim an exact network-byte cap. Inspect saved bytes only through escaped `sed -n l` or `od`; never display raw log lines or unsafe error text.

Run `gh --version` before this Bash example. Proceed only when the first line reports exactly `2.105.0` as the version. Substitute the verified decimal job ID for `JOB_ID`. The final command displays the historical #341 judge region as escaped text. Locate the judge region independently for each live run.

```bash
set -euo pipefail
umask 077
scratch=$(mktemp -d)
job_id=JOB_ID
[[ $job_id =~ ^[1-9][0-9]*$ ]]
if ! GH_DEBUG= gh api --allow-escape-sequences "repos/gorban/opencode-sandbox/actions/jobs/$job_id/logs" 2> "$scratch/gh.err" | head -c 8388609 > "$scratch/job.log"; then
  printf 'RED: raw log acquisition failed\n' >&2
  exit 1
fi
bytes=$(wc -c < "$scratch/job.log")
if [ "$bytes" -lt 1 ] || [ "$bytes" -ge 8388609 ] || [ "$(tail -c 1 "$scratch/job.log" | od -An -tu1 | tr -d ' ')" != 10 ]; then
  printf 'RED: raw log length or termination invalid\n' >&2
  exit 1
fi
LC_ALL=C sed -n '225,255l' "$scratch/job.log"
```

Allow **at most one** initial UTF-8 BOM (`EF BB BF`) at byte offset 0 immediately before line 1's timestamp; reject BOM anywhere else. Every LF-terminated line must have exact `YYYY-MM-DDTHH:MM:SS.fffffffZ` (seven fractional digits), one space, then payload. Require one judge group beginning `##[group]Run test "$(git rev-parse HEAD)" = "$MAIN_SHA"`, all 13 reviewed command lines in order with only literal `ESC[36;1m`/`ESC[0m` wrappers, `shell: /usr/bin/bash -e {0}`, then `env:` with exactly these two-space-indented lines in order and exact fixed values: `GIT_CONFIG_NOSYSTEM: 1`, `GIT_CONFIG_GLOBAL: /dev/null`, `GIT_ATTR_NOSYSTEM: 1`, `GIT_NO_REPLACE_OBJECTS: 1`, `GIT_AUTHOR_NAME: dashboard-trusted`, `GIT_AUTHOR_EMAIL: dashboard-trusted@invalid`, `GIT_COMMITTER_NAME: dashboard-trusted`, `GIT_COMMITTER_EMAIL: dashboard-trusted@invalid`, `MAIN_SHA: [0-9a-f]{40}`, `PR_HEAD_SHA: [0-9a-f]{40}`, `PR_NUMBER: [1-9][0-9]*`, then `##[endgroup]`. No duplicates or extras. Bind the group to the named judge API step with ordered steps and raw timestamps; a single whole-second checkout/judge boundary overlap is allowed only when the exact group/env resolves it uniquely. Wider or ambiguous overlap is red. Ignore the earlier checkout env.

A complete bound group classifies an attempt as this PR when its `PR_NUMBER` and `PR_HEAD_SHA` match the capture, even if that **historical** attempt failed, has no receipt or used an old `MAIN_SHA`. A bound different PR number proves another PR. Every same-head attempt **without** a fully verified bound judge group and PR number is `unresolved`, including completed cancelled, timed-out, startup-failed, skipped or action-required attempts, zero-job attempts, checkout failures, queued/running attempts, and missing/expired/capped/malformed logs. Never infer a different PR from `pull_requests`.

#### 4. Choose freshest and require selected PASS

Let H be the highest run number classified as this PR/head and choose its highest attempt. **Any unresolved attempt is red** if its run number exceeds H, it is H's selected attempt, it is non-completed, required timing is missing, or any available attempt/job/check timestamp ties or follows H. The sole exemption is a **completed** unresolved attempt with lower run number and non-null `created_at` from **that exact `/actions/runs/{id}/attempts/{n}` endpoint**, strictly before H's selected attempt-endpoint `created_at`; its attempt-endpoint `run_started_at` if present strictly before H's; every available job/check created/start time strictly before H's corresponding time; and all required H comparators present. Never substitute the original top-level run `created_at` for a rerun's attempt time. This applies to completed failures too; there is no success-based fallthrough. A classified older run also cannot tie/follow H by attempt-specific created/start or bound job/check times. Contradictions, missing comparators and older-number reruns that execute later are red. A later zero-job rerun with no start time is red when its attempt `created_at` ties/follows H. Run number alone never establishes freshness.

Only H's selected attempt must have current-base `MAIN_SHA`, completed-successful run/attempt/job/check and both named API steps, and **one** whole output line `judged pr_head=<40 lowercase hex> base=<40 lowercase hex>` after its bound group and before first gate result. Match receipt to that group's env and captured head/base; duplicate receipt anywhere is red. Later judge output, checkout SHA and a green UI label supply no authority. A rerun on an old base cannot refresh it.

Fully page PR-head commit statuses and check runs to completion, within 30 pages of 100 records each. Reject every same-name commit status. Reject any same-name check run **not** backed by an observed exact `dashboard-trusted.yml` `pull_request_target` job with app ID/slug and matching check ID, even when H is green. Require H's **selected check ID** in the PR-head check-run listing with its validated name, app and conclusion. Record a bounded snapshot of all same-name statuses and check runs. Re-page the workflow/head runs and attempts, repeat freshness comparison, then re-read PR state/head/target and `main` **and repeat both bounded status/check-run sweeps immediately before PASS**. Immediately before existing `--match-head-commit <PR_HEAD_SHA>` merge, repeat the PR/head/base and run-list reads **and both sweeps** again. Missing selected ID, changed same-name results, overflow or read error is red. These repeated reads reduce the observation window; they are not an atomic or linearizable proof of external state. `--match-head-commit` binds only the head. Keep the merged-diff review.

```sh
gh api -i 'repos/gorban/opencode-sandbox/commits/<PR_HEAD_SHA>/statuses?per_page=100&page=<P>'
gh api -i 'repos/gorban/opencode-sandbox/commits/<PR_HEAD_SHA>/check-runs?filter=all&per_page=100&page=<P>'
gh pr view <N> --repo gorban/opencode-sandbox --json state,baseRefName,headRefOid
gh api repos/gorban/opencode-sandbox/branches/main --jq .commit.sha
```

#### Red outcomes and recovery

Wait for unsettled attempts. Repair a selected failure and start a fresh trusted run. If same-head identity or timing remains ambiguous, use a changed PR head that separates runs or separately review a stronger event-bound receipt. A later zero-job rerun without `run_started_at` is still compared by its attempt-endpoint `created_at`; a tie or later value is red. A moved `main`, changed head, newly appearing run, missing selected check ID, changed status/check-run sweep, log/API limit, unbacked same-name check run, same-name commit status, or unsafe redirect requires a fresh proof. Merged #341 is a pinned historical parser-positive/live-negative fixture. The operator's required-check ruleset cutover remains a separate decision and verification.

## The workflows

**The trusted job is the control; `dashboard.yml` is advisory.** On `pull_request` the workflow file comes from the
merge commit, so a pull request that edits `dashboard.yml` or `tools/dashboard/**` controls what runs there; its
judges, `workflow-pin` and the bootstrap rule are lines of the files they would protect. Only
`dashboard-trusted.yml` (a `pull_request_target` job) runs main's judges over the head's git objects without the
pull request being able to change them. Treat `oc-sandbox dashboard-trusted / required` as the check that protects
the later pull requests, and `oc-sandbox dashboard / required` as a fast second opinion plus the place where the
install and the tests run.

`dashboard-trusted.yml` judges the tree that would land. It checks out `main` at the commit of the run
(`github.sha`, the tip of `main` when the run starts), fetches the pull request head as git objects, builds a test
merge of the head into that commit with data-only git (`git merge-tree --write-tree`, then `git commit-tree`: no work
tree, no index, nothing checked out), and runs main's seven judges over the merge commit in one job named
`oc-sandbox dashboard-trusted / required`: `agent-config`, `exact-pins`, `workflow-pin` (run with `--no-tag-lookup`:
the job has no secret; GitHub gives it a read-only token (`contents: read`) that `actions/checkout` uses to fetch `main`
and does not keep, and no run step receives it or has an `env`; gate.py makes no api.github.com request; `dashboard.yml`
keeps the tag lookup, with its own read-only token on the base step), `register`, `svelte-docs`, `plan` and `lock-review` (main's `lock_review.py --offline --ci` over
the merged lock, stamp, `package.json` and policy copied out of the git objects as data; the pull request's reviewer is
never run). A merge conflict, unrelated histories or a missing object stops the step, so the job fails closed. The
judge is `main` as it is now, so a pull request cannot switch a judge off by editing it. The job never checks out,
builds, installs or sources pull request content, and the only pull request values it uses are the head SHA and the
number, passed through fixed environment variables (no title, body, branch name or file name reaches a script). The
repository has two Actions policies: one allows `pull_request_target` for this exact path, the other allows every other
event for every other workflow. `cancel-in-progress` is false, so a title edit (the `edited` event) queues another run
instead of cancelling the required one. If a ruleset makes its job required, remove it from the list before disabling or
renaming the file, or dashboard pull requests stall. Rename the file only together with both policies. To stop it:
disable the workflow and cancel its runs, or revert the file on `main`.

### Operator items

Each is a decision or a check of the operator, not something a file can do.

- **"Require branches to be up to date" (ruleset `27794764`, `strict_required_status_checks_policy`): deferred.** The
  operator left it off on 2026-11-30 and will reconsider it later. Until it is on, a green trusted check is stale when
  `main` moves after its run: the merge checklist starts a new run when `main` moved after the last one and has the
  merger look at the merged diff. Turning the setting on later makes that step unnecessary.
- **A ruleset "required workflow": checked on 2026-11-30, not available** (the repository is user-owned; the ruleset
  page does not offer "Require workflows to pass before merging"). Accepted for now. Keep write access to the repository
  with the operator alone: add no collaborator, and give no sandbox or tool a token with push access. `gate.py
  workflow-pin` is defence in depth, not a control; the trusted job is the control. Moving the repository to an
  organisation would let a required workflow be pinned to `main`.
- **Read the newest trusted run before merging.** Follow [trusted workflow provenance](#trusted-workflow-provenance)
  and refresh the run when `main` advances.
- **Gate 2 hosted probes.** Record the provenance result on an open PR at the current base. At ruleset cutover,
  verify that the rule accepts the trusted GitHub Actions job on the PR head and blocks a PR with the check
  missing. Association with the PR head was observed in the Actions API; ruleset acceptance is a separate check.
- **Allowed merge methods (ruleset `27794764` and the repository settings).** The repository settings allow merge
  commits only. Optional backstop: set the ruleset's `allowed_merge_methods` to merge only, so that a later change of
  the repository settings cannot turn another method on unseen. Rebase merges must stay off.
- **Fork pull request workflows: "Require approval for all outside collaborators".** The operator sets it in Settings >
  Actions > General > "Fork pull request workflows from outside collaborators". With it set, a workflow run from a fork
  waits for a maintainer's approval before it runs (read the workflow diff before approving). Residual: a branch in the same
  repository needs no approval, and that case falls under the accepted write-access residual (see the "required
  workflow" item above).
- **The `sonar-analysis` environment keeps its deployment branch policy at `main` only.** The Sonar consumer can be dispatched by a user with write access (it has a `workflow_dispatch` trigger), and the environment's deployment branch policy is what keeps such a run from holding the token on another branch. The gate cannot see that setting, so the operator keeps it at `main` only and checks it.
- **Making a check required** is a ruleset change by the operator after the first hosted run, one check at a time
  (below).

`dashboard.yml` runs on every pull request to `main` (opened, synchronize, reopened, edited), never on push and with no
`paths:` filter. Judges run from a checkout of the base commit against the head's git objects; code from the head runs
only after all of them; package code runs only in containers with no network (the only network steps are npm's
resolve, install and signature audit, in containers that execute no package code).

- `gate`: asserts the merge commit, runs the six judges from base (`lock-review` is the trusted job's), reviews the lock
  (`lock_review.py`, offline on every pull request with base's lock, stamp, `package.json` and policy passed as the
  base files; online when `plan` says the dependencies changed; head's copy of the reviewer also when the reviewer or the
  policy changed), then runs the head's `toolchain.py validate` and the dashboard unit tests. The first step
  (`gate.py check-base`) checks out `refs/heads/main` with full history, verifies that `HEAD` is a two-parent
  merge commit whose first parent is on `main`'s own first-parent history, whose second parent equals the PR head,
  and of which the event's `base.sha` is an ancestor or equal, and detaches `base/` to that verified first parent.
  When `main` moved after GitHub built the merge commit, an older-but-valid first parent means advisory
  `dashboard.yml` runs that commit's `gate.py` and plan (so it may miss a rule `main` merged a minute ago, though
  it is never older than the event's `base.sha`); this is acceptable because `dashboard-trusted.yml`
  (`pull_request_target`) is the trusted control, meant to become a required check, which judges against `main`
  when its run starts (and the merger verifies it ran green against current `main`). When `check-base` refuses a
  merge commit, push again or close and reopen the pull request: a re-run uses the same merge commit and fails the
  same way.
- Bootstrap case: when the base has no `dashboard.yml` (the pull request that introduces it) each judge has a twin step
  that runs the head's `gate.py` instead, guarded by the exact line `if git -C base cat-file -e
  HEAD:.github/workflows/dashboard.yml; then exit 1; fi`, so the twin cannot run once the base has the workflow. The
  twin of `workflow-pin` carries no token (no run step of the trusted job receives one either) and runs with `--no-tag-lookup`, as the
  trusted job does (an unauthenticated lookup from a shared runner address is refused); the pin itself is still compared with main's `CHECKOUT_PIN`, and the base step, which has a
  read-only token, keeps the lookup. The judges of that one pull request are the head judging itself and prove
  nothing: only review protects it.
- `toolchain-changed`: not required; names each toolchain reason separately.
- `policy-changed`: not required, needs `gate`; runs the one line `gate.py policy-changed` from base and is red when
  the head's `review-policy.json` widens base's (a licence, a registry key or an exception). A person reads the policy
  diff before such a pull request merges. It skips itself in the bootstrap pull request (base has no `dashboard.yml`).
- `checks`: recomputes the plan from base, builds the userspace image (tagged `dashboard-userspace:ci`; this is CI's own Docker build on the runner, which does not go through `box.py`, distinct from the operator command `box.py image build`), provisions
  the pinned Node (`toolchain.py provision node --github-path --into "$RUNNER_TEMP/toolchain/installs/node/<version>"`:
  the directory outlives the step, and a node that is not under `$RUNNER_TEMP` fails the job; a Node or npm bump
  provisions base's Node a second time into `$RUNNER_TEMP/toolchain-base` for the resolution check), checks the
  versions inside the image with `/opt/node/bin/node /pins/check-versions.js` (the script is written by a host step; the
  Node tree is mounted `:ro` in every container, so package code cannot plant a program on a path the runner uses
  afterwards), and (once `apps/dashboard` exists) re-resolves the lock with base's npm in `$RUNNER_TEMP/rcheck`
  (a resolve copy and a separate candidate copy for `npm ls`), installs in `$RUNNER_TEMP/inst`, verifies the tree,
  copies the application outside the checkout, and runs `svelte-kit sync`, lint, check and the server tests in
  no-network containers. Two hygiene containers close the job, both read-only with no network: `sha256sum --check` of the manifest (every
  regular file is unchanged), and `/bin/sh /pins/extra-files.sh` (no path was added: it compares every path under `/app`,
  directories, dot-files and links included, with the list `/pins/entries` that the host wrote before any container ran,
  and every manifest path with that list). The script is written by a workflow step, so the template pins its text. The
  only paths left out are the outputs of the package-code steps: `.svelte-kit`, `node_modules/.vite`,
  `node_modules/.vite-temp` and `node_modules/.cache`. A tool that writes elsewhere makes the job red until the script
  names that path in a tools change.
- `required`: the advisory aggregator, `oc-sandbox dashboard / required`. It reads the results of `gate` and
  `checks` only. The job intended for ruleset `27794764` is the separate `oc-sandbox dashboard-trusted / required`
  check after the hosted probes above.
