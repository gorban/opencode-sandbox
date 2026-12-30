# Operations

[Install and start oc-sandbox](../README.md#install).

## Usage

| Command | What it does |
|---|---|
| `oc-sandbox` | Set up whatever is missing, then start OpenCode (default instance, in `/sandbox/construct`) |
| `oc-sandbox -i NAME` | Same for instance `NAME` (in `/sandbox/wt/NAME`); see [instances](#parallel-instances) |
| `oc-sandbox -p` | Plus Postgres ([configuration required](services.md#postgres-configuration-required-for--p)) |
| `oc-sandbox -D` | Plus a [docker-in-docker](services.md#docker-in-docker--d) sidecar |
| `oc-sandbox -P 8080:80` | Publish pod port 80 as `127.0.0.1:8080` on the host ([ports](services.md#port-mapping--p)) |
| `oc-sandbox -C DIR` | Working directory `~/opencode-sandbox/DIR` (created if missing) |
| `oc-sandbox -W REPO[:BRANCH]` | Make the working directory a git worktree of `~/opencode-sandbox/REPO` |
| `oc-sandbox -n ...` | Setup only, do not start OpenCode |
| `oc-sandbox [-i NAME] -x` | zsh shell inside that instance's **running** OpenCode container |
| `oc-sandbox -l` | List instances: agent state, ports, working directory, sidecars |
| `oc-sandbox -k` | List the FIDO/U2F keys that would be passed to Chromium, then exit |
| `oc-sandbox -K` | Start without passing any security key |
| `oc-sandbox -r` | Rebuild images from fresh bases and recreate the pod |
| `oc-sandbox -i NAME -d [-a] [-y]` | Remove that instance's pod; `-a` also its volumes (Chromium profile, Postgres data, docker storage) |
| `oc-sandbox -d` | Remove **all** instance pods and the host bridge. **Keeps** images, volumes, and `~/opencode-sandbox` |
| `oc-sandbox -d -a [-y]` | Also delete the project's images and volumes, host state, the workspace's bridge spool and the SELinux module. See [Uninstall](#uninstall). |
| `oc-sandbox -h` | Help |

Flags combine (`oc-sandbox -i b -W myrepo -P 3001:3000 -p -D`). It is idempotent: rerun it any time;
shared images are rebuilt only when their inputs change or `-r` is given (stale built images past
`OC_IMAGE_MAX_AGE_DAYS`, default `14`, emit a warning recommending `-r`), and OpenCode defaults to the
digest-pinned image-baked binary (`OC_OPENCODE_VERSION=baked`). If that instance's OpenCode is already running, it just
completes the setup (like `-n`) and tells you to use `-x`. Closing a Chromium window stops that
container, and the next run starts it again. Memory limits can be changed with `OC_AGENT_MEMORY`,
`OC_CHROMIUM_MEMORY` and `OC_DIND_MEMORY` (default `4g` each; Postgres has `2g`); they apply per
instance.

The agent image includes zsh, Git, Vim and the Docker CLI. The agent shell uses oh-my-zsh
and vi mode. When Git is available to the launcher, it copies your Git name and email.
A red `[sandbox:NAME]` prompt, `OC_SANDBOX=1` and
`OC_INSTANCE=NAME` identify the session. The agent runs unprivileged with all capabilities
dropped, `no-new-privileges`, and PID and memory limits.

When `~/.oh-my-zsh` is absent on the host, setup uses the supported commit-pinned upstream
`oh-my-zsh` and `zsh-vi-mode` sources. Setup reuses complete checkouts from the owner-only
`oh-my-zsh-pinned` build cache. When the launcher has no Git, the agent image build
fetches missing sources from GitHub over HTTPS and verifies their pinned commits with its own Git.
A cold build needs access to its image registries and package sources as well.
If a legacy host `~/.oh-my-zsh` directory is present, setup stages it inside an owner-only
(`0700`) private build boundary and refuses setup if `custom`, `custom/plugins`, or
`custom/plugins/zsh-vi-mode` is a symlink or non-directory (including when `zsh-vi-mode` already
exists through a symlink). Hosts that manage Oh My Zsh plugins through symlinks should use the
pinned upstream path instead by keeping `~/.oh-my-zsh` absent from the sandbox host home.

### Continuing a GPT conversation

OpenCode keeps your conversations when you exit, and you can go on with them after the next start. Your messages,
the answers, the tool calls and their results are sent again. GPT's earlier reasoning is not: the workstation keeps
it only in memory, up to 256 items per account, and only until the session ends. The first answer after a new start
may therefore be a little weaker and count more fresh tokens. In a remote sandbox conversations end with the session.

A conversation can have up to 512 entries: messages, reasoning items, tool calls and their results. Beyond that every
GPT question in it is refused, before and after a new start, and so is `/compact`. Start a new session then.

### OpenAI local acceptance

This preview uses Sign in with ChatGPT from the trusted devbox terminal. The
workstation retains the OAuth connection. The isolated OpenCode worker can
perform one fixed scratch-file task through a private relay.

| Command | What it does |
|---|---|
| `oc-sandbox openai connect personal` | Read the privacy notice and approve browser sign-in under the local label `personal` |
| `oc-sandbox openai status` | List saved registrations and the active local label |
| `oc-sandbox openai select personal` | Choose a saved connected registration |
| `oc-sandbox openai disconnect` | Retire the active connection and try to revoke it at OpenAI |

Labels are local and can distinguish your accounts or workspaces without
showing provider identifiers. Only the active label can approve inference.
Connection and live pytest prerequisites, usage limits, and interrupted-run
recovery are in the [OpenAI acceptance guide](openai-acceptance.md).

## Startup, updates and rebuilds

The first setup builds the agent and Chromium images and installs the SELinux module.

Concurrent starts serialize shared setup, then create their individual pods and sidecars in parallel.
A waiting start reports the setup holder when it can identify it. Global teardown waits for active
starts to finish creating resources; neither lock is held during an interactive OpenCode session.
The small `setup.lock` and `lifecycle.lock` files under `~/.local/share/oc-sandbox` are retained even
after `-d -a` so that concurrent commands cannot accidentally lock different inodes.

By default (`OC_OPENCODE_VERSION=baked` or unset), setup skips network updates and runs only the
digest-pinned OpenCode binary baked into `oc-agent`, ignoring any binary in the shared `oc-home`
volume. Chrome DevTools MCP is also baked into `oc-agent` from a hash-verified release tarball instead
of fetched via `npx` at session start.

Two explicit opt-in modes remain available for unmanaged sessions:
- **Verified release opt-in:** set both `OC_OPENCODE_VERSION=<2.x semver>` and
  `OC_OPENCODE_SHA256=<64-char lowercase hex>` (and optionally `OC_OPENCODE_ARCHIVE_SHA256`).
  The isolated networked `stage` container downloads the direct GitHub release archive under strict
  size and decompression bounds and verifies the binary SHA-256 before running `--version`. The
  offline `promote` container independently verifies the same SHA-256 before updating `oc-home`.
  At launch, `oc-opencode-run` copies the promoted binary through descriptor-relative `O_NOFOLLOW`
  opens into a kernel-sealed immutable `memfd`, verifies `OC_OPENCODE_EXPECTED_SHA256` on the exact
  copied bytes, and executes the sealed snapshot. If the updater fails cleanly (for example offline
  or on digest mismatch), setup falls back to the baked-in image binary rather than selecting volume
  bytes.
- **Unverified compatibility fallback:** set `OC_OPENCODE_VERSION=keep` to skip network updates and
  allow an existing binary already present in `oc-home` (`OC_OPENCODE_USE_VOLUME=1`).

Built images record UTC build timestamps (`oc.built_epoch` and `oc.built_at`). When an owned image
is older than `OC_IMAGE_MAX_AGE_DAYS` (default `14`, bounded `1..3650`) or has a missing/invalid
timestamp, setup warns on `stderr` to run `oc-sandbox -r` for fresh distro security updates (especially
for `oc-chromium`, which runs without its inner sandbox).

### Ctrl+Z

OpenCode's key for suspending the terminal is off in every session that `oc-sandbox` starts, because no
shell in the sandbox could wake OpenCode again. A key you set for it in `cli.json` has no effect there.
In a shell opened with `oc-sandbox -x`, an `opencode` you start yourself keeps the key.

### Claude dialog repair

Full Claude sessions use a repair for continuation after a closed dialog or Esc during a
running tool. Mini has no dialog repair. If OpenCode reports that the plugin failed to
load, you may need to resend the first question after closing a dialog. On a remote
sandbox, the first Claude question after a closed dialog may have to be sent again.

If you close a dialog and then switch agents, the next Claude answer may still follow the
previous agent's instructions. Permissions are checked as usual.

## Parallel instances

For these examples, start with a repository at `~/opencode-sandbox/myrepo` and
[configure Postgres](services.md#postgres-configuration-required-for--p).

```bash
oc-sandbox -i a -W myrepo -P 3001:3000 -p   # terminal 1: worktree ~/opencode-sandbox/wt/a, branch a
oc-sandbox -i b -W myrepo -P 3002:3000 -p   # terminal 2: worktree ~/opencode-sandbox/wt/b, branch b
oc-sandbox -l                               # what is running
```

- **Per instance:** pod `oc-NAME` (its own `127.0.0.1`), containers `oc-NAME-{agent,chromium,postgres,dind}`,
  volumes `oc-NAME-chrome`, `oc-NAME-pg`, `oc-NAME-dind`, `oc-NAME-dind-run`, secret
  `oc-NAME-pg-password`. Both instances above run the app on port 3000 and Postgres on 5432 without
  conflict; each Chromium sees only its own pod. A named instance's Chromium opens a first tab titled
  `oc NAME` in desktop mode so you can tell the windows apart. Set `OC_CHROMIUM_MODE=headless` on the
  launcher when you want Chromium and DevTools without a window or physical security keys. The
  default is `wayland`. Switching modes restarts Chromium with the instance's existing profile.
- **Shared:** images, the `oc-home` volume (OpenCode login, sessions, the self-updated binary), the
  bridge, and the Postgres settings (`~/.config/oc-sandbox/postgres.NAME.env` overrides
  `postgres.env` for one instance). All agents mount all of `~/opencode-sandbox` (worktrees need the
  main repository's `.git`).
- **Working directory:** `construct/` for the default instance, `wt/NAME/` for others, or `-C DIR`.
  When a named instance is started from inside a sandbox repository, it defaults to a worktree at
  `wt/<repository path>/NAME` on branch `NAME`; `-W` or `-C` overrides this choice. Relaunching the
  instance reuses its recorded worktree. `-W REPO[:BRANCH]` turns the working directory into a git
  worktree of `REPO` on `BRANCH` (default: the instance name,
  created from `REPO`'s current `HEAD` if it does not exist). Worktrees use relative links
  (`git worktree add --relative-paths`; `worktree.useRelativePaths` is also set in the agents), so they
  work both inside the sandbox (`/sandbox/...`) and on the host (`~/opencode-sandbox/...`).
- **Git never runs on the host** inside `~/opencode-sandbox`: the repository is agent-writable, so its
  hooks and config could run code. `-W` runs `git worktree add` in a throwaway container without network,
  with hooks and fsmonitor disabled. Repository detection also runs in the isolated container;
  symlinked paths and repositories under `wt/` are refused. Existing worktrees must match the
  requested repository and branch. `-l` shows recorded worktree details.
- Instance names use `a-z`, `0-9` and inner `-`, up to 24 characters. The launcher reserves
  `agent`, `chromium`, `chrome`, `postgres`, `pg`, `dind` and `home`.
  `-i default -d [-a]` removes only the default instance. Bare `-d` acts on all of them.
- `oc-sandbox -i NAME -d` leaves the worktree alone; remove it with `git worktree remove` in a sandbox shell.

## What it creates

| Where | What |
|---|---|
| Podman (default instance) | pod `oc`; containers `oc-agent`, `oc-chromium`, `oc-postgres`, `oc-dind`; volumes `oc-chrome`, `oc-pg`, `oc-dind`, `oc-dind-run`; secrets `oc-pg-password`, `oc-pg-passfile`, `oc-pg-hba` |
| Podman (instance `NAME`) | the same with `oc-NAME` in place of `oc` (pod `oc-NAME`, `oc-NAME-agent`, ...) |
| Podman (shared) | images `oc-agent`, `oc-chromium` (and the pulled `quay.io/podman/stable` for `-D`); volume `oc-home`. A rebuild removes the previous build once no container uses it and it has no other tag; only images recorded in `built-images` are ever removed, never another image that happens to have these names |
| `~/opencode-sandbox/` | your workspace (`construct/`, `wt/NAME/`), plus `.bridge/` (request spool) |
| `~/.local/share/oc-sandbox/` | generated build files, the SELinux policy, `sb-level`, `pg-sig.key`, `built-images` (IDs of the images it built), and `bridge-stage/` (copies open in VS Code / Beyond Compare). This, the config directory, `~/.local/bin` and the systemd units must lie outside `~/opencode-sandbox`, and no step of their paths (including symlinks on the way) may pass through it; the script refuses to run otherwise (e.g. with `XDG_DATA_HOME` pointing into it, or at a symlink inside it) |
| `~/.local/bin/oc-bridge` and `~/.config/systemd/user/oc-bridge.{path,service}` | the host-side bridge |
| SELinux | module `oc_chromium` |
| `~/.config/oc-sandbox/` | **yours**: `postgres.env`, `postgres.NAME.env`, `postgres-init/` (never created or deleted by the script) |

## Troubleshooting

- **Chromium exits with "Permission denied" for the Wayland socket:** the SELinux module is missing. Remove
  `~/.local/share/oc-sandbox/policy/installed` and rerun; you will be asked for your admin password.
- **Security key not detected:** `oc-sandbox -k` shows what is seen. The key set is fixed when the container
  is created; plug the key in and rerun `oc-sandbox` (Chromium restarts, its profile is kept).
- **"profile in use" after a crash:** handled automatically; stale lock files are cleared when the
  Chromium container is recreated.
- **`-P`: "address already in use":** another instance (or a host program) uses that host port; `oc-sandbox -l`
  shows the mappings.
- **An agent gets "Permission denied" on a file in `~/opencode-sandbox`:** the file kept a label from
  elsewhere (for example after `mv` on the host); rerun `oc-sandbox` (any instance, `-n` is enough) to
  relabel.
- **"OpenCode … was started by an older version and copies everything it shows to this computer's log":**
  the running agent still has the old log setting, and that can't be changed while it runs. Exit it, then
  rerun. `-x` still opens a shell in it and shows the sentence as a note.
- **"OpenCode … was started under another seccomp profile or core limit; exit it, then rerun":** the
  running agent was started by an earlier `oc-sandbox`, or before a Podman update changed its default
  seccomp profile. Exit OpenCode in that instance and run the same command again; no pod or sidecar was
  changed.
- **"started under another seccomp profile or core limit; rerun with -p" (or `-D`):** the Postgres or
  docker-in-docker sidecar was started by an earlier `oc-sandbox`, or before a Podman update changed
  its default seccomp profile. Rerun once with `-p` or `-D` to recreate it; its data volume is kept.
- **"refusing to start because an unverified Python bytecode cache exists":** after updating from an
  earlier `oc-sandbox`, the first start can ask you to remove `tools/__pycache__` once because older
  runs created bytecode caches while current runs pass `-IB` and refuse unverified `.pyc` files. Remove
  only the reported directory with the printed `rm -r -- ...` command and retry.
- **Restarting from scratch:** `oc-sandbox -d -a -y && oc-sandbox -p` deletes volumes whose ownership
  it can verify and starts the default instance with [configured Postgres](services.md#postgres-configuration-required-for--p).
  See [Uninstall](#uninstall) to resolve any legacy volumes left behind.
- **Workflow inbox shows `inbox_unprojectable > 0` or a legacy run pauses with `lease_reconfirm_required` after upgrading:**
  timestamps past year 9999 (`9999-12-31T23:59:59.999999Z`) are refused fail-closed. Search the host
  daemon log for `Skipping unprojectable inbox item` to find the affected `item_id=`,
  `workflow_run_id=`, and `reason=`. Affected inbox items cannot be resolved through the dashboard
  (an attended CLI run-revocation command is not yet wired; host-side revocation via
  `revoke_run_in_tx` / `stop_paused_run` supersedes open gates cleanly without affecting valid
  sibling runs). For a pre-upgrade run paused at boot with `lease_reconfirm_required` because its
  persisted `lease_expires_at_us` exceeds year 9999, re-confirming it through the resume batch card
  with a bounded `fresh_lease_ttl_us` restores a valid lease.

## Uninstall

A named `-d -a` clears the saved worktree selection after the instance's volumes and secrets
are confirmed absent. If storage cleanup fails, the selection is retained for retry.

Global `-d -a` deletes owned OpenCode login and sessions, Chromium profiles, Postgres data and
Docker-in-Docker storage. Before running it, pause other tools and direct Podman commands that
change volumes or secrets in the same user store. The launcher serializes its own operations.
Podman looks up volume names and prefixes and cannot atomically verify labels and remove a volume.
Use the same quiescent store when starting Postgres with `-p`, which refreshes its secrets.

Global teardown requires both `oc.sandbox=1` and the exact `oc.instance` label expected for the
volume or secret name. It leaves in-use volumes and storage with unresolved ownership in place.
If Podman cannot verify the complete inventory or such storage remains, teardown reports the issue
and retains the host state, installation binding, and bridge spool for retry. Inspect the reported
volumes or secret IDs in the original Podman store. Back up legacy data and resolve ambiguous names
or ownership manually after verifying each resource, then retry. For an unlabelled legacy
Postgres secret, verify its origin and remove it by its full ID before retrying Postgres setup.
Existing containers can retain copies of deleted secrets. Review those containers separately if
you are retiring a credential.

Teardown removes `~/opencode-sandbox/.bridge/` and its queued requests and copies when cleanup
succeeds. If editor staging directories remain in `bridge-stage/`, close the editors or recover the
saved copies before retrying.
Use the same `XDG_DATA_HOME` for setup and teardown. The launcher retains the installed state and
staging paths for retries, even after stopping the bridge and removing its units.
If an older teardown removed the service before recording that binding, the launcher refuses to
adopt leftover pods, volumes or secrets. Restore the original service file from a trusted backup
or recover the staged edits and back up the legacy volumes before manually resolving those resources.
Successful teardown clears the installation binding and host state and retains the lock files.
A SELinux removal failure keeps host state and the workspace's `.bridge/` spool for retry.
Remove the checkout or extracted ZIP directory once teardown succeeds. The example uses the
[default install path](../README.md#install).

```bash
oc-sandbox -d -a -y &&
  rm "$HOME/.local/bin/oc-sandbox" &&
  rm -rf -- "$HOME/code/opencode-sandbox"
```

Project files and worktrees in `~/opencode-sandbox` are kept, along with your Postgres configuration.

## Remote sandbox workspace transfer and threat-model limits

> **Status — not yet usable:** `--remote` / `--remote=<NAME>` cannot be used yet because end-to-end remote verification is not complete. Do not rely on `--remote` for real work until verification passes and this notice is removed. Once verified, `oc-sandbox --remote --build-images [--rebuild] [-y]` builds the pinned rootless `agent` and `relay` images on the remote host after explicit confirmation.

On the SSH server, add this block after the global settings in `sshd_config`.
Replace `sandbox-user` with the username in `OC_SSH_TARGET` for the oc-sandbox profile.

```sshconfig
Match User sandbox-user
    AllowTcpForwarding remote
    AllowStreamLocalForwarding remote
    PermitListen none
    PermitOpen none
```

This permits reverse Unix socket forwarding and denies TCP forwarding for that
account. Putting these directives at the top level would restrict forwarding
for every user on the server. Run `sshd -t` to check the configuration before
reloading sshd. [OpenSSH server settings](https://man.openbsd.org/sshd_config#AllowStreamLocalForwarding)

When running a remote sandbox over SSH (`--remote` / `--remote=<NAME>`), workspace transfers are explicit, bounded, and fail-closed:

- **Outbound push (`--remote --push-workspace <SUBDIR>`):** Packs only a strict subdirectory of `~/opencode-sandbox` (refusing the sandbox root and `.bridge`), walks with `O_NOFOLLOW` and `dir_fd`, rejects symlinks, hardlinks, FIFOs, devices, and sockets, excludes `.git/hooks` (including nested repos and `.git/modules/*/hooks`), and enforces `<= 64` nesting depth, `<= 20,000` files/directories, and `<= 256 MiB`. Remote extraction streams into a newly created empty `0700` `ws-<12hex>/` workspace before the agent container is created. On failure, only the newly created `ws-<12hex>/` directory is removed and `active.json` is restored to the previous workspace; earlier session workspaces remain intact until an explicit `--remote -i <NAME> -d --purge-workspace`.
- **Workspace continuity and working directory (`-C <DIR>`):** Re-launching without `--push-workspace` reuses the instance's verified `0700` `ws-<12hex>/` active workspace (relabeling via Podman `:Z` for the new MCS pair, with zero host-side writes into the reused directory). `-C <DIR>` starts the remote agent inside `/sandbox/<DIR>` after verifying `<DIR>` is an existing user-owned non-symlink directory inside the workspace. `--remote -l` reports `workspaces=<count>` per instance, and exit output names `pull-patch` and `pull-files`. Workspace files under `/sandbox` (`~/oc-sandbox-remote-work/<instance>/ws-<12hex>/`) are kept across clean exits, while OpenCode conversation history stored inside the ephemeral remote container rootfs is **not** kept after a clean exit (unlike local launches).
- **Untrusted patch return (`--remote [-i <NAME>] pull-patch`):** Runs `git diff` (with an empty-tree fallback for unborn `HEAD`) and `git status --porcelain=v1 -z -uall` inside a hardened throwaway `:ro` container (`--network=none`, `--http-proxy=false`, `--image-volume=ignore`, `--restart=no`, `--cap-drop=ALL`, `--read-only`, seccomp, `RLIMIT_CORE=0`, `--memory=256m`, `--memory-swap=256m`, matching agent MCS level, no `:Z`) using an isolated tmpfs git-dir with an empty `config` (requiring a non-symlink `/sandbox/.git` and refusing `/sandbox/.git/commondir`), plus a per-invocation random separator nonce and length-framed transport. The workstation enforces `<= 32 MiB`, valid UTF-8, and zero NUL, control characters outside `\n`/`\t`, bare `\r`, or Unicode bidi override characters, writes the patch atomically (`0600`) under a `0700` `~/.local/share/oc-sandbox/remote-imports/<id>/`, prints printable-ASCII changed and untracked filenames, and never auto-applies it.
- **Untrusted file return (`--remote [-i <NAME>] pull-files --dest <NEW_DIR> [--compress]`):** Packs regular files inside a hardened throwaway `:ro` container (skipping symlinks, hardlinks, specials, and `.git`). The workstation enforces a `<= 256 MiB` pre-decompression wire cap, single-member gzip EOF and `<= 20x` expansion ratio, `<= 256 MiB` expanded / `<= 20,000` total file and directory entries (`<= 64` depth), rejects symlinks, hardlinks, specials, duplicates, all PAX headers, and any `.git` entries, refuses existing or sensitive `--dest` paths (`$HOME` root, top-level dot-paths under `$HOME`, repository/config/state directories), and extracts files masked to `0600` inside a new `0700` directory with `dir_fd`-anchored cleanup on failure.

### Remote threat-model limits

- Remote container inspection (`podman inspect`, SELinux labels, and relay readiness MACs) catches drift and limits container-escape blast radius on an honest remote host; it does **not** prove the remote host OS itself is uncompromised.
- While a remote session is open, a compromised remote host OS can use the active reverse-forwarded provider sockets, single-launch relay proofs, and worker tokens up to workstation session caps, read conversation text, modify the remote workspace, and tamper with tool results.
- Even against a compromised remote host, long-lived provider credentials, OAuth/refresh tokens, workstation SSH keys, subscription budgets, durable holds, exposure ledgers, and canary scanners stay strictly on the workstation. After detecting that SSH has exited, the workstation attempts every slot revocation before closing any broker. OpenSSH checks for server replies at 10-second intervals and allows three unanswered probes. A network gap lasting longer than about 40 seconds ends the remote session. A later VM acceptance test will measure the time until the last workstation slot denies access against the targets of `< 100 ms` after exit or reset and `<= 45 s` after silent loss.

### Remote Claude custody

- **Using Claude:** Sign in with `oc-sandbox claude connect LABEL --install-root PATH`. `status`, `attest-billing`, `recover-hold` and `disconnect` manage the account. A launch offers Claude when the account is signed in, its billing confirmation is current, its version matches and it has no hold. `--provider claude[/LABEL]` limits a launch to Claude. An account that cannot be offered is named with its reason, and the other providers start without it. If the folder with the Claude accounts is refused, for example because it is a link or others may write to it, it is not read, and one message gives the reason. When a Claude account takes part in a launch, its whole program folder is checked and `claude --version` runs without network, also if you then use only GPT or Gemini. A `providers.toml` without an enabled Claude account, or `--provider` with another provider, leaves Claude out.
- **Tools:** A new account starts with `tools = "off"`: Claude answers with text only. `tools = "on"` in `[providers.claude.LABEL]` is your own setting and gives Claude the sandbox tools. Every tool call then runs only inside the sandbox, may name only a tool that OpenCode listed when the conversation started, and passes the size limits and the account-email filter on the workstation.
- **Known limits:** After signing in to Claude again, start a new session. If a tool never returns its result, a question that is waiting behind it ends only after up to about 2 hours 28 minutes.
- **Pre-confirmation custody disclosure:** Before the interactive confirmation prompt on any `--remote` launch, `oc-sandbox` prints a plain-English remote-admin custody disclosure for **all** admitted remote providers (OpenAI, Google, and Claude) naming the remote host and noting that prompts, replies, tool results, and active session slots are visible on the remote host while credentials, tokens, budgets, and holds remain on the workstation; when a Claude slot is admitted, `oc-sandbox` additionally notes the Anthropic API / tools policy.
- **Workstation-side custody and remote isolation:** The workstation `ClaudeT2cBroker` holds the Claude install, OAuth credentials, rolling ledger, launch budget, and durable holds. On the remote host, each Claude slot gets its own `t2c_relay.py` sidecar (`--verify-ready` MAC attestation, distinct SELinux MCS category pair `L_k`), and the agent container receives only read-only `agent-claude/` mounts (`shim` `0500` RO `nosuid,nodev`, `routes.json` `0400` RO `nosuid,nodev,noexec`, empty `empty-config` `0500` RO `nosuid,nodev,noexec`) labeled `container_file_t:<agent_mcs>` with `OPENCODE_CLAUDE_PATH=/run/oc-claude/shim`, `CLAUDE_CONFIG_DIR=/run/oc-claude/empty-config`, and `OPENCODE_DISABLE_CLAUDE_CODE=true`.
- **Competing-credential and tunnel-cut safety:** Outbound `--push-workspace` scans locally before SSH, and the remote supervisor rescans the workspace root and `-C` ancestor chain fail-closed (`competing_claude_credentials`) before starting the agent container (preserving reused workspaces on refusal). Dropping the SSH tunnel mid-turn terminates the workstation Claude process, revokes the slot and retires remote relays and `agent-claude/`. It does not always leave a hold. A durable hold is written when a previous run did not finish cleanly, the usage of a call stays uncertain or unreported, usage exceeds its reservation, the workstation program fails, the check after a run finds something unexpected, a credential would have left the workstation, or the end of the Claude process cannot be confirmed. `oc-sandbox claude recover-hold <label>` clears it.
- **One serialized Claude turn per profile:** Each Claude profile runs at most one live holder process at a time and ends that holder after every normal reply so follow-up turns, title calls, and new conversations can start immediately; a nested Claude subagent launched inside an active Claude turn cannot claim the occupied slot and is refused until the parent turn finishes. If the client reads too slowly to receive a finished answer within the delivery timeout, it sees a connection error and the completed answer is still charged.
- **Outbound account-email filter and limits:** Unmodified Claude Code includes your Anthropic account email in model context. `oc-sandbox` captures `account.email` strictly in RAM from Claude Code's `initialize` response before redaction (never reading `.credentials.json` or writing the address to disk or logs) and stops any outbound turn, tool call, or hook frame containing the address without latching a durable hold or spending a route strike, unless the exact address (with ASCII email-token boundaries on both sides) was already sent from the sandbox during the same launch and profile. This filter is not airtight DLP: spelled-out, encoded, or partial leaks remain possible while Claude Code places the email in context, and a workspace file read by Claude that already contains your exact address triggers the launch exemption.
- **Direct `devbox` workstation preflight:** Launching `--remote` with Claude from `devbox` verifies user systemd bus reachability via `systemd_user_bus_env()` (without forwarding caller `XDG_RUNTIME_DIR` or `DBUS_SESSION_BUS_ADDRESS` through `oc-sandbox`), checks host `/run/host/usr/bin/{bwrap,python3}`, and verifies that unit-referenced paths are host-shared non-overlay paths before touching SSH.
- **Locked Tier 2 VM acceptance harness:** `tests/vm/remote_ssh_acceptance.py --with-claude` adds offline-verified receipt checks (`claude_t2c_relay_ready`, `claude_t2c_agent_claude_custody`, `claude_t2c_tool_round_trip`, `claude_t2c_zero_remote_creds`, `claude_t2c_tunnel_cut_revoked_and_held`, `claude_t2c_competing_cred_refused`) using fake `claude` only while keeping `QUEUE_EXECUTION_APPROVED = False`.
