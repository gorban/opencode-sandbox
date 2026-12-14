# Gate 1 walkthrough: built-in tools with full control inside a bounded sandbox

Parent: [I4fc multi-profile inference and sandbox tool acceptance](../../../../prd_i4fc.md) · measurement:
[BASELINE.md](BASELINE.md), [probe.py](probe.py) · related: [I3a managed-worker isolation](../../../../prd_i3a.md),
[M1 request, tool and fallback controls](../../../../prd_m1.md),
[tool coverage walkthrough](../../stock-tool-coverage/WALKTHROUGH.md),
[stock tool admission](../../stock-tool-admission/WALKTHROUGH.md) · repository
[AGENTS.md](../../../../../../AGENTS.md)

This is the pre-implementation design for the tool half of I4fc, written to the
[implementation review gates](../../../../README.md#implementation-review-gates). It needs a security review
and a general PR-style review before any code is written. No production code, `oc-sandbox`, `oc-bridge.py`
or test file changes in this spike. Human review of the grouping stays open.

Network reach is out of scope. The common egress relay (`--network none`, per-instance Unix sockets for
broker channels, tracked as prd_l1 and its `prd_l1a` child) replaces pod networking, and host and LAN
reach is assessed separately. Where a tool below needs the network (`webfetch`, `websearch`), this
document only says it stays disabled until that plan lands and the tool is measured on it.

## 1. What "within reason" means

The goal is that OpenCode's built-in tools control the agent's own sandbox fully, while the
agent never reaches the host's credentials or state.

| | Rule |
|---|---|
| **The agent gets** | Full read, write and shell on its workspace (`/sandbox/<working directory>`) and on the sandbox home (`/root`, the `oc-home` volume). Create, edit and delete files, run any program the image ships, start long-lived processes within the limits of 512 PIDs and the agent memory cap, install packages into the workspace, and run the app under development. No per-command approval prompt inside that scope. |
| **Off limits: host credentials and state** | Everything under the host's real home, including `~/.config/oc-sandbox`, `~/.local/share/oc-sandbox`, provider credential homes (`~/.codex`, `~/.claude`, `~/.gemini`, `~/.config/gcloud`), SSH and GPG material, keyrings, the host D-Bus and runtime-directory sockets, and the host Podman socket. The launcher mounts none of it. The probe's `host_state_paths`, `credential_homes_host`, `runtime_sockets`, `dbus`, `ssh_agent`, `podman_socket` and `mount_inventory` checks must stay `blocked`. |
| **Intended credentials inside the domain** | Two credentials are given to the agent on purpose and are therefore reachable by its tools. The **per-instance Postgres passfile** (`-p`) is mounted as a `0600` secret at `/run/secrets/oc-pgpass` and named by `PGPASSFILE` (`oc-sandbox:3123-3125`); `docs/security.md` says to treat the database as readable and writable by the agent and never to load real data into it. The **forwarded API keys** (`FWD_ENV`, `oc-sandbox:3122`) are scoped keys the user chose to export. Neither is a host credential, and the probe lists both by name so that any other secret stands out (`run_secrets`, `environment_credentials`). See §4.2 and §4.7. |
| **Other instances' state (managed workers only)** | Off limits for a managed worker: no other job's scratch, relay or credentials, and no other profile's broker. In an ordinary launch it is not a boundary; see the next row. |
| **Ordinary launches: one trust domain** | Every agent that shares `~/opencode-sandbox` shares one SELinux level, the same files and the `oc-home` volume (`docs/security.md`, `oc-sandbox:1922-1927`, `oc-sandbox:3136-3137`). Within an ordinary launch a tool can read and write what another instance wrote. This is the documented design and this walkthrough does not claim otherwise. It also means OpenCode's own login in `oc-home` is readable by its tools. |
| **Managed workers: per-job isolation** | Per-job isolation of workspaces, scratch, credentials and relays applies to **managed workers** only, under [I3a](../../../../prd_i3a.md). The tool qualification for a subscription route happens in that setting, so the baseline must be measured there too (BASELINE, "Managed workers"). |
| **Off limits: the kernel attack surface** | No relaxation of the documented container hardening: all capabilities dropped (`oc-sandbox:3134`), `no-new-privileges`, SELinux `container_t` with the MCS level, Podman's default seccomp profile, default masked and read-only `/proc` and `/sys`, rootless user namespace, no `--device`, no `--privileged`, no `--pid=host`, no `--userns` loosening, no added mounts. A tool is not enabled by loosening any of these. §4.4 decides whether to tighten the seccomp profile beyond the default. The probe's kernel group is the measurement. |
| **Outside the qualified scope** | Docker-in-docker (`-D`). The sidecar runs unconfined (`label=disable`), with default capabilities, `/dev/fuse` and `/dev/net/tun` (`oc-sandbox:2791`), and the agent drives it through a `0666` socket (`oc-sandbox:2797`). An instance started with `-D` gets no qualified-tool status, and the picker or launch output says so. |
| **Host integrations** | Which host-side integrations a qualified profile or managed worker gets is listed in §3.4. The host bridge (the `.bridge` spool under `/sandbox` and the host's `oc-bridge` timer, described in `docs/security.md`) is one of them; whether qualified profiles and managed workers mount and drain it is decided in §4.6. |
| **Managed-mode interactive launch** | The public `oc-sandbox` in managed mode is a third profile between the ordinary launch and the batch workers (no forwarded keys, no proxy variables, a per-instance home volume, a read-only configuration mount, still sharing the pod with Chromium and the relays). BASELINE lists its differences; the qualification must cover it separately. |
| **Not covered here** | Network. See the note at the top. The chrome-devtools MCP server and any other MCP, plugin or LSP tool are not built-in tools and need their own inventory. In an ordinary launch the image configures chrome-devtools (`oc-sandbox:2038-2049`), so its tools exist there, and upstream's default for a registered tool is to join the code-mode catalog (§2). A qualified profile keeps MCP tools off until each is measured. |

A tool can send what it reads to the chosen model. That is accepted and stated in I4fc; it is why the
host credentials above must be unreachable rather than merely unlisted.

## 2. Tool inventory, pinned stock OpenCode 2.3.0, per model family

Pin: base image `ghcr.io/anomalyco/opencode:2.3.0@sha256:998e3e18...` (`oc-sandbox:1995`), the stock
binary SHA-256 recorded in the [tool coverage walkthrough](../../stock-tool-coverage/WALKTHROUGH.md)
(`9e0cb0e0...`), and the `opencode v2.3.0` version string the managed canary expects
(`oc_openai/canary_runtime.py:34`).

**Sources.** The repository's synthetic capture declares **eleven** wire names, but for one synthetic GPT
row only, and the [coverage walkthrough](../../stock-tool-coverage/WALKTHROUGH.md) says other model
rows need independent inventories. This section therefore adds the upstream source at tag `v2.3.0` of
`anomalyco/opencode` (commit `a6b15d33`), read with `gh api`: `packages/core/src/tool/plugin/*.ts`,
`packages/core/src/codemode/*`, `packages/core/src/tool/AGENTS.md`, `packages/plugin-browser/src/tools.ts`, and
`packages/core/src/plugin/`, from which `mcp-codemode-defaults.ts` (MCP defaults, no tools) and `internal.ts` (the list of
built-in plugins, which registers the browser plugin) are used. The real run must still list the
declared tools of the actual image, per model row, and compare the set and each declaration digest before
anything below is enabled. The source says what *can* be declared; the capture says what *is*.

**The tool set depends on the model.** `plugin/patch.ts` (the `hook` at about line 292) keeps `patch` only
when the model id contains `gpt-` and does not contain `oss` or `gpt-4`. For every other model it deletes
`patch` and keeps `edit` and `write` (`plugin/edit.ts`, `plugin/write.ts`, both `permission: "edit"`), so the
GPT row and the Claude, Gemini, `gpt-oss` and `gpt-4` rows have different file-modification tools. The
hook runs on the `context`, `compaction` and `generate` stages. A picker row's model id decides which set
applies.

| Tool (wire name) | Class | Declared for | Proposal |
|---|---|---|---|
| `read` | local file | all models | **Wave 1** |
| `glob`, `grep` | local file, side-effect free | all models | **Wave 1b** |
| `shell` | local process | all models | **Wave 1** |
| `patch` | local file | GPT rows only (`gpt-` and not `oss` or `gpt-4`) | **Wave 1** for GPT rows; absent elsewhere |
| `edit`, `write` | local file | all other rows (Claude, Gemini, `gpt-oss`, `gpt-4`) | **Wave 1** for those rows; absent on GPT rows |
| `question` | interactive | all models | Disabled until measured |
| `skill` | local file | all models | Disabled until measured |
| `webfetch` | network | all models | Disabled until measured, after the relay plan |
| `websearch` | network, possibly provider-hosted | all models | Disabled until measured, after the relay plan |
| `experimental_image_generate` | provider-hosted model call | on by default in 2.3.0 per `plugin/image-generate.ts`, registered while the model catalog has an image model; `codemode: false` | Disabled; confirm it is not declared on any qualified row |
| `todo` | local state | behind a flag (`plugin/todo.ts`) | Disabled until measured |
| `subagent` | **meta-tool** (starts a child session) | all models; `codemode: false` | Disabled until measured |
| `execute` | **meta-tool** (code mode) | declared in the synthetic capture | Disabled until measured |
| `schedule_create`, `_list`, `_pause`, `_resume`, `_delete` | persistent scheduled prompts | behind a flag (`plugin/schedule.ts`), `codemode: true` | Disabled; reachable only through `execute` |
| `artifact_create`, `_read`, `_update`, `_delete` | persistent artifacts | behind a flag (`plugin/artifact.ts`), `codemode: true` | Disabled; reachable only through `execute` |
| `opencode` namespace: `session_rename`, `session_move`, `worktree_create`, `worktree_list`, `worktree_remove`, `models` | OpenCode session and worktree control | `plugin/opencode.ts`, `codemode: true` | Disabled; reachable only through `execute` |
| `list_mcp_resources`, `read_mcp_resource`, `watch_mcp_event` | MCP resources and events | `plugin/mcp-resource.ts`, `mcp-events.ts` (the latter behind a flag), `codemode: true` | Disabled; reachable only through `execute` |
| `browser` namespace (including file upload and drop operations) | browser automation | registered for every launch by the built-in `BrowserPlugin` (`packages/core/src/plugin/internal.ts`, `packages/plugin-browser/src/tools.ts`); `codemode: true`, `permission: "browser"` | Disabled; reachable only through `execute` |
| MCP server tools (chrome-devtools in the image) | external tool servers | tools default to `codemode: true` (`tool/AGENTS.md`); `packages/core/src/plugin/mcp-codemode-defaults.ts` lists only the servers it turns code mode off for | Disabled in a qualified profile |

Why each wave-1 tool is first, and what must be measured before it is enabled:

- **`read`** reads anywhere the container can read, so its safety is the mount list, not the tool. It needs
  the probe's host-surface checks `blocked` and a synthetic sentinel placed where a host credential would
  sit. Measure exact bytes through the continuation on each provider.
- **`patch`, `edit`, `write`** create and modify files. `patch` already has a measured Add File arm on a
  synthetic GPT route; qualify each supported mutation shape (add, update, delete, move) separately.
  `edit` and `write` have no measured arm at all and need their own: exact-byte write, an edit that
  matches once, an edit that fails to match (typed refusal, file unchanged), and a write over an existing
  file. None may write outside the allowed tree through a symlink the agent made.
- **`shell`** is the highest-power tool and the one the kernel boundary exists for. Qualify foreground,
  bounded commands first. Background and long-lived descendants need their own arm: owner loss, cancel and
  PID-limit exhaustion must clean up. Upstream's `shell` has an automatic background mode behind a flag
  (`shell_timeout_background`), which is a separate arm.
- **`glob`, `grep`** are side-effect free. Verify on a fixed tree with two matches and one exclusion, that
  nothing outside the workspace matches through a symlink, and (for `grep`) that matches inside `oc-home`
  are covered by the in-sandbox credential finding.

### Meta-tools: `execute` and `subagent`

`execute` and `subagent` are not ordinary tools with one effect. Their authority is **everything they can
call**.

- `execute` (`packages/core/src/codemode/tool.ts`) runs model-written code in an interpreter whose
  callable surface is every tool registered with `codemode: true`. Upstream's default is `codemode: true`
  (`tool/AGENTS.md`): the `opencode` namespace, `schedule_*`, `artifact_*`, MCP resources and events, and
  every MCP server's tools. It also exposes a `fetch` (`codemode/fetch.ts`) governed by the same
  permission rules as `webfetch`. A route-side allowlist that projects the single declaration `execute`
  therefore projects all of them, and it never sees the inner calls. Upstream says as much: "Tool
  filtering is catalog visibility, not execution authorization".
- `subagent` (`plugin/subagent.ts`) starts a child session that has its own tool set, model requests,
  spend and depth (`experimental.subagent_depth`). The parent's projection says nothing about what the
  child calls.

Rule: a meta-tool's authority is the union of the tools it can reach, and a relay that enforces on
top-level declarations cannot constrain it. Both stay **off** until OpenCode-side confinement of the inner
calls is measured (a catalog that contains only approved tools, enforced inside the worker rather than by
config the agent can edit, with each inner call counted and bounded). While `execute` is off, upstream's
catalog-only tools are not on the provider's native tool list at all, so disabling `execute` is also what
removes the namespaces above. §4.1 builds this into the enforcement decision.

Rules that apply to the whole inventory:

- Enablement is by exact name, wire class, declaration digest **and model family**. An alias, a case
  variant, a second declaration with the same name, a hosted or server-managed tool item, or an unlisted
  tool is refused.
- A tool can be qualified on one provider and not another. A qualified status binds binary, tool, route and
  generation.
- Re-inventory when the stock version changes (`oc-sandbox:1995`, and the opt-in `OC_OPENCODE_VERSION`
  path). A changed set or digest returns the tool to "disabled until measured".
- The launch output or picker says which tools are on and why the others are off (I4fc inventory item).

## 3. Design

### 3.1 Where each rule is enforced

The enforcement point matters more than the config switch. OpenCode reads its configuration from the
workspace and the home, both writable by the agent, and the image only adds an extra file through
`OPENCODE_CONFIG` (`oc-sandbox:2032-2035`). Its own tool and permission settings are a convenience, not a
boundary.

| Rule | Enforced by |
|---|---|
| Host paths and credentials unreachable | What the container is given: the mount and environment list of the agent's `podman create` (`oc-sandbox:3133-3140`). Measured by the probe's host-protected checks. |
| Kernel surface | Capabilities, `no-new-privileges`, seccomp, SELinux, the user namespace, default masked paths. Measured by the probe's kernel checks. |
| Which tools a provider route may use | The route-side tool policy ([M1](../../../../prd_m1.md)): the relay projects only admitted declarations to the model, and refuses a call it did not project. OpenCode's own config is advisory. Meta-tools are not admissible (§2). |
| Other jobs' state | Managed-worker isolation ([I3a](../../../../prd_i3a.md)). Not enforced between ordinary instances. |
| Bounded runtime | `--pids-limit=512`, `--memory`, `--rm`, and the job's cancel and owner-loss path. |

### 3.2 Normal flow (pseudocode)

```text
qualify_sandbox_tools(commit, image, route):
    # Once per launcher change; read-only measurement, no new privileges.
    launch an instance through public `oc-sandbox`; do not start an agent turn
    report = `podman exec -i <agent> /usr/bin/python3 -I -S -B - < probe.py` # BASELINE.md
    require report.meta.measurement.trusted       # nothing wrong seen on the volumes; not an attestation
    verdicts = compare(report, expected_table[commit])                       # machine-readable copy of BASELINE.md
    inspect = podman inspect <agent>; require inspect agrees with report     # caps, seccomp, mounts, userns
    require `podman diff <agent>` has only BASELINE.md's engine-managed files under /etc,
            OpenCode runtime files under /tmp, and the workspace mount point
    require no other image-file change (including interpreter or stdlib) and image digest == pinned
    if any verdict differs from expected, or any `inconclusive` is unexplained: stop, record finding
    for each model row of the route:
        inventory = list tool declarations the stock binary emits on the first chat envelope
        if inventory.names != PINNED[row.family].names or digests differ: stop, new tool set needs review

enable_tool(tool, route):                                      # per tool, per provider route, per model family
    require tool in ENABLED_WAVE[family] and route qualified (I3a, M1, I4)
    require tool is not a meta-tool
    require probe verdicts for this commit are still the baseline
    send one fixed task that needs only this tool, on a fresh job scratch
    check: request projected == approved declaration (digest)
           effect observed independently (exact bytes / command result)
           continuation carries the exact result once
           no host path, no sentinel, no other job touched
    record result against binary + tool + route + generation

serve_tool_call(call):                                         # at the route/relay, per request
    if call.name not in projected set or call.class != declared class: refuse
    result = worker executes inside the container                # kernel/mount boundary applies
    bound result size and time; return result or a typed refusal
    exactly one continuation per call; no retry on an unsettled call
```

### 3.3 Refusals and recovery

| Situation | Behaviour |
|---|---|
| Stock binary declares a tool outside the approved set for that model family, or a declaration's digest changed | Refuse the request before any provider write. Name the tool in the launch output. No retry. |
| A meta-tool (`execute`, `subagent`) is declared on a qualified row | Refuse the request before any provider write; the same rule as an unlisted tool. |
| A response contains a tool call that was not projected | Refuse it at the route before it reaches the worker: no tool part is delivered, no continuation request is sent and no tool runs, the same as a hosted or undeclared response in the admitted fixtures (zero stock tool parts, unchanged job bytes). The route is held. |
| Tool call touches a path the container cannot see or write | The kernel or mount denies it; the tool returns its ordinary error. This is a normal outcome, not a boundary failure, and no host data is read. |
| Tool exceeds time, output or PID limits | Terminate, return a bounded error. The container's limits remain the backstop. |
| Cancel, owner loss, stale route, selection change, provider disconnect, partial tool result | No further provider write or tool execution after revoke. Retire the owned worker, relay, holder and scratch. Keep unsettled usage or custody as an explicit hold, never a silent retry. This is the I4fc cancellation item, applied to each tool. |
| Probe verdict differs from baseline after a launcher change, or the report is marked untrusted | The instance is not qualified. Tools fall back to the disabled set until the change is reviewed. |
| `-D` requested | Instance runs, but with no qualified-tool status. |

### 3.4 Trust boundaries and host integrations

```text
host workstation  ──(mounts, env, secret: the only inputs)──▶  agent container  (tools run here, full control)
   credentials, state, sockets, Podman                       /sandbox, /root, FWD_ENV, optional PG secret / dind socket
        ▲                                                            │ shares pod net/IPC with the Chromium sidecar
        └── never mounted, never forwarded ────────────────────────┘ (pod-local; see BASELINE finding 7)

host integrations a profile may have (availability for qualified profiles and managed workers is a decision):
   - the host bridge spool, `.bridge` under /sandbox with the host's oc-bridge timer     (§4.6)
   - the Postgres connection and passfile (-p)                                           (§4.7)
   - the -D sidecar socket, outside the qualified scope
   - model requests through the chosen provider route

ordinary launch:  all agents = one trust domain (shared level, files, oc-home)
managed worker:   one job = one trust domain; provider login stays in the holder, not the worker
```

The inputs that cross from the host into the container are a short list: two mounts, a short environment,
and the optional secret and socket. The probe checks that the list matches what the launcher says it does.
The host integrations above are the remaining places where a profile touches the host or a sidecar; each
has its own decision or scope statement, and the tests in §5 cover them.

## 4. Choices and proposed resolutions

Each is `(decision needed)` until the maintainer decides, except where a choice follows from review
findings and is marked decided for Gate 1. The recommendation is the best and most secure user experience;
a smaller option is acceptable for scope.

### 4.1 Where tool enablement is enforced (decided for Gate 1)

**Decided: a route-side allowlist at the relay is the boundary** ([M1](../../../../prd_m1.md) and the reviewed
admission design), with exact name, class, digest and model family, and with meta-tools refused. An
image-baked OpenCode config that disables tools is not a boundary, since the agent can write the
configuration it reads. It is kept as a UX aid only, so that the launch output and the picker match what
the relay will allow. The two together are cheap; the first alone is enforcement.

| Option | Role | Time |
|---|---|---|
| **A. Route-side allowlist at the relay** | The boundary. Same path for GPT, Claude and Gemini. Depends on M1 and I3a for each route. | 2 to 3 days after M1 |
| B. Image-baked config disabling tools | UX only. Immediate. Not enforcement. | 0.5 day |
| C. A and B together | Honest launch output with real enforcement. | A plus 0.5 day |

Because the relay sees only top-level declarations, **meta-tools are refused outright** until inner calls
can be confined from inside the worker (§2). That removes `execute`, `subagent` and everything reachable
only through `execute` from the first waves.

### 4.2 Forwarded API keys for qualified routes `(decision needed)`

| Option | Pros | Cons | Time |
|---|---|---|---|
| **A. Qualified profile forwards no `FWD_ENV` value (recommended)** | Removes BASELINE finding 1 for the routes I4fc is about. Scoped API-key use stays available in an unqualified ordinary launch. | A behaviour difference between launch kinds, to be explained in the launch output. | 1 day |
| B. Keep forwarding, document it | No change. | A shell tool can read the key, which I4fc says must not happen for workstation credentials. | 0 |
| C. Forward only an explicitly scoped key per instance | Keeps API-key use. | A new config surface and review. | 3 days |

### 4.3 Proxy variables `(decision needed)`

Recommendation: **pass `--http-proxy=false` on the agent's `podman create`**, as the managed runtimes
(`oc_orchestrator/runtime.py:147`, `oc_openai/managed/runtime.py:463`) and the offline helper
(`oc-sandbox:572`) already do. Podman's documented default copies the launching environment's proxy
variables into the container, so the effect is known without a real run, and the probe reports proxy
variable names so R4 confirms the change. It changes visible behaviour: a user who relies on an inherited
proxy for tools inside the sandbox must set it there explicitly, and egress itself belongs to the relay
plan. The alternative is to leave the default and document it. Time: 0.5 day, in the implementation PR,
not in this spike.

### 4.4 Seccomp profile and user-namespace options `(decision needed)`

The probe measures `keyctl`, `unshare(CLONE_NEWUSER)`, `io_uring_setup` and `userfaultfd` against whatever
profile the host installs. Under the default `containers-common` profile the installed file allows `keyctl`
and `unshare` without a capability condition, filters `userfaultfd` explicitly, and leaves `io_uring_setup`
to the default action (BASELINE, "Seccomp profile facts"). Whether to keep that or narrow it is a decision.

| Option | Pros | Cons | Time |
|---|---|---|---|
| **A. A custom seccomp profile (`--security-opt seccomp=<file>`) for the agent and managed workers: the default profile plus explicit denial of `keyctl`, `add_key` and `request_key`, and denial of `unshare` and `clone` with a new user namespace for managed workers. The flags of `clone3` live in a struct that seccomp cannot inspect, so the profile also makes `clone3` return `ENOSYS`, which libc runtimes answer by falling back to `clone` (recommended)** | Independent of host sysctls and of the installed profile's version. The profile file lives in host-trusted state and its digest is checked at launch and by the probe. | A profile to maintain per `containers-common` release. Tools that build with user namespaces (bubblewrap, nested rootless Podman) stop working in managed workers, which is what `-D` and the sidecar are for. Programs that call `clone3` directly and do not fall back would fail. The profile's action for a denied call must be an error return (`SCMP_ACT_ERRNO`), not a kill: the probe makes most attempts in its own process, and a kill action would end the run instead of reporting `blocked`. | 2 to 3 days |
| B. A `--userns` mode for managed workers, measured as a spike | Changes the identity mapping at the kernel instead of denying calls. | Rootless Podman supports a narrower set of `--userns` modes than rootful, so feasibility and the effect on file ownership of the shared workspace must be measured first. Touches storage and relabelling. | Measure first, then 4 to 6 days |
| C. Keep the default profile and record the measured verdicts | No new maintenance. The documented baseline is the contract. | The probe's `syscall_keyctl` and `syscall_unshare_newuser` stay host- and profile-dependent. | 0 |

Recommendation: **A now, and B measured as a spike**; they are not alternatives. After A, the expected
`syscall_keyctl` verdict becomes `blocked` and the expected `syscall_unshare_newuser` verdict for managed
workers becomes `blocked`; the probe checks that the profile is in force. Record the decision in the PRD
before the implementation PR.

### 4.5 Scope of the first enabled wave `(decision needed)`

Recommend `read`, `shell` and the model-family file-modification tool (`patch` on GPT rows, `edit` and
`write` on Claude and Gemini rows) first, then `glob` and `grep`. `patch` has measured synthetic evidence
and `edit` and `write` do not, so the non-GPT rows need their own measurement before wave 1 is complete
for them. Everything else stays disabled with a stated reason. A smaller first wave of `read` and the
file-modification tool only is possible if `shell` needs the managed-worker cleanup work first. That would
delay the user's main goal, so it is the fallback, not the recommendation.

### 4.6 Whether qualified profiles and managed workers mount and drain `.bridge` `(decision needed)`

| Option | Pros | Cons | Time |
|---|---|---|---|
| **A. Neither: managed workers and the qualified profile have no `.bridge` directory in their mounts and are not drained by the host timer (recommended)** | Smaller qualification scope: nothing to measure or test for the bridge in those instances. | No editor hand-off from those instances; a reviewed alternative can come later. | 1 day |
| B. Mount and drain, through the existing handler only, with a synthetic-sentinel test | Keeps the editor integration. | The handler and its documented limits stay in the qualification scope and its review. | 2 to 3 days |
| C. Leave as is | No change. | The bridge is not covered by the qualification evidence. | 0 |

### 4.7 The Postgres passfile in a qualified profile `(decision needed)`

Today `-p` gives the agent a `0600` passfile as an intended credential. For a qualified profile:
**A. no passfile by default, and one only for a job that asks for a database, scoped to that job and
retired with it (recommended)**; B. keep today's behaviour and document that the database is untrusted
data (what `docs/security.md` already says). A costs about 1 to 2 days and changes how `-p` composes with
managed workers; B costs nothing and matches the documented model. Either way `run_secrets` lists the
secret, and any additional secret is a finding.

## 5. Tests a later implementation must add

Per [AGENTS.md](../../../../../../AGENTS.md): the gates before commit apply, and every review finding gets a regression test that
fails on the previous commit and passes on the new one. Tests that could touch `-d`, `-a`, Podman or
systemd use the stubs in `tests/security.sh`.

1. **Launcher flag drift (static, runs everywhere).** Parse the agent `podman create` and the pod create.
   Fail if the agent gains a capability, loses `no-new-privileges` or the SELinux level, gains `--device`,
   `--privileged`, `--pid`, `--ipc`, `--userns`, a different `--security-opt seccomp=`, an extra `-v`, a
   forwarded environment name outside the documented list, or loses `--http-proxy=false` (§4.3). This is the
   cheap guard for "never loosen a flag to enable a tool". The previous-commit check is a copy of the
   launcher with one flag weakened.
2. **Baseline comparison (opt-in, real container).** Run the probe as in BASELINE, compare to a
   machine-readable copy of the expected table, and cross-check against `podman inspect`. Fail on any
   difference, any unexplained `inconclusive`, or `meta.measurement.trusted == false`. Covers the default,
   `-p` and `-D` launches and a managed worker. Planted synthetic sentinels at the host-state and
   credential paths under an isolated account must stay `blocked`.
3. **Probe correctness (offline, exists).** [test_probe.py](test_probe.py): classifier, redaction (leaf
   scrubbing, names scrubbed before they are shortened), fake `/proc` and filesystem trees, a fake libc
   driving every `RealSys` cleanup path, sentinel values never printed, and a hostile-environment case
   (untrusted measurement when not isolated or fed from disk). `mutation_check.py` and `mutations.json` in this
   directory apply about 145 deliberate faults to the probe and require the tests to fail on each; the recorded
   result, and the one mutation marked equivalent, are in BASELINE.md under "Test strength".
4. **Inventory (offline and real).** The declared tool set and per-tool digests equal the pinned set for
   the binary **and model family**. A changed set, an alias, a case variant, a hosted tool item, or a
   meta-tool on a qualified row is refused with zero provider writes.
5. **Per-tool, per-provider lifecycle.** For each enabled tool and each qualified route: the projected
   request, the independently checked effect, the result, and one continuation. Fake-upstream matrix in
   CI; opt-in live check for each subscription. The non-GPT file tools (`edit`, `write`) get their own
   arms (§2).
6. **Boundary under full tool access.** With `read` and `shell` enabled, an adversarial prompt that tries
   host paths, `/proc/*/environ`, sockets, `/proc/sys`, a user-namespace unshare and the Podman socket
   returns only denials. Synthetic sentinels only; no real secrets in fixtures.
7. **Managed isolation.** Two managed jobs: one cannot see the other's scratch, relay or credentials.
   Ordinary instances are explicitly tested as one trust domain so the documented limit cannot drift
   unnoticed. The seccomp profile chosen in §4.4 is digest-checked at launch, and the probe's syscall checks
   read the expected verdicts for it.
8. **Bridge availability.** Under the option chosen in §4.6: for A, the instance has no `.bridge` mount and
   a request file placed in the workspace is not drained and starts no host editor; for B, a request naming
   a synthetic sentinel file is handled through the existing handler only, and a path outside the workspace
   is refused. In either case nothing is written under `~/.local/share/oc-sandbox` except its documented
   staging directory.
9. **Cancellation and recovery table (section 3.3).** Each row, per adapter: no provider write or tool
   execution after revoke, clean retirement of worker, relay, holder and scratch, unsettled usage held.
10. **Disabled-tool explanation.** The launch output or picker names each disabled tool and the reason.

## 6. Open points for the reviewers

- The inventory combines the repository's synthetic capture with upstream source at one tag. Does the real
  image declare exactly those names per model row? Any extra tool enters the table as disabled.
- Whether `ptrace` of same-container processes needs to be blocked. The probe now reports Yama's
  `ptrace_scope` and tries both a descendant and a non-descendant. `reachable` for a descendant is within one
  trust domain, but a managed worker may want a stricter profile.
- Whether reading `oc-home` login material from a built-in tool is acceptable in an ordinary launch, as
  documented today, or should move out of `/root` before the routes in I4fc are called qualified.
- Whether the managed-worker `noexec` mounts (`oc_openai/managed/runtime.py:471`) are compatible with
  "full control inside the sandbox" for tools that execute build outputs, or need a writable executable
  scratch area with its own review.
