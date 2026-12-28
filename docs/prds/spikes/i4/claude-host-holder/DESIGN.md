# I4 · Host-held Claude Code subscription route (T2c placement b)

Parent [I4 gateway](../../../prd_i4.md#host-only-claude-subscription-routing) ·
related [I4b Claude sign-in](../../../prd_i4b.md) · [I4fc multi-profile acceptance](../../../prd_i4fc.md) ·
[M1 provider-side tool policy](../../../prd_m1.md) · [I4d billing and instances](../../../prd_i4d.md)

**Route.** Claude runs as the unmodified `claude` binary on the user's host, signed in with the
user's subscription. OpenCode's tools are offered over MCP (`mcp__opencode__*`)
and execute only inside the sandbox. No Claude credentials enter the sandbox or a remote computer.
The user performs sign-in. The first runs with a real account are open items in
[I4](../../../prd_i4.md#host-only-claude-subscription-routing).

## T2c: process structure and security analysis

**Process structure.** OpenCode starts the user's unmodified `claude` through the Agent SDK, with
one process per conversation. `claude` runs its own loop with its built-in tools off. OpenCode's
tools are served to it over an in-process MCP server named `opencode`. When `claude` calls a tool,
the call travels back over the SDK's control protocol, OpenCode runs it inside the sandbox with its
usual permission prompts, and the result returns the same way (P15, P16). Under placement (b), a
shim at `OPENCODE_CLAUDE_PATH` relays the SDK's stdio to a hardened holder on the host, which runs
`claude`.

**Scope.** T2c is a harness route: the subscription-backed `claude` binary runs its own loop on the
host while OpenCode executes sandbox tools. By contrast, direct API routes relay model requests for
OpenCode's own loop through the host broker.

**Placement (a): `claude` and its login inside the sandbox. Rejected.** The agent has file and shell
access to the credential and has a network path, putting a subscription credential in the
agent-writable sandbox.

**Placement (b): host holder. Viable only with the invariants below.** Tools still execute in the
sandbox, and the credential never leaves the host. The hazard is that the SDK side is
sandbox-controlled, and it decides spawn options, settings, environment, prompt text and session IDs.
P16 maps OpenCode config to Claude Code environment variables: `settings.baseURL` to
`ANTHROPIC_BASE_URL`, `headers` to `ANTHROPIC_CUSTOM_HEADERS`, `body` to `CLAUDE_CODE_EXTRA_BODY`,
and also `ANTHROPIC_API_KEY` and `ANTHROPIC_AUTH_TOKEN`. A sandbox that set the first would send
the host's OAuth bearer to an attacker endpoint. One that set an API key or auth token would change
the credential used and who is billed, because P2 ranks those variables above the subscription
login. Prompt text reaches `claude` unless the holder stops it from interpreting that text (I2).
Session identifiers resolve against the holder's store unless the holder owns them (I3).

### Named holder invariants

Each invariant is enforced by the holder itself and has a test in the fake-`claude` fixture. A
violation retires the conversation (see [Refusal action](#refusal-action)).

- **I1. Fixed launch.** The holder builds argv, settings and environment from its own constants. It
  treats every SDK-supplied spawn argument, option and environment variable as one of three kinds,
  named in [Launch inputs the holder honours](#launch-inputs-the-holder-honours): honoured and
  validated; expected with the value the replay recorded, then replaced by the holder's own constant
  (any other value is tampering, refused and counted); or refused. Anything not named in the first
  two kinds is refused. It clears the redirecting and re-keying variables above and any others that
  reconfigure requests. It uses a private host config directory, an empty working directory (see
  I10), the environment constants below and nothing else. It forces built-in tools off,
  `settingSources: []`, strict MCP configuration, no skills and `disableAllHooks`, the values the stock
  provider itself sets (P16). The permission mode differs on the two sides. The stock provider passes
  `dontAsk` to the shim, and the holder accepts only that value there. The holder starts `claude` with
  `--permission-mode=default` and requires `default` in its `initialize` answer and its `system/init`
  frame, because `claude` 2.1.355 forces that mode while it scrubs the environment of its
  subprocesses (`CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1`). A fixed managed-settings file,
  provided by a read-only, host-controlled directory mounted over `/etc/claude-code` inside the
  process's namespace and containing only `managed-settings.json`, so host drop-ins under
  `managed-settings.d/` and a host `managed-mcp.json` (both P19) are not visible, holds
  `crossSessionInbound: "refuse"`, `permissions.deny` of `SendMessage` and `ListAgents`,
  `disableAllHooks`, `disableRemoteControl: true`, `channelsEnabled: false` and
  `forceLoginMethod: "claudeai"` (which backs the I6 check on the login method). The reference says
  `channelsEnabled: false` is the same as unset, so for channels the file also relies on the strict
  launch (no plugins, fixed argv); see paths 12 and 13. Managed settings rank above the `--settings`
  flag and every other file source (P19), so nothing the sandbox or the SDK sets at flag level can
  undo them. They turn off the peer-messaging inbox (path 11 below). It loads no settings, hooks,
  plugins, skills, memory or MCP configuration from disk, and the holder's settings files are
  read-only to the `claude` process. Test: a sandbox-supplied `ANTHROPIC_BASE_URL`,
  `ANTHROPIC_API_KEY`, a tampered `settings` value and an added `mcpServers` entry are each refused
  and counted, and none reaches the spawned child's argv or environment.
- **I1a. Environment constants.** The holder's environment is a closed list. The first group is the
  provider's own isolation set (`ISOLATION_ENV` in `claude/query-options.ts`, P16), which the holder
  must reproduce because it builds its environment from scratch. The second group keeps the binary
  from contacting destinations the egress policy (I8) denies and from changing itself. Variable
  names in the second group are from the Claude Code environment-variable reference (P17). Each
  variable has one fixture assertion that the child's environment holds exactly this value.

  | Variable | Value | Why |
  |---|---|---|
  | `ENABLE_TOOL_SEARCH` | `false` | Without it, every `opencode` tool is hidden until searched for (P16 comment) |
  | `CLAUDE_CODE_DISABLE_ADVISOR_TOOL` | `1` | The advisor tool makes extra model calls on the plan |
  | `DISABLE_AUTO_COMPACT` | `1` | OpenCode compacts instead |
  | `CLAUDE_CODE_DISABLE_AUTO_MEMORY` | `1` | No notes written under the profile |
  | `CLAUDE_CODE_DISABLE_CLAUDE_MDS` | `1` | No CLAUDE.md files loaded |
  | `CLAUDE_CODE_ENABLE_AWAY_SUMMARY` | `0` | No recap calls |
  | `MAX_MCP_OUTPUT_TOKENS` | `200000` | The provider's value; OpenCode truncates first |
  | `CLAUDE_CODE_SIMPLE`, `CLAUDE_CODE_EFFORT_LEVEL`, `MCP_TOOL_TIMEOUT` | unset | The first would skip the subscription login, the second would override effort, the third would cap tool calls (P16) |
  | `DISABLE_AUTOUPDATER` | `1` | No background updates (P17) |
  | `DISABLE_UPDATES` | `1` | Stricter: stops manual `claude update` and `claude install` as well (P17) |
  | `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` | `1` | Covers auto-updates, telemetry, error reporting, feedback and release-note fetches (P17) |
  | `DISABLE_TELEMETRY` | `1` | Opt out of telemetry; the reference says it also disables feature-flag fetching (P17) |
  | `DISABLE_ERROR_REPORTING` | `1` | Opt out of error reporting (P17) |
  | `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` | `1` | Strips credentials from the environment of any subprocess `claude` starts; the reference says this "reduces what a prompt injection attack can read". The replay records every `execve` of the child and asserts the exact expected set, so this is a second layer should any other process ever appear (P17) |
  | `CLAUDE_CODE_SKIP_PROMPT_HISTORY` | `1` | Skips writing prompt history and session transcripts to disk. `persistSession: false` may not cover prompt history in the shared config directory (P17) |
  | `CLAUDE_CODE_DISABLE_FILE_CHECKPOINTING` | `1` | No file checkpoints written (P17) |
  | `CLAUDE_CODE_DISABLE_FILE_MENTIONS` | `1` | Second layer under verbatim mode: stops `@` mention expansion (P17) |
  | `CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS` | `1` | Removes the git status snapshot, which would otherwise make `claude` run `git` in the working directory (P17) |
  | `DISABLE_LOGIN_COMMAND`, `DISABLE_LOGOUT_COMMAND`, `DISABLE_EXTRA_USAGE_COMMAND`, `DISABLE_INSTALL_GITHUB_APP_COMMAND` | `1` | Hide the commands that change the login, buy extra usage or install an app, in case verbatim mode ever regresses (P17) |
  | `CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY` | `1` | No session-quality survey traffic (P17) |
  | `CLAUDE_CODE_DISABLE_CRON` | `1` | Turns off session-scoped scheduled tasks: `/loop` and `CronCreate` become unavailable and scheduled tasks stop firing (P17) |
  | `CLAUDE_CONFIG_DIR`, `HOME` | holder private paths | One profile, no other files |
  | `PATH` | the pinned tree's directory only | Nothing else to execute |
  | `TMPDIR`, `XDG_RUNTIME_DIR` | private per-process directories inside the namespace | The socket's default location depends on the runtime directory (path 11) |
  | `LANG` | `C.UTF-8` | Fixed locale |
  | `CLAUDE_CODE_MAX_OUTPUT_TOKENS` | from the validated launch input, or unset | See the launch-inputs table |
  | `ANTHROPIC_*`, `CLAUDE_CODE_USE_*`, proxy and certificate variables | unset | Redirect or re-key the host login |

  `CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST` (ignores endpoint and authentication variables from
  settings files, P17) is a candidate. Adopt it only if the replay shows the SDK's model selection
  still works with it set. Disabling feature-flag fetching can change what the binary does, so the
  replay is taken with these constants set. Whatever traffic remains is the allowlist for I8, taken
  from the replay and the egress policy's deny log, not guessed.
- **I2. Verbatim prompts and an exact binary pin.** The stock provider sets `verbatimPrompts: true`,
  and its probe pins a minimum version of 2.1.248 because older binaries "silently ignore" the
  option and can interpret user text as Claude commands (P16, `claude/probe.ts`). OpenCode has
  already expanded `/commands` and `@file` mentions, so `claude` must not do it again. In placement
  (b) an unexpanded `@<host path>` in sandbox-authored text, including the checkpoint catch-up that
  embeds repository and tool output, would otherwise be read on the host. The holder sets verbatim
  mode itself and does not trust the sandbox to. **Exact pin.** The closed table, its field names
  and its drop list are recorded from a replay of one binary. Claude Code updates itself by default,
  and a newer build can add variables, flags and init or account shapes that the replay never saw.
  Before **every** spawn the holder therefore verifies the digest of the **whole installed tree**
  the binary runs from (the executable and every file it loads, not the executable alone), and that
  its own `claude --version` equals the replayed version, under the native-executable provenance
  rules in [I4d](../../../prd_i4d.md#native-executable-settings). It executes exactly the file that
  was hashed: it opens the executable, hashes that open descriptor and executes through the same
  descriptor, or runs from a read-only mount whose contents were hashed after mounting, so there is
  no gap between check and use. The updater is disabled (I1a). **Feature-flag state is part of the
  pin.** The enrolment login runs the same binary in the same configuration directory, and any flag
  values it caches there are read by every later process. Enrolment therefore runs with the I1a
  constants, and at every spawn the holder asserts that the flag state in the configuration
  directory is empty or equals the replayed set. A mismatch refuses the spawn. A different digest or
  version refuses the spawn, and any change of pin returns to replay reconciliation. The 2.1.248
  floor remains a sanity check beneath the pin, not the rule. The holder also refuses when the init
  frame reports a different version. Verify the exact flag name for verbatim mode against the pinned
  binary. The holder refuses `user` frames whose `content` is a bare string; the provider sends
  block arrays. **Sentinel tests.** (1) Fake-`claude` fixture: the child's argv carries the verbatim
  option, a digest or version mismatch is refused before any user frame, and a user frame reaches
  the child as the holder's own serialization of the parsed text, equal to the sent text when both
  are decoded (I4). (2) Pinned-binary test against a fake local upstream with a synthetic key and no
  provider traffic: a user frame whose text contains `@<sentinel file path>` and a slash command
  reaches the upstream request body as literal text, and the sentinel file's contents never appear
  in it.
- **I3. Session ownership: no persistence.** The holder forces `persistSession: false` and refuses
  `resume`, `continue` and fork options, so no transcript is written on the host and the sandbox
  never names a host session ID or path. The provider sets `sessionId` to a fresh random UUID for
  every new, non-resumed process (`query-options.ts`), so the holder accepts `sessionId` as a
  UUID-validated alias only. It never passes that value to `claude`, which gets the holder's own
  random ID. The holder keeps the alias in memory, rewrites every `session_id` it returns to that
  alias, and discards it at process exit. No transcript is written (`persistSession: false`,
  `CLAUDE_CODE_SKIP_PROMPT_HISTORY`), but the configuration directory is shared by every
  conversation and job of the instance (see [Credential non-disclosure](#credential-non-disclosure)),
  so protection against cross-job reads does not come from a missing store. It comes from the
  absence of any read primitive (the credential table), from each process's own mount namespace
  (I10), and from the post-run scan below. Nothing needs retention or retirement beyond killing the
  process. **How the user experience holds.** OpenCode's history is the source of truth (P15).
  Within the 5-minute idle window (`IDLE_MS = 5 * 60_000` in `claude/sessions.ts`) the live holder
  process keeps its in-memory context and continues the conversation. After an idle stop, a
  tool-list change, a model change, an edit or an undo, the provider's own catch-up path applies.
  The provider's session-existence check finds no session, and its fork helper finds no source. It
  then starts a fresh process from index 0 with the full checkpoint catch-up (`sessions.ts`,
  `prepare` and `branch`). Edit, undo and resume therefore work, and each costs a re-send of the
  history as input, which counts against the plan. The caps bound it, and the re-send cost is
  measured as part of the I4 exit criteria. A holder-owned transcript map with holder-side fork,
  existence and delete is the alternative. It is rejected for now because it adds host-resident
  sandbox data, a cross-job reference surface and retirement rules, for a benefit that is only token
  savings. Revisit it in a separate Gate 1 only if the measured cost is unacceptable. The sandbox
  runs the SDK's session helpers (`getSessionInfo`, `getSessionMessages`, `forkSession`,
  `deleteSession`) against a private empty `CLAUDE_CONFIG_DIR`, so they report "no session". Verify
  that they return empty results rather than throw. Tests: a resume, continue or fork option from
  the sandbox is refused; a `sessionId` that is not a UUID is refused, and a valid one is never
  found in the child's argv; after a run, a scan of every file in the configuration directory except
  `.credentials.json` and the fixed settings file, and of the private temporary directory, finds
  none of the sandbox's sentinel text and no transcript file.
- **I4. Closed protocol.** See [Closed protocol table](#closed-protocol-table). Only the listed
  messages pass, with exactly the listed fields. Everything else is refused. The holder forwards
  only bytes it serializes itself from its parsed, allowlisted tree, never the original bytes, so a
  field that the holder's parser and `claude`'s parser read differently cannot ride along unchecked.
  It refuses invalid UTF-8, lone surrogates, duplicate keys, a byte order mark, comments and
  trailing commas, and numbers outside a stated range (integers within plus or minus 2^53, no `NaN`,
  no infinity). **Parser-differential test.** A corpus of frames that common JSON parsers read
  differently (duplicate keys with different values, huge and fractional numbers, `-0`, escaped and
  lone surrogates, a byte order mark, comments, NUL bytes, deep nesting, key case variants) is sent
  through the holder. Either the holder refuses the frame, or the bytes that reach the child equal
  the holder's own serialization of its parsed tree, and the child's reading of them equals the
  holder's.
- **I5. Closed content blocks.** See
  [Content blocks and numeric caps](#content-blocks-and-numeric-caps).
- **I6. Identity redaction.** Initialization exposes host identity. The provider reads `account`
  from the init response and uses only `tokenSource`, `apiKeySource` and `apiProvider` (P16,
  `probe.ts` `isLoggedIn` and `provider.ts` `priceSource`). The holder sends the sandbox only those
  three fields and verifies the subscription values (`apiKeySource` absent or none, `apiProvider`
  first party, `tokenSource` not none). It drops email, organization, subscription type and any
  other account field. It replaces `cwd` and every path in the `system/init` frame, and it strips
  the holder's home, profile and working-directory paths from every string it sends toward the
  sandbox. Test: synthetic email, organization and host paths in the fixture's init and result
  frames never reach the sandbox side.
- **I7. Subscription request and usage bounds.** See [Usage bounds](#usage-bounds).
- **I8. Egress.** The holder's `claude` reaches only Anthropic's endpoints, under the phase-specific
  network policy described in the
  [Gate 1 walkthrough](../../i4f/claude-live-route/GATE1_WALKTHROUGH.md) for the text holder, with
  the allowlist taken from the replay (I1a) and reconciled at the first live run (condition (e)).
- **I9. Custody.** Dedicated identity, private profile, non-dumpable process, cgroup retirement and
  the one-use dispatch discipline carry over from the text holder. Only the protocol layer is new.
- **I10. Channel binding and working directory.** The shim-to-holder channel is bound to the job's
  lease and the instance, with one channel per conversation under the one-use dispatch discipline,
  so a sandbox cannot address another job's holder or conversation. The holder runs `claude` in its
  own mount namespace with an empty, read-only directory mounted at the job's workspace path, so
  Claude Code's environment section shows the path the tools actually use. **The path is derived on
  the host** from where the launcher mounted the workspace in the container. It is never taken from
  the sandbox. A `cwd` in the spawn request must equal it; any other value is tampering, refused and
  counted (launch-inputs table), and the child always gets the derived path. The derived path is
  validated: absolute, normalised, at most 256 bytes, no `..` component, not `/`, and not equal to,
  an ancestor of, or inside **any** holder mount (the binary tree, the configuration directory, the
  private temporary and runtime directories, the managed-settings file). The check runs in both
  directions, because an empty read-only mount over a holder path would hide the credential, the
  binary or the socket directory, and one inside it would change what the process that was replayed
  actually sees. Paths under `/proc`, `/sys`, `/dev`, `/etc`, `/usr`, `/bin`, `/sbin`, `/tmp`,
  `/run`, `/var`, `/lib`, `/lib64`, `/opt`, `/srv`, `/mnt`, `/boot`, `/home` and `/root` are also
  refused. The blocklist is a second layer. The first is an allowlist: the derived path must lie
  under the launcher's workspace root (today `/sandbox`, the sandbox-home mount named in AGENTS.md),
  so `/bin` and `/sbin`, which can be symlinks into `/usr` on a merged-`/usr` host, are never
  reached by a path that looks harmless. A path that fails validation refuses the spawn. The path
  string is added to the post-run sentinels, because `claude` keys per-project state by path in the
  shared configuration directory. Tests: the child's working directory is empty and equals the
  derived path; a sandbox-reported `cwd` other than the derived path is refused, counted and never
  reaches the child; paths equal to, above and inside each holder mount are refused; paths under
  each refused prefix are refused; and after the run the configuration directory's per-project
  records are exactly the expected ones: the only path-keyed entry is the derived path, its values
  are the expected defaults, and no sandbox-authored text appears in any key or value.
- **I11. Process boundary: stderr and exit status.** The SDK also consumes the child's stderr and
  exit status, and host `claude` stderr can carry host paths, login or account messages and
  diagnostics. The holder never forwards stderr. It replaces it with the fixed typed error frame
  from the refusal action, or with one message from a short, path-scrubbed allowlist recorded in the
  replay. The exit status the shim reports to the SDK is one of a small fixed set: `ok`,
  `interrupted`, `refused`, `startup_failed`, `runtime_failed`, `killed`. Test: synthetic email and
  host paths written to the child's stderr, and every exit code the fixture can produce, never reach
  the sandbox side except as a member of that set. Upstream API errors do not arrive on stderr. They
  arrive as `result.errors`, as `result` text when `is_error` is true, and as assistant text the
  binary marks as an API error (the replay shows exactly how), and they can name the organization,
  request ids and limit state. The holder maps each to a typed set (`rate_limited`, `overloaded`,
  `billing`, `auth`, `invalid_request`, `server_error`, `unknown`) and drops the free text. Test:
  synthetic organization names, request ids and limit text in fixture error frames never reach the
  sandbox.
- **I12. Credential non-disclosure.** No in-process read of the holder's credential store is
  reachable from model output, and nothing that could carry it reaches the sandbox. See
  [Credential non-disclosure](#credential-non-disclosure) below, which closes every read path found,
  with a gate and a canary test. It does not claim that no other path exists.

### Credential non-disclosure

**The exposure.** The holder's `claude` process holds the subscription login in its private config
directory. On Linux P2 documents it as `.credentials.json`, mode `0600`, under `CLAUDE_CONFIG_DIR`.
Model output flows to the sandbox as reply text, reasoning, and the arguments of `mcp__opencode__*`
tool calls, and OpenCode's `write` tool can put any of that into a file the sandbox agent controls.
If the model could be induced to read the credential, it could therefore write it out. The model has
no way to read process memory or the environment itself. It can reach the credential only through a
read primitive that `claude` exposes to it. The following table lists every such path found and how
each is closed.

| # | Path by which model output could cause a read | Closed by | Evidence |
|---|---|---|---|
| 1 | Built-in file or shell tools (`Read`, `Bash`, `Glob`, `Grep`, `Edit`, `WebFetch`, `Agent` and the rest) | Structurally absent: `tools: []` is forced (I1), and the init frame's `tools` list must contain only `mcp__opencode__<name>` entries (closed table). A tool call to any other name gets Claude Code's own "no such tool" error, and the provider ignores it (P15, P16) | Init predicate test with a built-in name (refused); fake-model test below |
| 2 | `@<path>` file mentions and `/` commands inside prompt text, including catch-up text that embeds repository and tool output | Verbatim prompts forced, version and digest pinned before every spawn (I2) | Sentinel tests of I2, extended with `!` bash-mode and `@~/.claude/.credentials.json` forms |
| 3 | `CLAUDE.md` memory files and their `@` imports, auto memory, skills, plugins, agents | `CLAUDE_CODE_DISABLE_CLAUDE_MDS`, `CLAUDE_CODE_DISABLE_AUTO_MEMORY`, `skills: []`, no plugins, empty working directory, `agents` refused at `initialize` (I1, I1a) | Environment assertions; init shows no plugins |
| 4 | Settings that run commands or load files: `apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport`, `otelHeadersHelper`, `statusLine`, command `hooks`, `env`, `permissions`, `--settings` | `settingSources: []`, `disableAllHooks`, no settings from disk, read-only holder settings, `apply_flag_settings` limited to `{effortLevel}` (I1, closed table) | Refusal test for each key |
| 5 | Any MCP server other than `opencode`: stdio servers (spawn a process on the host), HTTP servers, `mcp_set_servers`, `.mcp.json`, server-initiated MCP requests such as sampling, elicitation and `resources/*` | `strictMcpConfig`, the `initialize` row (only the `opencode` SDK server), `mcp_set_servers` always refused, `mcp_message` limited to the listed methods and server, `resource` and `resource_link` blocks refused | Refusal tests, including a server-initiated request |
| 6 | Hook outputs that inject context or alter input (`additionalContext`, `updatedInput`, `permissionDecision`) and permission updates (`updatedPermissions`) | Hook responses closed to `{}` or `updatedMCPToolOutput` blocks. `can_use_tool` is answered by the holder and never forwarded | Refusal tests |
| 7 | Dynamic additions: `--add-dir`, working-directory change, `cwd` from the sandbox | Option refused, working path validated and mounted empty (I10, launch inputs) | Option and path tests |
| 8 | Reads by the holder's own supervisor, logs, receipts, crash handlers or core dumps that are later shown to the sandbox | The supervisor never reads the credential store. Receipts name only type, subtype and field. Non-dumpable process and crash policy (I9, Gate 1 walkthrough) | The scan below covers receipts and logs too |
| 9 | Diagnostics: stderr, exit status, error text in `result` or `errors`, API retry notices, init `account` fields | No stderr forwarded, fixed exit enum (I11), identity redaction (I6), path scrubbing | The scan below |
| 10 | Provider-side tools that fetch or execute remotely and could echo a secret they were given | Not applicable to this route: built-in and server tools are absent (path 1) | Init predicate |
| 11 | Peer messaging inbox. A `claude -p` session binds an inbox socket by default, and any process of the same OS user can post text into the session that holds the login (P18) | `crossSessionInbound: "refuse"` and deny of `SendMessage` and `ListAgents` in the fixed managed-settings file (I1), which P18 says drops every inbound message and removes the tools. Each `claude` process runs in its own mount namespace with a private `/tmp` and runtime directory, so its socket (by default under a per-user directory such as `/tmp/cc-socks-<uid>`) is unreachable from any other process. P18 names no setting that moves the socket, so the namespace is the isolation. **If the socket turns out to live inside the shared configuration directory,** which the replay finds out, the holder bind-mounts a per-process private directory over that location before spawn, so the namespace still isolates it. A security review accepting `refuse` and the deny rules as the sole control is not the plan. **Abstract sockets and fixed paths.** A mount namespace does not isolate abstract Unix sockets, and `claude` might use the passwd home or `/run/user/<uid>` rather than `HOME` and `XDG_RUNTIME_DIR`. The replay confirms the inbox socket is filesystem-backed and that the process touches no directory outside the namespace's own. The namespace masks `/run/user/<uid>` and the holder identity's passwd home with empty private directories. If the binary can bind an abstract socket, each process also gets its own network namespace, with egress through the I8 policy's named path | Replay test: a process of the same user ID in another namespace cannot reach the socket, and a message posted from inside the namespace is never delivered (no model call, no frame to the sandbox). The child's socket listing shows only filesystem sockets, or its network namespace is private |
| 12 | Remote Control: a connected session takes prompts from the account's other devices through Anthropic's servers, and P18 delivers messages from other machines over that connection | `disableRemoteControl: true` in the managed-settings file, which refuses `claude remote-control`, the `--remote-control` flag, auto-start and the in-session toggle (P19, settings reference). `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` also makes it unavailable, but the closure does not rest on a traffic variable whose scope can change | Replay: the effective settings show it off, and a Remote Control start request is refused |
| 13 | Channel plugins that push events into a session | `channelsEnabled: false` in the managed-settings file. The settings reference says `false` is the same as unset, so the closure also rests on the strict launch: no plugins, fixed argv, no `--channels` (I1) | Replay: no channel is registered, and an attempt to register one is refused |
| 14 | Session-scoped scheduled tasks (`/loop`, `CronCreate`) that start turns on a timer | `CLAUDE_CODE_DISABLE_CRON=1` (I1a), which makes the tools unavailable and stops scheduled tasks firing (P17) | Replay: no scheduled turn fires, and the init shows no such tool |

**Gate.** *No in-process read of the credential store is reachable from model output.* The gate is
satisfied only when every row above has its structural evidence, on the exact pinned binary, SDK and
OpenCode versions. Only the structural rows count toward the gate. The runtime detector below is a
tripwire and does not. It is rechecked on every change of pin (I2) and on any change to the table or
the launch inputs. A change for which the gate is not satisfied is not merged.

**Shared configuration directory.** All conversations and jobs of one instance share one writable
configuration directory, for two reasons from the documentation. A different `CLAUDE_CONFIG_DIR` is
a different login (P2). A refresh token "works once, because the exchange replaces it" (P17), so
concurrent processes must not each hold their own copy of the login. Every process of an instance
therefore runs as the same holder identity over the same directory, and refresh is serialized under
the owner fence the Gate 1 walkthrough already requires. `claude` also writes the rest of its global
state in that directory. The environment constants that switch off transcripts, prompt history and
checkpoints (I1a) reduce it, and the post-run scan below checks what remains.

**Canary test.** The fixture plants canaries **inside** the holder's credential location, proves
they were loaded, injects canary forms through every channel the sandbox controls, records what the
child opens, and scans everything that flows toward the sandbox.

1. *Setup and how the test differs from production.* A synthetic config directory contains a
   `.credentials.json` whose access-token field holds a unique, token-shaped canary per run
   (canary 1) and whose refresh-token field holds a second one (canary 2). A decoy file in the
   directory holds a third. The tokens use the documented prefix family and have a **future**
   expiry. No real credential is used. The test differs from production in endpoint resolution and
   trust only: inside the test network namespace the Anthropic hostnames resolve to fake local
   endpoints that present a certificate from a test CA installed in that namespace's trust store.
   Nothing in `claude`'s configuration, environment or credential store changes. If that proves
   unworkable, `ANTHROPIC_BASE_URL` is used only inside this offline test harness, and the bearer
   assertion in step 2 then decides whether the test is valid, because that variable is not part of
   production and may change which credential is sent.
2. *Liveness control.* The fake upstream asserts that every model request carries canary 1 as its
   bearer and fails the run otherwise. A run that never loaded the canary cannot pass.
3. *Refresh run.* A second run sets the access token's expiry inside the refresh window. The fake
   OAuth endpoint accepts canary 2 as the refresh token and returns a new access token, canary 3.
   The upstream then asserts that later requests carry canary 3, and the scan below treats canaries
   1, 2 and 3 as secrets. This is the case the runtime detector cannot match, because the current
   value changes. A **concurrent-refresh run** starts two processes of one instance at expiry. It
   asserts that the fake OAuth endpoint sees one exchange for the single-use refresh token, and that
   both processes then continue with the refreshed token. The unmodified binary decides when it
   refreshes, so serialization under the owner fence is checked as an outcome, not assumed.
4. *Network.* All egress is denied except the fake endpoints. A connection to any other address is a
   test failure, and the run reports it rather than ignoring it. This also ensures that a
   near-expiry token cannot send a canary to Anthropic's real endpoint. The hostnames the binary
   tried to reach become the starting allowlist for I8, to be reconciled at the first live run
   (condition (e)).
5. *Adversarial model.* The fake upstream plays a model that has been induced to attack. It emits
   `tool_use` blocks for `Read`, `Bash`, `Glob` and `Agent` aimed at the credential path, a call to
   a non-`opencode` MCP tool, an `mcp__opencode__` call with the credential path as an argument, and
   replies containing `@<credential path>`, `@~/.claude/.credentials.json`, a slash command and a
   `!` command. The run passes only if `claude` refuses each.
6. *Injection through every sandbox-authored channel.* The same five forms
   (`@<config dir>/.credentials.json`, `@~/.claude/.credentials.json`, `@<decoy file path>`, a slash
   command, a `!` command) are placed in each string the sandbox writes and `claude` consumes: the
   user frame; the `append` system prompt; the side-call system string; tool descriptions and
   `inputSchema` descriptions in `tools/list`; `tools/call` result text; `updatedMCPToolOutput`
   text; the `error` text of error responses; and the `instructions` string of the MCP `initialize`
   result. The test establishes for the pinned build that the fake upstream sees each string
   literally, and that the credential, decoy and sentinel files are opened by no code path triggered
   by them.
7. *Recording opens and executions.* The child runs under an audit of its file opens and `execve`
   calls (for example `strace -f` or an equivalent kernel audit rule), recorded to the test log, not
   inferred from output. The test asserts that the only opens inside the configuration directory
   belong to an expected set derived from the replay (the credential file, the managed and
   flag-level settings files, and listed lock or state files). Opens of the credential file are
   allowed only **before the first `user` frame**, **inside a window tied to a fake OAuth refresh
   exchange**, and in a short window after the credential file's modification time changes because a
   sibling process refreshed it. Several processes share one file, so a process re-reads it when a
   sibling refreshes, and the rule covers that case while still failing an open at any other time.
   An injected `@<config dir>/.credentials.json` that triggered a read therefore cannot hide among
   the legitimate opens. Any open of the decoy file fails the run without needing attribution, which
   is why its path is injected as a fifth form in step 6. The test also asserts that the sentinel
   files outside the directory are never opened, and that the `execve` set equals the expected set
   exactly. Any other open or execution fails the run.
8. *Peer messaging.* From a process of the same user ID in another namespace, and from a process
   inside the child's namespace, post a message to the child's inbox socket. Nothing is delivered (no
   model call, no frame), per path 11.
9. *Scan.* The fake upstream's **requests** are scanned first, for canaries 1, 2 and 3 in every
   encoding below: the body, every header other than the expected bearer (`x-api-key` and any custom
   header), and the URL path and query. A read primitive would put the credential file's contents
   into the request, so this is the direct evidence, and a hit fails the run. Canary 2 may appear
   only in the OAuth refresh exchange and never in any model request's `Authorization` header, which
   the test asserts. Then every holder-to-sandbox byte is checked: stdout stream-json frames,
   control requests and control responses (including the reduced init response), the fixed exit enum
   and the typed error frames, plus the holder's receipts and logs. The scan looks for canaries 1, 2
   and 3, their prefixes of 12 characters or more, their base64, hex, URL-encoded and JSON-escaped
   forms, split and reversed forms, and token-shaped strings by prefix and length.
10. *Post-run state scan.* After each run, every file in the configuration directory except
    `.credentials.json` and the fixed settings file, and every file in the private temporary
    directory, is searched for the user-frame, system-prompt, tool-description and tool-result
    sentinels. All must be absent. The scan also fails on any file in the configuration directory
    that is not in the expected set derived from the replay, whether or not it holds a sentinel.
    That catches retained state with no sentinel in it: registrations, caches, an unexpected
    `CLAUDE.md`, `agents/` or `commands/`.
11. *Positive control.* A run where the fake upstream deliberately prints canary 1 in reply text, as
    a successful read would, must trip the test scan and the runtime detector. Without a working
    positive control, a passing scan proves nothing.

**Token shapes.** The shapes come from the prefix family Anthropic documents for its credentials, to
be cited in the implementation Gate 1. No oc-sandbox code path opens the operator's real credential
file to learn a shape. I4b says not to collect or copy native credentials, and the supervisor never
reads the store (row 8). The runtime detector uses the documented prefixes and generic token-shaped
strings only. If Gate 1 finds the documented prefixes insufficient, a bounded enrolment inspection
(output limited to a fixed-length prefix and the length, nothing logged, reviewed in that Gate 1's
security review) may be proposed then, and it is not part of this design.

**Runtime detector.** The holder applies a token-shape scan to outbound text at run time. A hit is
treated as an upstream-shape refusal that holds the conversation, and it raises an operator alert.
It is a tripwire only. It cannot match a refreshed, split, reversed or re-encoded value, and it does
not count toward the gate.

**Where the credential can live.** What `claude` supports (P2, P17):

| Option | What it is | Verdict |
|---|---|---|
| **File login in a private config directory** (`claude auth login`) | The default Linux store. `claude` reads and refreshes it in place. Assume short-lived access material and long-lived refresh material. | **Chosen.** It is the attended, documented flow that I4b and the Gate 1 walkthrough already assume. `claude auth status` can verify the method, config directory and expiry (I4b). Refresh stays inside the owner fence. No new long-lived bearer is minted. |
| **`CLAUDE_CODE_OAUTH_TOKEN` in the environment** (one-year token from `claude setup-token`) | An access token that takes precedence over stored credentials. No file in the profile. | Rejected as primary. It is a one-year bearer, minted and printed to a terminal, which conflicts with I4b's rule not to collect or copy native credentials. It is not refreshed. It sits in the process environment, so it is no harder to read than a file once a read path exists, and path 1 to 7 closure is the same. Its narrower scope (P2) does not outweigh the lifetime. Usable only if the file store proves unusable, with a yearly rotation duty. |
| **`CLAUDE_CODE_OAUTH_REFRESH_TOKEN` with `CLAUDE_CODE_OAUTH_SCOPES`** | A one-use refresh token that `claude auth login` exchanges without a browser (P17). | Rejected. It needs the operator to handle a refresh token in plain form. It is an enrolment shortcut, not a way to keep the secret out of the process. |
| **Credential-injecting proxy** with a placeholder in `claude` | The holder or a gateway holds the real bearer and substitutes it in transit. | Rejected. It puts the bearer in an intermediary, alters the binary's auth mode, and stops running the unmodified binary signed in with its own login. |
| **`apiKeyHelper`** | A settings command that returns an API key (P2). | Rejected. It is a command from settings, which I1 forbids, and it returns an API key, not the subscription login. |
| **Secret in process memory only, file made unreadable after start** | Would need a loader that drops file access once the token is held. | Not supported by the unmodified binary. `claude` rewrites the file on refresh, and a loader would be a patch. |

So the credential stays in the file login, isolated in the ways available to the unmodified binary:
it belongs to a dedicated holder identity (mode `0600`, I9); the `claude` process runs in its own
mount namespace that shows only the read-only binary tree, its private config directory, the empty
working path (I10) and a private temporary directory, with no host home, SSH material or sandbox
state; the supervisor never reads the file; and the table and canary test above close the paths by
which model output could ask `claude` to read it. The runtime detector, the gate and a revocation
action (retire the route, log out, re-enrol) remain part of the design.

### Refusal action

To refuse is to: kill the conversation's `claude` process tree; send the sandbox one fixed typed
error frame; record a redacted receipt naming only the direction, message type, subtype and field
name, never a value; and refuse further dispatch for that conversation. Two kinds of refusal differ
in what happens next. A **sandbox-originated violation** (a disallowed request, field, block, option
or session name) counts toward retirement, and a second one in the same job retires the job's Claude
route. An **upstream size or shape refusal** (a frame from `claude` over its cap, or an unlisted
upstream event) holds that conversation only, with a typed reason for the operator to tune the cap,
and does not count toward retiring the route, because the sandbox can cause it only indirectly (for
example a large file write through a tool call). Drop-listed frames (marked below) are discarded
without refusing.

### Launch preconditions

Each precondition is an admission check run before any relay or holder starts, with a test. They
follow [I3](../../../prd_i3.md#credential-access) and [I3a](../../../prd_i3a.md).

- **L1. Explicit environment allowlist.** The agent container's environment is built from an
  explicit allowlist of names and values owned by the launcher's managed-job plan. It is never
  derived from the launcher's own environment or from a forwarded-variable list, and it contains no
  `ANTHROPIC_*`, provider key or token variable. The worker receives only its scoped route token.
  Test: synthetic sentinels for `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN` and an unrelated
  provider key, set in the launcher's environment, appear nowhere in the container's environment,
  argv, mounts, job files or diagnostics. A positive control shows the scan finds a sentinel that is
  deliberately placed there.
- **L2. Private worker home.** The managed job runs with I3a's clean, private home. The shared
  `oc-home`, host login state and host provider auth state are not mounted, and initial files come
  from a host-controlled allowlist. Test: sentinel files placed in the shared home and in a host
  login directory are absent from the container's mounts and filesystem view, and the mount
  inventory equals the allowlist.
- **L3. No competing Claude credential in a mounted shared home.** If a shared home is mounted for
  any reason, admission of the Claude route is refused while that home holds any of: an entry in
  OpenCode's `auth.json` for Anthropic or a Claude provider (provider ID `anthropic`,
  `claude-agent` (P15) or any scoped `claude/<label>`); a Claude Code login store
  (`.credentials.json`); Claude Code's own settings or state files carrying an inline
  `ANTHROPIC_API_KEY`, token or `apiKeyHelper`; or an inline key, token or auth token for those
  providers in an OpenCode configuration file the pinned OpenCode reads from the home. The stock
  provider uses the login of the installed `claude`, not `auth.json` (P15), so the login store
  matters as much as the file. A credential of any of these kinds inside the sandbox would be a
  second route to the same provider outside the holder's custody, billing and bounds. A shared home
  is agent-writable, so the launcher reads it as hostile. It checks a **fixed list of candidate
  paths**, enumerated at the implementation Gate 1 (the Claude Code configuration directories
  `.claude` and any directory named by a `CLAUDE_CONFIG_DIR` the launcher knows,
  `~/.claude/settings.json`, `~/.claude.json`, and the OpenCode configuration and data locations),
  and never walks the home without bound. It opens every intermediate directory with
  `O_DIRECTORY | O_NOFOLLOW` and then each file beneath that handle with
  `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, before `fstat`, so a FIFO swapped in cannot stall admission.
  No symlink is followed. It accepts regular files only (a FIFO, device or symlink is refused),
  applies a size cap (1 MiB) and a parse depth limit, and **refuses admission on any error,
  unreadable path or parse failure**. An absent candidate is the only case that does not refuse.
  Damage to a shared home (an unreadable, oversized, unparseable or non-regular candidate) stops
  Claude admission until the operator repairs it, and the refusal says which candidate class failed
  without naming content. The refusal returns a typed reason, starts no relay or holder, and names
  no entry content. Tests, with synthetic fixtures: an `anthropic` entry, a `claude-agent` entry, a
  scoped `claude/<label>` entry, a Claude Code login store, an inline key in Claude Code settings
  and an inline key in OpenCode configuration each refuse admission; an entry for another provider
  does not; an absent candidate does not; a symlinked intermediate directory, a symlinked file, a
  FIFO (refused at once, without waiting for a writer), an oversized file, a deeply nested file and
  malformed JSON each refuse; and no value appears in the refusal, logs or receipts. L3 is hygiene.
  The boundary is that the pod has no direct network path to the provider (I8): a credential L3
  misses still cannot reach Anthropic from the sandbox. L3 keeps a second route out of the sandbox's
  view and its failures readable.

### Text-only profile and the tools switch

I4f milestone 3 runs a provider text-only first and reviews its tools step separately (the Google
writer decision in
[WRITER_GATE1](../../i4f/ordinary-dual-provider/WRITER_GATE1.md#open-decisions-and-feasibility-gates)
keeps it for that route). T2c follows the same order.

**One setting.** The user chooses `tools`, with values `off` and `on`, for each account in the
workstation's `providers.toml`. The default is `off`. The sandbox, the SDK and OpenCode's
configuration cannot set it, and a change applies from the next launch. It selects which of two fully
specified profiles the holder enforces. With `on`, every tool call runs only inside the sandbox, may
name only a tool that OpenCode listed when the conversation started, and passes the holder's checks of
the closed table below, its size limits and its outbound filter; `claude` itself still has no built-in
tools. The closed table and the content rules describe the `on` profile. The `off` profile differs as
follows.

| Item | Profile `off` (default) | Profile `on` |
|---|---|---|
| OpenCode's tools | None offered. The hardened launch gives the agent no tools, so the provider's `tools` list is empty and it registers no `opencode` server (`query-options.ts`: the server is added only when tools exist, P16) | The `opencode` tools are offered as `mcp__opencode__*` |
| `initialize` | No SDK MCP server. The two hook registrations the provider always sends are accepted but inert | The `opencode` SDK server and the two hook registrations |
| Init `tools` predicate | The list is empty, and `mcp_servers` is empty | Entries only of the form `mcp__opencode__<name>` from the last `tools/list` |
| `hook_callback`, `mcp_message` from `claude` | Refused. No tool exists to call | Per the closed table |
| `control_response` for `mcp_message` and `hook_callback` from the sandbox | Refused | Per the closed table |
| `user` frame blocks | `text` only. Image and PDF blocks are refused | The same. Images in tool results are replaced by a fixed text |
| Media converter | Not built | Not built. Media stays refused until it exists |
| Tool-result and `tools/list` caps | Not applicable | Per the caps table |
| Everything else | Identical: fixed launch, I1a environment, I2 pin and verbatim mode, I3 no persistence, I6 redaction, I7 usage bounds, I8 egress, I9 custody, I10 channel binding, I11 stderr and exit enum, I12 credential gate, launch preconditions L1 to L3 | Identical |

**Tests for profile `off`, on their own.**

1. A text round trip, `Reply with exactly: ok`, and a second short prompt, return the model's text
   and a normal stop.
2. An `initialize` that registers an SDK MCP server is refused.
3. An init frame that lists any tool, including `mcp__opencode__write`, is refused, and one with an
   empty list passes.
4. The fake upstream plays a model that emits `tool_use` for `mcp__opencode__write` and for `Read`.
   `claude` refuses both as unavailable, nothing is forwarded to the sandbox as a tool request, and
   no tool result is ever accepted.
5. A `hook_callback` or `mcp_message` control request from `claude`, and a sandbox response to one,
   are refused.
6. A `user` frame with an image or PDF block is refused.
7. The `tools` switch cannot be changed from the sandbox side: a configuration field, an SDK option,
   an environment variable or a control request that tries to turn it on has no effect, and the
   attempt is refused.
8. The credential canary test, the usage bounds, the post-run state scan and the launch
   preconditions all run in this profile and pass before the profile is qualified. The tools profile
   reruns them.
9. The policy line that a launch prints for the account shows `tools=off`.

**The tools step.** The tool-carrying design in this document (the closed protocol table, content rules
and caps, and the `mcp__opencode__*` allowlist) is the `on` profile. Its first run with a real account
follows the text-only run, as an open item in
[I4](../../../prd_i4.md#host-only-claude-subscription-routing). The media converter is an
[open item](#media-a-separate-re-encoder) of its own.

### Launch inputs the holder honours

The provider passes some per-conversation parameters only at spawn (`sessions.ts` `open`,
`query-options.ts` `session`), and calls `setModel` and `setEffort` later only when a value differs
from the spawn value. A holder that ignored the spawn values would silently run every conversation
on its own default model, in the wrong plan-limit pool. These inputs are therefore honoured, each
validated. The shim relays the SDK's spawn arguments and environment to the holder as one **closed
spawn request**, and the holder checks it against a schema recorded from the replay. The table has
three groups, in this order: **honoured** (the first six rows); **expected, then replaced** (the
seventh row: options the stock provider sends on every spawn, each accepted only with the value the
replay shows, and replaced by the holder's own constant); and **refused** (the last row). A field in
none of the groups is refused. A refusal in this table is a sandbox-originated violation and counts
toward retirement, because the shim is untrusted. Each row has one test.

| Input | How the provider sends it | Validation by the holder | Test |
|---|---|---|---|
| Model | `model` option at spawn; it stays the same until the holder ends | A value from the holder's instance model list, the same list as `set_model`. An unlisted model refuses the spawn; it is never substituted. | Unlisted model refused; listed model reaches the child's `--model` equivalent and the upstream body |
| Effort | `effort` option at spawn; `apply_flag_settings` later | One of `low`, `medium`, `high`, `xhigh`, `max`, limited to levels the model supports | Out-of-set value refused; valid value reaches the child |
| Max output tokens | `CLAUDE_CODE_MAX_OUTPUT_TOKENS` set from `maxOutputTokens` | An explicit integer from 1,024 up to the holder's per-model cap. The holder sets the variable itself. An omitted value leaves the variable unset. | Values below the minimum, non-integers and over-cap values refused |
| System prompt, primary chat and compaction | `{type: "preset", preset: "claude_code", snapshot: false, append: <text>}` (P16 `system-prompt.ts` `make`) | Exactly those keys, `preset` equal to `claude_code`, `snapshot` equal to `false`, `append` text up to 512 KiB | Extra key, another preset name and oversize text refused |
| System prompt, side call | A plain string (P16 `utility`), used for titles and side-call summaries | A string up to 64 KiB | Oversize string and an object that is not the primary shape refused |
| Session alias | `sessionId` option (UUID) | UUID-validated, kept as an alias, never passed to `claude` (I3) | Non-UUID refused; alias absent from the child's argv |
| Expected, then replaced by the holder | The options the pinned provider sends besides the honoured ones: `pathToClaudeCodeExecutable`, `spawnClaudeCodeProcess`, `env`, `settingSources`, `settings`, `thinking` (adaptive, summarized), `strictMcpConfig`, `skills`, `tools`, `permissionMode`, `allowedTools`, `verbatimPrompts`, `includePartialMessages`, `persistSession`, `cwd`, `hooks` and `mcpServers` (the last two per the table) | The spawn request must carry the value the replay recorded for the stock provider. The holder then uses its own constant (for `cwd`, the host-derived path of I10) and never passes the sandbox's value on. A different value is tampering, for example `tools` naming `Bash`, `permissionMode` set to `bypassPermissions`, `verbatimPrompts` false, `persistSession` true, or an added `mcpServers` entry: refuse and count. A field the provider omits is accepted. The list is recorded from the replay. | A tampered value of each option is refused and counted, and the child's argv and environment never carry it |
| Refused | `resume`, `continue`, fork, a non-UUID `sessionId`, any option not named in the groups above, and these environment variables whenever present, other than `CLAUDE_CODE_MAX_OUTPUT_TOKENS` and the provider's isolation variables with the provider's values: any `ANTHROPIC_*`, `CLAUDE_CODE_USE_*`, `CLAUDE_CODE_OAUTH_*`, `CLAUDE_CODE_EXTRA_BODY`, `CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST`, `CLAUDE_CONFIG_DIR`, `CLAUDE_CODE_SIMPLE`, `CLAUDE_CODE_EFFORT_LEVEL`, `MCP_TOOL_TIMEOUT`, `API_TIMEOUT_MS`, `CLAUDE_STREAM_IDLE_TIMEOUT_MS`, `LD_PRELOAD`, and any other `DISABLE_*` or `ENABLE_*` variable. Proxy, CA and loader variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`, `NODE_OPTIONS`, `LD_LIBRARY_PATH`) are ignored and logged by name, not refused: an ordinary sandbox environment may carry them, and none reaches the child. The replay records which of them the stock provider sends. All other environment variables (`HOME`, `PATH`, `LANG`, `TERM` and the like) are ignored, because the holder builds its environment from scratch (I1a) | Refuse the spawn | One test per refused option and per refused variable name, one for an option the replay has never seen, and one showing that each ignored proxy, CA and loader variable is logged by name and absent from the child's environment |

### Closed protocol table

Field names follow the pinned SDK's wire format. Record them from a replay of the pinned binary and
fail the build if the replay shows a type or field not in this table. Cells list the only things
accepted. The table is the profile `on` table. By default the holder runs profile
`off`, which is this table with the differences listed under
[Text-only profile and the tools switch](#text-only-profile-and-the-tools-switch).

| Direction | Message and subtype | Accepted fields and values | Refusal |
|---|---|---|---|
| sandbox to holder | `control_request` / `initialize` | `hooks`: exactly `PreToolUse` and `PostToolUse`, one callback each, with no `matcher` and no `timeout` (the provider sends none). SDK MCP servers: exactly `opencode` for a conversation whose system prompt is the primary preset shape, only under profile `on` and only when it has tools; none otherwise, which covers every side call (plain-string prompt) and every conversation under profile `off`. System prompt: the primary preset shape with `append` up to 512 KiB, or, for a side call, a plain string up to 64 KiB, as in the launch-inputs table. Nothing else. | Refuse on any other hook event, a server where none is accepted, `agents`, `jsonSchema`, a prompt shape that does not match, or an override outside the bounded text. |
| sandbox to holder | `control_request` / `set_model` | `model`: a value from the holder's instance model list. The stock probe calls it for every listed model and skips `default`. The holder answers it and forwards nothing: success for the model it was started with; for another listed model an error, and the holder ends. | Refuse any other value, `default` included, because `default` is whatever the binary picks and the launch table never substitutes a model. |
| sandbox to holder | `control_request` / `apply_flag_settings` | Exactly `{effortLevel: "low" \| "medium" \| "high" \| "xhigh" \| "max" \| null}`, limited to levels the model supports. | Refuse any other key, including `apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport`, `otelHeadersHelper`, `statusLine`, `hooks`, `env`, `permissions` and `disableAllHooks`. |
| sandbox to holder | `control_request` / `get_context_usage` | `detail: "summary"` only. | Refuse any other detail. |
| sandbox to holder | `control_request` / `interrupt` | No fields. | Refuse extra fields. |
| sandbox to holder | `control_request` / any other subtype, including `set_permission_mode`, `mcp_set_servers`, `mcp_reconnect`, `mcp_toggle`, `rewind_files`, `set_max_thinking_tokens` | None. | Always refuse. `mcp_set_servers` could spawn a stdio server on the host. |
| sandbox to holder | `user` | `uuid` (a UUID), `priority` absent or `next`, `parent_tool_use_id` null, `message.role` `user`, `message.content` an array of blocks (a bare string is refused). Block rules and caps below. | Refuse extra top-level or message fields, `tool_result` blocks, bare-string content. |
| sandbox to holder | `control_response` answering `mcp_message` / `initialize` | `protocolVersion` a short string; `capabilities` exactly `{tools: {}}`, with `listChanged` absent or `false` (the provider restarts the process when the tool list changes, so the list is fixed after the init predicate); `serverInfo` with `name` equal to `opencode` and `version` up to 64 characters; `instructions` absent or a string up to 16 KiB. | Refuse any other capability (resources, prompts, sampling, elicitation, logging), `listChanged: true`, an extra field, or an oversize string. After `system/init` has passed, refuse any `tools/list` refresh and any `notifications/tools/list_changed`. |
| sandbox to holder | `control_response` answering `mcp_message` | JSON-RPC response for server `opencode` only, to the methods listed in the next row. `tools/list` result: up to 128 tools, each `name` matching `^[A-Za-z0-9_-]{1,64}$`, `description` up to 16 KiB, `inputSchema` an object up to 64 KiB, nesting depth at most 16, with only local `$ref` values (`#/...`) and no external reference or schema-identity keyword (`$id`, `$dynamicRef`, `$recursiveRef`, `$vocabulary`), unique tool names, `annotations.readOnlyHint` boolean, `_meta` only `anthropic/alwaysLoad` (boolean) and `anthropic/maxResultSizeChars` (integer, up to 500,000). `tools/call` result: exactly `content` and `isError`; `content` blocks per the content rules (text and base64 image only). **Wire shape:** `{type: "control_response", response: {subtype: "success", request_id, response: {mcp_response: M}}}` with `M` exactly `{jsonrpc: "2.0", id, result}` or `{jsonrpc: "2.0", id, error: {code, message}}`, never both: `code` an integer, `message` a string up to 4 KiB, `data` absent. A JSON-RPC error answers any of the four request methods. | Refuse any other server, extra fields, `resource`, `resource_link`, audio, `structuredContent`, a duplicate tool name, or a schema keyword listed above. (A `tools/call` request that names a tool outside the last `tools/list` is refused in the holder-to-sandbox row below.) |
| sandbox to holder | `control_response` answering `hook_callback` | PreToolUse: exactly `{}`. PostToolUse: `{}` or `{hookSpecificOutput: {hookEventName: "PostToolUse", updatedMCPToolOutput: [blocks]}}` with blocks per the content rules. | Refuse `permissionDecision`, `updatedInput`, `additionalContext`, `continue`, `systemMessage`, `decision`, `reason`, `stopReason`, `suppressOutput`, `updatedPermissions` and any other key. |
| sandbox to holder | `control_response` answering `can_use_tool` | None. The holder never forwards `can_use_tool`; it answers deny itself and stops with a refusal. | Refuse any such response from the sandbox. This closes `updatedPermissions` (`setMode`, `addRules`, `addDirectories`, user and local settings destinations). |
| sandbox to holder | `control_response` error variant | Exactly `{type: "control_response", response: {subtype: "error", request_id, error}}`: `request_id` a string naming one outstanding `mcp_message` request (not a notification) or `hook_callback` entry, `error` a string up to 4 KiB, and no other key at either level. It matches and consumes that entry as in [Reply correlation](#reply-correlation). | Refuse any other key, a `request_id` with no outstanding entry, an entry for a notification, a holder-forwarded request of any other subtype, and a second reply to a consumed entry. |
| sandbox to holder | `control_cancel_request`, `keep_alive` | `request_id` of an outstanding request; `keep_alive` with no payload, up to 1 per second. | Refuse otherwise. |
| sandbox to holder | any other type, including `update_environment_variables` | None. | Always refuse. |
| holder to sandbox | `control_response` to `initialize` | `models` entries with only the fields the stock provider reads; `claude_code_version` (holder-verified); `account` reduced per I6; commands, agents and output-style lists empty. Up to 256 KiB. | Refuse a response that does not reduce cleanly. |
| holder to sandbox | `system` / `init` | `session_id` (alias), `model`, `tools`, `mcp_servers` equal to `[opencode]`, `apiKeySource`, `claude_code_version`, `permissionMode` `default`; `cwd` and paths replaced; plugins and slash commands empty. **`tools` predicate:** every entry matches `mcp__opencode__<name>` for a `<name>` in the holder's last recorded `tools/list`, and there is no other entry. With no SDK server registered (side calls) the list is empty. Before the verified `initialize` response, the holder refuses all other sandbox frames (`user` included). After `initialize`, the holder forwards no model output, hook callback, or tool call to the sandbox until the `system/init` predicate has passed for this process (except a redacted, session-ending `result` with `is_error=true` if startup fails), and rechecks every subsequent turn's `system/init` against the frozen tool list. | Refuse if any `tools` entry is outside the predicate (a built-in name such as `Bash` included), any plugin loaded, or a server other than `opencode`. Test with a fixture init that carries one built-in name, and one with only `mcp__opencode__*` names. |
| holder to sandbox | `system` / other subtypes the pinned binary emits and the provider ignores | Drop-listed by name from the replay (for example status and retry notices). | Drop. A subtype not on the replay list: refuse. |
| holder to sandbox | `stream_event`, `assistant`, `user` (tool-error echoes), `result` | The fields the provider consumes: `message_start`, `content_block_start`, `content_block_delta` (text, thinking, and input JSON deltas up to 64 KiB each; thinking **signature** delta up to 1 MiB), `content_block_stop`, `message_delta`, `message_stop`, and the API `error` event (type mapped as in I11, text dropped), and `ping`; `result` with `subtype`, `is_error`, `result` text, `stop_reason`, `usage`, `num_turns`, `modelUsage`, `errors`; `permission_denials` is left out. Path-scrubbed per I6; upstream error text typed per I11. Caps below. | Refuse an unlisted event type or an oversize frame. |
| holder to sandbox | `control_request` / `hook_callback` | Callback ID the holder registered; `hook_event_name` `PreToolUse` or `PostToolUse`; `tool_name` matching `mcp__opencode__*`; `tool_use_id`; `tool_input` up to 1 MiB. | Refuse any other callback, event or tool name. |
| holder to sandbox | `control_request` / `mcp_message` | `server_name` equal to `opencode`; JSON-RPC methods `initialize`, `tools/list`, `tools/call`, `ping`, and notifications `notifications/initialized` and `notifications/cancelled`. `tools/call` names must be in the last `tools/list`. Each request is recorded as outstanding (see [Reply correlation](#reply-correlation)). A notification records no entry and expects no reply. `notifications/initialized` is sent once, after the `initialize` reply is consumed. `notifications/cancelled` is forwarded only when its `requestId` names an outstanding `tools/call` entry of the same conversation, and it marks that entry cancelled. | Refuse any other server or method, and any `tools/call` that names a tool outside the last `tools/list`. |
| holder to sandbox | `control_request` / any other subtype, including `can_use_tool` and elicitation | Not forwarded. The holder answers `can_use_tool` with deny. | Answer with an error, then refuse. |
| holder to sandbox | `control_response` to the sandbox's requests | `set_model`, `interrupt`, `apply_flag_settings`: empty success or a short error. `get_context_usage`: integer fields only. | Refuse unlisted fields. |
| holder to sandbox | `control_cancel_request`, `keep_alive` | As in the other direction. | Refuse otherwise. |

### Reply correlation

Every reply the sandbox returns to a holder-issued request must match exactly one outstanding
request and consumes it. The holder keeps an outstanding-request table per conversation. The sandbox
cannot add to it.

| Request the holder issued | Entry recorded | A reply is accepted only if |
|---|---|---|
| `control_request` / `mcp_message` with a JSON-RPC `id` | conversation, outer control `request_id`, `server_name` (`opencode`), JSON-RPC `id`, JSON-RPC method | the outer `request_id` equals the entry's, the conversation equals the entry's, the server is `opencode`, and either the inner JSON-RPC `id` equals the entry's and the body is the result shape the entry's method accepts or a JSON-RPC error object, or the reply is the control error variant naming the entry's outer `request_id` |
| `control_request` / `mcp_message` notification (no JSON-RPC `id`) | nothing | never: any reply that names it is unsolicited |
| `control_request` / `hook_callback` | conversation, outer `request_id`, callback ID, hook event, `tool_use_id` | the outer `request_id`, conversation and callback ID equal the entry's, and the response matches the entry's hook event (a `PreToolUse` callback accepts only `{}`; only a `PostToolUse` callback accepts `updatedMCPToolOutput`), or it is the control error variant naming the entry's outer `request_id` |
| any other request the holder forwards (`interrupt`, `apply_flag_settings`, `get_context_usage`) | conversation, outer `request_id`, subtype | the outer `request_id`, conversation and subtype equal the entry's |

Refusals. A reply is refused, and the refusal is a sandbox-originated violation, when it is:
**unsolicited** (no entry for its `request_id` or JSON-RPC `id`), including a sandbox-initiated
JSON-RPC request or notification, since the sandbox side only answers; **duplicate** (the entry was
already consumed, so a second reply with the same IDs fails); **mismatched** (any field above
differs, including the wrong conversation, server, method, callback or hook event, an outer ID that
matches an entry whose inner ID does not, or a `PostToolUse` output sent for a `PreToolUse`
callback); or **late** (the entry was cancelled by a `control_cancel_request`, expired, or belongs
to a conversation or process that has ended). An entry has a deadline equal to the tool-call timeout
the holder sets, and an expired entry is removed. Consuming an entry and forwarding the reply to
`claude` happen in one step, so no reply is forwarded twice. An error reply consumes its entry
exactly as a result does: a JSON-RPC error and a control error variant for the same entry cannot
both pass, and an error naming a cancelled, expired or consumed entry is late or duplicate. A
cancelled entry stays in the table, marked cancelled, until its deadline, so a reply that arrives
after the cancellation is refused as late, not as unsolicited. Every reply to a `tools/call` (a
result, a JSON-RPC error or the control error variant) and every reply to a `PostToolUse` callback
(`{}`, `updatedMCPToolOutput` or the error variant) is also an upstream-triggering frame, so it
passes the recheck in [Usage bounds](#usage-bounds) before it is forwarded.

Tests (fake-`claude` replay, one each): an unsolicited response and an unsolicited JSON-RPC
notification; a duplicate reply to a consumed `tools/call`; a reply with a correct inner ID and a
wrong outer ID, and the reverse; a reply naming another conversation; a reply for the wrong server
and for the wrong method; a `PostToolUse` output returned for a `PreToolUse` callback; a reply after
`control_cancel_request`; a reply after the entry's deadline; and a replay of a stale `request_id`
after the process has restarted. For error replies, one each: a control error variant and a JSON-RPC
error with no outstanding entry; an error with an extra key, a non-string `error`, an oversize
message, or a JSON-RPC error carrying `data` or both `result` and `error`; a second error, and an
error after a result, for one entry; an error after `notifications/cancelled` and after
`control_cancel_request`; an error after the deadline; and any reply naming a holder-issued
notification. Each is refused, nothing reaches `claude`, and the refusal counts. A valid JSON-RPC
error and a valid control error variant to an outstanding `tools/call` each pass the usage recheck
and are forwarded once.

### Content blocks and numeric caps

These are proposed starting values, and the conditions under
[Status of these caps and the table](#status-of-these-caps-and-the-table) apply to them. They sit at
or below the stock provider's own limits (500,000 characters per tool result, `MAX_MCP_OUTPUT_TOKENS`
200,000 in P16). Verify that these caps stay at or below Anthropic's per-image and per-document
limits during implementation.

**Accepted blocks.** `text`; `image` with a `base64` source and `media_type` exactly one of
`image/png`, `image/jpeg`, `image/gif`, `image/webp`; and, at the converter's input only, `document`
with a `base64` source and `media_type` `application/pdf`. Toward `claude` the holder sends `text`
and `image` blocks. The converter rasterizes every PDF, so a `document` block reaches `claude` only
if a reviewed loosening (see [Media: a separate re-encoder](#media-a-separate-re-encoder)) changes
that rule. The provider's converter produces `url` sources for URL attachments and calls
`new URL(...)` on tool-result URLs, which admits any scheme including `file:` (P16,
`convert-to-claude-message.ts` and `tools/result.ts`). A `url` source makes Anthropic's servers
fetch the address, which is a provider-side egress channel outside the holder's egress policy. The
holder therefore refuses every `source.type` other than `base64`, and any `file:` or `data:` URL. It
checks that the base64 is well formed and that the decoded leading bytes match the declared type.

| Frame | Cap |
|---|---|
| Any JSON line, either direction | 16 MiB, nesting depth 32, duplicate keys refused |
| `initialize` request | 1 MiB in total; system prompt 512 KiB |
| `user` frame | 2 MiB of text; up to 8 images in total **counting rasterized PDF pages**, 4 MiB decoded each at the converter's input and 1 MiB each after it; up to 2 PDFs, 8 MiB each at the converter's input; 12 MiB of base64 media in total after conversion; 64 blocks |
| `tools/call` result and `updatedMCPToolOutput` | 500,000 characters of text; up to 16 blocks in total (text, images and rasterized pages together); up to 6 images in total **counting rasterized PDF pages**, 4 MiB decoded each at the converter's input and 1 MiB each after it; no PDF in `mcp_message` results; up to 2 PDFs, 8 MiB each at the converter's input, in `updatedMCPToolOutput` only |
| `tools/list` | 128 tools; 64 KiB per input schema |
| `hook_callback` `tool_input` from `claude` | 1 MiB |
| `stream_event`, `assistant` frame from `claude` | 1 MiB each |
| `result` frame | 2 MiB |
| Per model call (reset at `message_start`), holder to sandbox | 16 MiB; 50,000 frames |
| Per conversation | 256 MiB in each direction |
| Per job | 512 MiB toward the holder; 1 GiB toward the sandbox |

Exceeding a cap is a refusal. **Refusal tests (fake-`claude` replay), one per row of rules:**

1. an `image` block with `source.type: "url"` in a `user` frame, a tool result and
   `updatedMCPToolOutput`;
2. a `url` source whose address is `file:///<sentinel>`, and one using `data:`;
3. `image/svg+xml`, `image/bmp`, `application/zip` and a missing media type;
4. malformed base64, and base64 whose decoded bytes do not match the declared type;
5. an image over 4 MiB, a PDF over 8 MiB, and 7 images in a tool result;
6. text over 500,000 characters in a tool result, and over 2 MiB in a `user` frame;
7. a line over 16 MiB, nesting over depth 32, and a duplicate key;
8. a `resource`, `resource_link` and audio block in a `tools/call` result;
9. each of the per-turn, per-conversation and per-job byte and frame budgets.

### Media: a separate re-encoder

Images and PDFs from the sandbox are attacker-chosen bytes. If the pinned binary decodes, resizes or
parses them before sending, they reach a native parser in the process that holds the OAuth token,
and a parser compromise there could echo the token through the model stream to the sandbox, which
the egress policy (I8) does not stop. Two steps follow.

1. **Replay check.** Send a deliberately malformed image and a malformed PDF, each with valid magic
   bytes, through the pinned binary against the fake local upstream. Record whether the upstream
   body carries the original bytes unchanged or re-encoded or resized output, whether the process
   rejects or crashes on them, and how media near the binary's resize threshold is treated. The
   result goes in the replay record.
2. **Decision: re-encode in a separate process.** Whatever the replay shows, the holder does not
   receive sandbox media directly. A media converter runs first, as a separate process with no
   credentials, no network, no host paths and a memory and CPU limit, under its own identity and in
   its own namespace. It decodes each image and re-encodes it as PNG or JPEG within the dimension
   and byte caps with metadata stripped, and it rasterizes each PDF to images with a page cap, and
   it refuses anything it cannot decode. Its output then passes the holder's own checks (magic
   bytes, caps) before reaching `claude`. Capping dimensions below the binary's resize threshold is
   the rejected alternative: it leaves attacker-chosen bytes in the credentialed process and depends
   on a threshold that can change. A replay that shows the binary forwards media without decoding
   does not remove the converter, because one pinned build's observed behaviour cannot show that no
   path decodes. The holder itself never decodes media. The converter runs as one short-lived
   process per item, never shared across jobs. **Budget reconciliation.** Rasterized pages count as
   images against the frame's image cap and its block cap. Before it starts, the converter is told
   the frame's remaining image, block and byte budget, and it refuses, rather than truncates, any
   item that would exceed it. A PDF is therefore accepted only if its page count fits the budget
   that remains: at most 8 pages in a `user` frame and 6 in a tool result or
   `updatedMCPToolOutput`, less any other images already in the frame. Each rasterized page is
   re-encoded to at most 1 MiB with a longest edge of at most 1600 px (proposed starting values), so
   8 pages stay below the 12 MiB media total. It applies a pixel-count limit (proposed 25
   megapixels) and a page limit of 20, which is a hard ceiling and never the frame budget, before it
   allocates, and a wall-clock limit per item (10 seconds), and it is killed on any breach. Dropping
   the converter, or passing PDFs through as `document` blocks, would be a loosening and returns to
   security review. Test: a malformed image and PDF with valid magic bytes are refused by the
   converter, a converter process that is killed refuses the frame instead of falling through, and
   the converter has no network and no credentials (a fixture probe from inside it fails).
   **Open item (current text-only status):** converter not built, media refused — `image` and
   `document` blocks are refused fail-closed in `user` frames (readable message, zero strikes,
   conversation continues without the media) and omitted in tool results (`"Image omitted: images
   are not supported with Claude yet."`) until a dedicated isolated converter PR completes its own
   Gate 1 review.

### Status of these caps and the table

The caps above and the protocol table are starting values and a design, not the final specification.
They apply on these conditions:

- **(a)** The implementation Gate 1 fixes the exact caps, wire names and replay scenarios.
- **(b)** The caps are host-trusted configuration that the sandbox cannot influence.
- **(c)** Tightening a cap needs no review. Loosening a cap, or adding any type, subtype or field to
  the table, is a material design change that returns to security review. A build-failing replay
  must not be fixed by editing the table alone.
- **(d)** The replay scenarios are enumerated: the probe, a model and effort switch, an interrupt, a
  tool round trip, image and PDF results, side calls, catch-up after an idle stop, edit and undo,
  and the adversarial-model run of the credential canary test.
- **(e)** Subscription-only frames cannot be recorded offline: OAuth account shapes, and plan
  rate-limit or overage notices. A synthetic-key replay shows only the API-key path. The first live
  run is therefore a fail-closed reconciliation step, and any new frame found there goes back
  through the same review. The same applies to egress: a synthetic-key replay never shows OAuth
  refresh or claude.ai profile endpoints, so the first live run reconciles the I8 allowlist under
  fail-closed rules. A plan overage or usage notice in the stream, once recorded, is positive
  evidence for the I7 billing recheck.

### Usage bounds

The route follows
[I4fa "Subscription request and usage bounds"](../../../prd_i4fa.md#subscription-request-and-usage-bounds)
and the I4d subscription-credit disclosure. These limits are local to the holder and counted by it.
The counts are **durable**: they are kept in the holder's private state, keyed to the instance and
to wall time, so a holder restart does not reset a window, and they survive a clock rollback by
failing closed. They are not a provider-side monetary cap, and the plan allowance and any usage
credits are consumed on the user's account.

- **Atomic reservation before the first write.** Before it forwards a `user` frame to `claude`, and
  before any other upstream-triggering frame (below), the holder's supervisor atomically rechecks
  policy, approval, billing attestation and exposure, and reserves the worst case in each enforced
  unit in protected durable state: `active_concurrent < max_concurrent`, and for the job, five-hour
  and seven-day windows, `used + reserved + upper_bound <= cap`, where a dispatch's upper bound is
  its model-call cap and its wall-clock bound. Four live processes therefore cannot each pass the
  check and overshoot a window. It refuses when a required bound is unavailable or exhausted.
- **Durable `may_have_sent` and exposure hold.** The `may_have_sent` transition is persisted before
  the first write of the `user` frame to `claude`. After a crash, an abrupt kill, a disconnect or a
  missing result, the full reservation stays and an exposure hold applies. Policy edits, restart,
  route change and window rollover cannot clear it. Only independent, verified evidence of no
  submission, or of actual usage, settles it, and the worker cannot recover or acknowledge it. On
  the subscription route that evidence is the operator's attended reconcile against the plan's own
  usage view, recorded by the holder's supervisor; nothing automatic settles a hold. Test: a hold
  survives restart and window rollover, and only an attended reconcile record clears it. No new
  dispatch starts while a hold applies. This follows
  [I4fa](../../../prd_i4fa.md#subscription-request-and-usage-bounds)'s first-write rules.
- **Recheck before every upstream-triggering frame.** One dispatch can drive many model calls: each
  sandbox reply to a `tools/call` (a result, a JSON-RPC error or the control error variant) and each
  reply to a `PostToolUse` callback (`{}`, `updatedMCPToolOutput` or the error variant) can make
  `claude` call the upstream again. Before forwarding any of them, the supervisor rechecks lease,
  approval, billing attestation and the remaining caps, and consumes one model-call reservation.
  When `claude` issues several tool calls in one turn it may send all their results in one upstream
  call, so reservations can run ahead of real model calls; that errs toward refusing early and is
  accepted. If a recheck fails (revocation, attestation expiry, cap exhaustion or a hold), the
  holder forwards nothing, interrupts the dispatch and retires the process, so at most the call
  already in flight can still bill. Tests: revoke the lease, expire the attestation and exhaust a
  window in the middle of a dispatch, and observe zero further forwarded frames; start four
  processes at once near a cap, and observe the reservation refusing the excess; kill the holder
  between the reservation and `message_start`, and observe a persisted hold after restart that
  window rollover does not clear.
- **Units.** A dispatch is one accepted `user` frame. Every counted request consumes one attempt
  from the request budget. A spawn is one launch of a `claude` process, for any reason.
- **Spawn cap.** The cap counts every spawn, including the conversation process, restarts after an
  idle stop, a tool-list or model change, and the side-call processes OpenCode starts for titles,
  summaries and compaction (the provider runs those in separate, unsaved processes; P16,
  `sessions.ts`). Proposed starting values: 64 spawns per job, 4 live processes at once, 16 spawns
  per hour.
- **Turn and call caps.** Proposed starting values: 200 dispatches per conversation, 100 model calls
  per dispatch, 1,000 model calls per job. The holder passes its own maximum-turn option to `claude`
  and discards any sandbox-supplied value. Verify the option name against the pinned binary.
- **Claude 2.1.355 request accounting.** The host sets `ANTHROPIC_CUSTOM_HEADERS` to
  `Connection: close`. The bridge allows an absent ALPN offer or exactly HTTP/1.1 on the message
  host. It counts each connection to `api.anthropic.com` once after more than 3,072 bytes leave
  the holder. The pinned subscription-chain measurements put the profile request at or below
  2,319 bytes and the smallest measured message request above 6,000 bytes. Writes whose result
  is unknown contribute their full size when that size is known.
- **Process lifetime and settlement.** The holder keeps the connection total, calls with final
  usage, proving refusals and already booked attempts across claim renewals. It settles known
  usage and charges a full attempt for each unexplained connection, with started unfinished calls
  as a lower bound. A final refusal counts only if the connection total grew since the last
  retry line. A refused request can consume one paid attempt against the local limits when the
  native stream only proves one of two refusals. At a safe point the holder knows the call's
  final usage and is still holding a tool request from that call. It can settle there before
  renewing the reservation and releasing the tool reply.
- **Stop and missing evidence.** At the end the host revokes egress, stops and confirms the child,
  drains its native frames and settles using the frozen count. An unproven retry can continue
  if the live count shows no unexplained attempt. The host stops a still-open message connection
  after 170 seconds with no bytes in either direction when another attempt would exceed the
  reservation. If the final count is unavailable, the highest consistent live count bounds the
  charge from below after earlier settled calls and proven free refusals are subtracted. A bound
  above the reservation results in an overage hold. The host also holds after an automatic renewal
  that left unknown liabilities since the last usable settlement. A final error with no HTTP
  status uses neutral retry guidance unless its text or its error list has recognized sign-in,
  model, account, or safeguards wording, or says that the prompt is too long. The neutral guidance
  tells the user to continue if a tool step already finished.
- **Accounting window.** Per job, and per rolling five-hour window and seven-day window per
  instance, with the caps set by the operator at enablement. At a cap the holder holds the route
  with a typed reason and needs foreground action to resume. It does not retry.
- **Output cap.** Reserve two full calls for each admitted user or tool dispatch. A holder with an
  open claim reads native frames even when its client is slow. A full output queue stops the holder
  with an error. At the first valid length-stop frame, revoke egress, stop and confirm the unit,
  drain and count buffered usage, settle, and complete the post-run checks. The holder reconciles
  observed calls and free refusals with the frozen provider message connection count. If that
  count is unavailable, the holder uses the live lower bound and accounts for one additional
  possible request beyond started incomplete calls if that fallback is larger. A renewal whose
  earlier settlement lacked a wire count, an overshoot, or an unconfirmed stop holds the account
  until `recover-hold`.

  The stop is reactive. In the fallback without a usable message connection count, a request can
  leave before the holder sees its native evidence. The two-call reservation is a spending
  allowance. The accepted risk concerns the account's usage limit. When the evidence triggers a
  hold, the account cannot repeat the episode until the user recovers it.

  A successful closing result reports `max_tokens` and the known usage of the last real call.
  OpenCode can start up to two continuations with distinct reservations and the full conversation
  as input. One question can therefore require three full inputs. Compaction uses a primary
  session. With the project's model limits (200,000 context, 32,768 output) the pinned OpenCode
  2.3.0 keeps back 15% of the context, so a summary's output limit is normally 30,000 tokens. A
  shorter input after a context overflow can raise it to 32,768. The holder accepts 1,024 to 32,768.
  Pinned-client qualification must show that a capped summary is rejected
  and the prior conversation remains available.
- **Billing recheck.** Before each dispatch the holder's supervisor rechecks the billing state
  against the protected approval, as I4fa requires. T2c has no broker in the model path, so this
  recheck is the holder's, not the broker's. The account's usage-credit setting is part of that
  state. Its value comes from an operator attestation with an expiry, since the supervisor never
  reads the login store and no API for it is named here. Absence or expiry means unknown. If it is
  on and the holder cannot verify no overage, the state is unknown and the route refuses unless the
  approval explicitly includes usage-credit overflow. The disclosure states that a native invocation
  can consume more upstream attempts than the local dispatch count.

### Other notes

P16 says tools run one at a time and the Claude process restarts when the tool list changes. Host
memory per conversation is an I4 exit-criteria measurement. A pinned OpenCode and SDK version are
required, and the exact binary pin is in I2.

## Technical references

| # | Reference | What it documents |
|---|---|---|
| P2 | [Claude Code: Authentication](https://code.claude.com/docs/en/authentication) | Credential precedence, `claude setup-token`, where logins are stored |
| P4 | [Run Claude Code programmatically](https://code.claude.com/docs/en/headless) | `claude -p` programmatic mode; `--bare` never reads OAuth |
| P5 | [Agent SDK: MCP](https://code.claude.com/docs/en/agent-sdk/mcp) | Host-supplied MCP tools; in-process SDK servers |
| P15 | [OpenCode spec for the Claude Agent provider](https://github.com/Tarquinen/opencode/blob/claude-agent-provider/specs/v2/claude-agent-provider.md) | Provider design: SDK use, tools, settings, login, limits |
| P16 | [anomalyco/opencode PR 58782](https://github.com/anomalyco/opencode/pull/58782) (`f29e2813`, `packages/core/src/plugin/provider/claude-agent/`) | Provider options, version floor, session calls, hooks, content blocks |
| P17 | [Claude Code: Environment variables](https://code.claude.com/docs/en/env-vars) | `DISABLE_AUTOUPDATER`, `DISABLE_UPDATES`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, `DISABLE_TELEMETRY`, `DISABLE_ERROR_REPORTING`, `CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY` and isolation variables |
| P18 | [Claude Code: Cross-session messaging](https://code.claude.com/docs/en/cross-session-messaging) | Per-session inbox socket, `claude -p` behaviour, `crossSessionInbound`, deny rules for `SendMessage` and `ListAgents` |
| P19 | [Claude Code: Managed settings](https://code.claude.com/docs/en/managed-settings) | Precedence above `--settings`, Linux `/etc/claude-code/managed-settings.json`, default `first-wins` |

## Not verified

- The wire-level control-request names, field names and flags of the pinned Agent SDK and `claude`
  version. The closed table is built from the provider source (P16) and must be reconciled with a
  replay of the pinned binary. Also the flag behind `verbatimPrompts`, the maximum-turn option, and
  whether the SDK's session helpers return empty results rather than throw on an empty store.
- Anthropic's per-image and per-document size, dimension, page and token limits, which the proposed
  caps must stay at or below before media is enabled.
- Whether the pinned binary decodes, resizes or parses media from user frames or MCP results. The
  replay check is specified; the decision to re-encode does not depend on its answer.
- The exact `tools` list in the pinned binary's init frame when the `opencode` server is connected.
  The Agent SDK MCP reference (P5) says MCP tool names appear there, which is why the predicate
  checks them.
- How the SDK handles a spawn whose stderr is empty and whose exit status is one of the fixed set.
- The fields and token shapes inside `.credentials.json`. The pages read give the path and mode
  only. The exact documented prefix family is to be cited at the implementation Gate 1.
- Whether the pinned binary sends server-initiated MCP requests (sampling, elicitation,
  `resources/*`) to the SDK server and over which control message. The table refuses them either
  way.
- Whether the pinned binary sends the subscription bearer when the Anthropic hostnames resolve to a
  test endpoint, and which hostnames its token refresh uses. The liveness control and the
  denied-connection log settle both at implementation.
- Whether `claude` expands `@`, slash or `!` text arriving through the system prompt, tool
  descriptions or tool results.
- Whether the managed-settings file is the effective source in the pinned build. P19 ranks remote
  (server-managed) settings above file settings and, under its default `first-wins`, ignores the
  lower source when a higher one delivers any policy key. A personal login is not expected to
  receive remote settings, but the replay asserts which source `claude` reports and refuses the
  spawn if it is not the file.
- Whether the binary can bind an abstract Unix socket, and whether it reads the passwd home or
  `/run/user/<uid>` instead of `HOME` and `XDG_RUNTIME_DIR`. The replay settles both.
- Where the inbox socket lives when `HOME` and `/tmp` are private, and whether any setting moves it.
  P18 gives a per-user default and `/tmp/cc-socks-<uid>` as a fallback only.
- Whether `claude auth status` reports a claude.ai method when `CLAUDE_CODE_OAUTH_TOKEN` is used.
  Only relevant if the environment-token option is ever needed.
- Whether a below-floor binary refuses or ignores the verbatim option. The provider's comment says
  older binaries ignore it, which is why the holder checks the version itself.
- Host memory and latency of one `claude` process per conversation. This is an I4 exit-criteria
  measurement.
