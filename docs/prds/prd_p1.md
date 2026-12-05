# PRD P extension-point inventory

Parent: [PRD P architecture and trust-boundary discovery](prd_p.md#architecture-and-trust-boundary-discovery).
Verified against main at `6b6b3dfd712388f5d5d31db92ade13b511dcd7b6`.
[Workstream reservations](README.md#workstream-reservations) govern the cited code and design work.

## Commands and tools

- **Owner and boundary.** The workstation launcher owns fixed CLI dispatch. Worker OpenCode
  can call its local DevTools MCP server, which points at pod-local Chromium. The orchestrator
  CLI currently exposes a restricted synthetic check. N3 plans a separate host MCP boundary
  for `-o` over a private Unix socket with peer credentials and an incarnation token, reserved
  for the orchestrator. The full tool list and live lifecycle are unverified.
  [Launcher](../../oc-sandbox) · [Orchestrator entry](../../oc-orchestrate.py) ·
  [N3 tool contract](prd_n3.md#3-orchestrator--o-mcp-tool-surface--workflow-skills)
- **Input and output.** The launcher's fixed flags and subcommands produce instance operations
  or status. The dashboard wire schema declares specific command request/response pairs, while
  the planned N3 MCP tools take closed JSON parameters and return operation-specific scoped
  results. Existing tool names confer no authority to add handlers.
  [Dashboard command schema](../../apps/dashboard/src/lib/contract/schema/commands.schema.json)
- **Authority and revocation.** The CLI runs as the workstation operator. The worker DevTools
  tool uses its configured pod-local browser endpoint. For controller-backed fixture effects,
  the host controller dispatches through a fixed, trusted fixture adapter. Invocation binds the
  caller to the exact job subject. Reads are scoped to that job channel, its assigned
  orchestrator or the owning worker operator. The owning operator can revoke eligible requests
  individually or by worker, blocking later invokes. Planned N3 MCP checks include caller,
  run, subtree budget and target incarnation where applicable. A package command grant and
  disable lifecycle would require a separate design.
  [Controller](../../oc_controller.py) · [N3 tool contract](prd_n3.md#3-orchestrator--o-mcp-tool-surface--workflow-skills)
- **Suitability.** Keep command handlers and the host tool registry host-owned. Review any
  package-contributed tool separately after its execution placement, effect bounds, per-call
  authorization and disposition of work in progress are defined.

## Workflows

- **Owner and boundary.** PRD N workflows and supervision owns the merged host engine. The
  built-in compiler feeds a host-owned plan registry and engine. The dashboard adapter sits
  between a typed operator request and that engine. Wave 1's start handler rejects `user/`
  workflows. The authoring and factory rules belong to N1.
  [Built-in compiler](../../oc_workflow/builtin_pipeline.py) ·
  [Dashboard workflow adapter](../../oc_workflow/dashboard_adapter.py) ·
  [N1 authoring rules](prd_n1.md#authoring-surface-and-authored-deterministic-steps)
- **Input and output.** The built-in pipeline takes host-supplied `workflow@1` TOML and guide
  bytes. Its closed parser and compiler produce a typed, digest-bound plan. Operator start takes
  a workflow ID, the expected plan digest, typed inputs and an operation ID, and returns a
  Tier-A lease proposal receipt before a run exists.
  [Wave 1 schema](../../oc_workflow/schema.py) · [Plan compiler](../../oc_workflow/plan.py) ·
  [Dashboard workflow adapter](../../oc_workflow/dashboard_adapter.py)
- **Authority and revocation.** Wave 1 start requires the operator role on `dashboard_http`
  or `local_cli_attended`. It creates a pending `WorkflowRunLease` proposal for separate
  Tier-A approval. N3 describes a separately bounded zero-spend observer path. The attended
  stop path uses `stop_paused_run` with an operator session. Its store transaction revokes the
  paused run, cancels eligible steps and timers, supersedes gates and releases leases while
  preserving uncertain step records. Package disable has no mapping to an approved or running
  workflow.
  [Workflow engine](../../oc_workflow/engine.py) · [Workflow store](../../oc_workflow/store.py) ·
  [Attended stop design](spikes/m/ui-contract/WALKTHROUGH.md) ·
  [N3 tool contract](prd_n3.md#3-orchestrator--o-mcp-tool-surface--workflow-skills)
- **Suitability.** Declarative authoring belongs with N1. Running package workflows would require
  reviewed admission, lifecycle and provenance rules, including what disable does to approved and
  running work. Keep workflow execution outside the first-slice shortlist.

## Provider adapters

- **Owner and boundary.** Outside-in integrations owns the model-provider session paths and
  coordinates shared launcher and relay changes under the existing reservations. The default
  workstation registry instantiates the built-in OpenAI adapter and fail-closed placeholders
  for Google and Claude. A qualified slot in this path connects the workstation broker through
  an isolated relay to the worker. Other launch and enrollment paths have their own qualification.
  L's Host Providers and workload factories are separate interfaces for container execution and
  workload construction.
  [Workstream reservations](README.md#workstream-reservations) ·
  [Default registry](../../oc_providers/registry.py) · [PRD L composition](prd_l.md)
- **Input and output.** Preflight takes a validated provider instance and returns
  `InstancePreflight` with redacted readiness and route-policy fields and a host-only handle
  where applicable. For an admitted preflight, `provider_config_entry` uses the port and worker
  token to build the worker-facing OpenCode entry. `open_slot` returns a context manager for a
  live `SlotHandle` with broker, lease and relay lifecycle hooks. The Python adapter carries
  capabilities inside the trusted workstation process.
  [Provider contracts](../../oc_providers/contracts.py) ·
  [OpenAI session adapter](../../oc_openai/session_adapter.py)
- **Authority and revocation.** Admission requires a qualified auth mode and placement and a
  per-instance lease. Exposure acknowledgement and proof approval are path-specific checks.
  The OpenAI session coordinator retires the revoked slot, revokes its grant and closes the
  broker, with lease release subject to teardown confirmation. The auth-backend contract
  separately revokes local authority first on operator disconnect.
  [Provider contracts](../../oc_providers/contracts.py) ·
  [Session coordinator](../../oc_openai/session_broker.py)
- **Suitability.** Keep adapter registration host-owned. Package adapters would require a new
  process and authority boundary and separate provider qualification.

## Dashboard rendering surfaces

- **Owner and boundary.** Shared UI contract owns the merged schema and fixtures. Dashboard
  design owns the visual treatment. N3 plans host-owned Svelte rendering in Trusted Host
  Chrome. The live N3 surface implementation remains open.
  [Surface schema](../../apps/dashboard/src/lib/contract/schema/surface.schema.json) ·
  [N3 surface design](prd_n3.md#2-declarative-dashboard-surfaces-oc-ui1--zero-untrusted-js-in-trusted-host-chrome) ·
  [Workstream reservations](README.md#workstream-reservations)
- **Input and output.** The wire schema defines `query.run.surfaces` in the shared dashboard
  request and response envelope, with a session field and paged results. The closed eight-component
  `oc-ui@1` catalog uses `workflow_default` and `orchestrator_overlay` provenance. The planned
  host renderer limits overlay chips to read-only navigation.
  [Query schema](../../apps/dashboard/src/lib/contract/schema/queries.schema.json) ·
  [Surface schema](../../apps/dashboard/src/lib/contract/schema/surface.schema.json)
- **Authority and revocation.** I1 requires authenticated, expiring operator sessions and stream
  closure on session expiry or revocation for the planned HTTP dashboard. I1 also keeps approval
  and credential controls in dedicated host components and isolates the dashboard from third-party
  browser extensions. Under N3, the host compiles workflow defaults, and each orchestrator overlay
  write, including deletion, requires caller, run, budget and incarnation authorization.
  Session revocation closes access. Overlay removal is an authorized operation. Any automatic
  session-to-overlay purge, package provenance and package disable behavior would require a
  separate lifecycle rule.
  [N3 tool contract](prd_n3.md#3-orchestrator--o-mcp-tool-surface--workflow-skills) ·
  [I1 dashboard boundary](prd_i1.md#dashboard)
- **Suitability.** Keep component registration and privileged bindings host-owned. Consider
  extension-authored surface data only after reviewing an explicit provenance and lifecycle
  contract with the relevant owners, within the closed catalog.

## Data imports

- **Owner and boundary.** A general operator-facing import extension point is missing from the
  audited tree. The workstation provider loader reads operator configuration from a trusted
  path. The host editor bridge takes untrusted file requests from a sandbox queue and stages
  copies for fixed editor tools. A passive extension import would also bring untrusted bytes into
  the host, through an attended selection outside the sandbox.
  [Provider config loader](../../oc_providers/config.py) · [Editor bridge](../../oc-bridge.py)
- **Input and output.** The provider loader reads trusted `providers.toml` bytes, validates
  a closed schema, and returns typed configuration and its digest. The editor bridge takes a
  bounded request naming `code` or `bcompare` and sandbox paths, produces staged copies
  and may write edited files back under its own rules.
  [Provider config loader](../../oc_providers/config.py) · [Editor bridge](../../oc-bridge.py)
- **Authority and revocation.** Provider config intake depends on the trusted path and ownership
  checks. Admission to a provider route remains a separate step. The editor bridge is limited
  by host tool configuration and per-request checks. Started sessions preserve staged copies
  for operator recovery. Neither path defines grant or revocation for extension imports.
  [Provider config loader](../../oc_providers/config.py) · [Editor bridge](../../oc-bridge.py)
- **Suitability.** A single host-defined passive import format is a candidate for Gate 1. For
  example, an enabled local package could supply an inert checklist for an operator-requested
  preview. Its input would be one bounded package data file and its output a typed preview or
  validation error. Operator authorization would cover that preview alone. Disable or removal
  would block new previews and invalidate outstanding or retained preview output. Gate 1 would
  specify identity binding through package replacement and restart. Any durable import or write
  into shared state needs its own review.

## First-slice feasibility

A passive import preview can be reviewed as one narrow interface without first refactoring the
launcher, workflow engine, provider registry, editor bridge or `oc-ui@1` renderer. It is distinct
from displaying installation metadata because it validates and previews one declared data file.
The hypothetical interface needs a host-owned reader and parser after the local-install trust
boundary is designed. Gate 1 should bind the actual manifest and preview payload read to the
same reviewed package. It must cover directory or file replacement, path escapes and symlink
resolution during the read. The preview would render inert text and data with actions, navigable
links, media fetching and privileged bindings excluded. It needs no package code, network access,
provider or approval grant, or runtime UI registration. Candidate selection, format, manifest
details and extension-owned data disposition remain operator decisions. Review should cover
bounded input, trusted registration custody, disable/removal and a compatibility test for the
chosen format.

Package directory selection is untrusted input. PRD P requires refusing sources and symlinks
resolving through the agent-writable sandbox home and storing registration in host-trusted
directories. The managed-tier workspace plugin lockout still needs live OpenCode v2 qualification
and supplies no assumed guard for this boundary.
[Local load requirements](prd_p.md#architecture-and-trust-boundary-discovery) ·
[Managed sandbox policy](prd_l.md#structured-role-contracts-personas-groupings-skills-mcps)

Gate 1 still needs the local-loading threat model, normal/failure/recovery walkthrough and both
reviews before implementation. Extension management mockups stay with Dashboard design.
[Implementation review gates](README.md#implementation-review-gates) ·
[Workstream reservations](README.md#workstream-reservations)
