# Dashboard design council brief

Design one canonical dashboard for a technical operator supervising a crew pipeline. Each council
attempt uses the intended product shell for both current and planned destinations. The product PRDs
track implementation by wave. Complete the crew path and extension-management detour as a clickable
mockup. Show other planned interactions where they fit in that same shell.

## Carry forward from V0

Use the [locked dashboard](../DESIGN.md) as V0. Carry forward accepted human feedback and apply
the approved shell and navigation changes below. Keep V0's tokens, trust vocabulary, Tier A/B/C
separation, and anti-spoofing components fixed. Preserve authored wells (`.well`),
bidirectional text isolation, trusted control styles, security frames (`.secframe`),
`data-agent-hidden`, `data-agent-confirm`,
the strict self-hosted Content Security Policy including `style-src 'self'`, and the exclusion
of private identifiers from URLs.

Offer to serve V0 as a reference-only attempt. Give each designer the same reference and keep V0
outside blind scoring. External designers receive only the anonymized V0 copy, with synthetic
fixtures and representative attribution in place of personal credit and real repository
identifiers. Compare equivalent states using the same busy fixture before scoring. Record what
changed against V0, which decision authorized it, and any requirement the attempt missed. If
instructions collide, resolve the conflict with the operator before kickoff. Keep, merge or kill
can select a V0 facet.

- Preserve the sortable, dense Fleet, Attention, compact sandbox tree, live threads, terminal
  observation and explicit Attach, and file diffs with their return paths.
- Preserve the locked account-usage area and visible copyright credit and external project link.
  Keep V0's trusted action styles and use attributed containers for authored text.

## Existing workflow requirements

Apply [N3's synchronized filtering](../../../../prd_n3.md#4-workflow-views-and-change-review).
Fleet and the tree share sticky Status, Workers, Projects and Workflows filters. Indicate active
filters and provide a clear action. Viewing or editing a workflow scopes the tree to it, keeping
the pinned Orchestrator and project groupings visible while collapsing unmatched hosts or remotes.

## Approved changes for this pass

- Use one sidebar selector that shows the current destination and a chevron. It contains Fleet,
  Workflows, Settings, Browser and the design views, including the existing `oc-ui@1` catalog.
  Keep one tree row per sandbox, with a compact Workflow marker and a contextual run link.
  Show Attention and at least one sandbox on the first screen at 320×568 with the shared busy fixture.
- Give account usage a compact empty state when needed. Add third-party licenses under Operator.
  Reserve enough space for visible attribution at narrow widths and with a full header. Use
  representative attribution in anonymized council material and verify the actual credit locally.
- Settings contains Extensions and operator-only Secret Entry. Use PRD P's
  [metadata and discovery design](../../../../prd_p.md#metadata-and-discovery-design) for local
  extension search, preview, registration management and the discovery specimen. Package-authored
  metadata has provenance distinct from host-reported validation and status. Extensions have no
  secret or approval capabilities. Secret Entry uses the security frame and `data-agent-hidden`.
  Only an operator action opens it.
- Show live observation and saved captures inside the sandbox Browser, and saved captures across
  sandboxes in the workspace Browser. The live viewer is observe-only within a confined frame,
  with a sanitised address and a connection badge reflecting observed TLS. Distinguish a live,
  disconnected or stopped session from an artifact. Show source, stage and time for saved
  captures and link a handoff capture to the relevant completed-step checkpoint.

## Clickable workflow journey

| Operator action | What the prototype shows |
| --- | --- |
| Find or edit a definition | Open `/workflows.html` with Runs and Definitions tabs. Open a run or follow its definition link to the relevant revision. Expand the edit flow in place and return to the list on cancel. Show global/project scope, copy to project, built-in source and version, and later built-in revisions. Show a view-only stage diagram, effects, limits and plan digest. Label deterministic host actions at step level. Link to the host folder for direct file edits, with validation on save and the last valid definition active after a failed save. In-app edits stage a side-by-side diff and require approval of the exact candidate before activation. |
| Start or queue a run | Start from the definition, name the run instance, enter its inputs and review the exact lease in the Approval Inbox. Show capacity and blockers on the affected run. Disable Approve & Start Run while prerequisite blockers remain. A queued step with one eligible sandbox also appears in that sandbox. A pool confined to one project can appear in the project queue; a cross-project pool stays at workflow level. |
| Follow the ship lane and verification | Show stage state, log and evidence, with links to the exact conversation, approval and Human Inbox gate. Distinguish an LLM lane, deterministic host action, and human gate. Return from Extensions to the selected run and stage. |
| Respond to a blocker or hold | In the Human Inbox, show the requested action with a concise, attributed description and a link to evidence. Reply to the description author, or open the exact blocked conversation. Show the active watcher holding an otherwise ready transition, release from another window, and the Human Inbox item clearing. Give operator messages queued before the transition their turn. |
| Continue from saved work | Move finished workflow conversations into History, reachable from both run and sandbox. Continue from the handoff with an explicit choice to start fresh or carry context. Show sealed handoffs and live shared folders, with one writer by default and concurrent writing explicitly enabled. Represent several source resources in the same run. |
| Ask a side question | Nest the child under the parent thread. Choose explicitly between current files and an available dated checkpoint, with current files first. A human-started child builds and tests in an isolated writable copy whose changes stay there. Mark workflow-spawned children with their workflow provenance. Show two labeled buttons or a chevron menu where a human must choose. |

## Show where later interactions fit

- Show project folder actions, Add Project, New Sandbox, and shared workers under Settings. A
  project folder can group multiple separately located repositories or other sources.
- Keep the workstation Root Orchestrator and an optional, explicitly added project orchestrator.
  Show a main conversation and separately named `/btw` threads for workflow editing and System-1
  tuning. Running side turns share a workstation-only limit with a configurable default. A
  follow-up queues when all side slots are busy. Active turns finish when the limit is lowered.
  Queued turns start only once active count is strictly below that limit. Show a proposed
  settings diff using the existing approval surface.
- Show read and write access, direct/fork options, and independent PR review and merge grants.
  Make resource requests visible in run context. A required request waits; an optional request
  can leave a non-blocking notice and continue. A QA merge recommendation links to exact-head
  evidence. Supervisor judgments follow operator-authored prompts and grants.
- Keep the Approval Inbox (Tier A) and Human Inbox (Tier B) visually and structurally distinct.
  Tier A checks the exact request, revision and digest and shows the security delta for affected
  grants, required resource leases and revisions. The requesting action waits for approval.
  Tier B provides decisions and advisory notices with no grant or approval authority, and can
  submit a Tier A proposal when new authority is needed. A declared human gate can pause its own
  lane; siblings continue.
- Use synthetic fixtures. Retain distinct trusted labels and attributed authored content, and add
  state and hostile-content coverage. At desktop and narrow widths, check keyboard navigation
  and focus, the busy Fleet state, the crew path from definition through completed run, and
  restoration of the run after the Extensions detour.
