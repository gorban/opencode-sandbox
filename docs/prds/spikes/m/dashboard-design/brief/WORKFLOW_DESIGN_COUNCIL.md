# Dashboard design council brief

Design one canonical dashboard for a technical operator supervising a crew pipeline. Each council
attempt uses the intended product shell for both current and planned destinations. The product PRDs
track implementation by wave. Complete the crew path and extension-management detour as a clickable
mockup. Show other planned interactions where they fit in that same shell.

## Carry forward the locked design

Use the [locked dashboard](../DESIGN.md) as V0. Carry forward its shell, components, tokens and trust
vocabulary, plus the accepted human feedback, except for the changes approved for this pass. Offer
to serve V0 as a reference-only attempt. Give each designer the same reference and keep V0 outside
blind scoring. Compare equivalent states using the same busy fixture before scoring. Record what
changed against V0, which decision authorized it, and any requirement the attempt missed. If
instructions collide, resolve the conflict with the operator before kickoff. Keep, merge or kill
can select a V0 facet.

- Use one sidebar selector that shows the current destination and a chevron. It contains Fleet,
  Workflows, Settings, Browser and the design views, including the existing `oc-ui@1` catalog.
  Keep one tree row per sandbox. A compact Workflow marker and a contextual run link are enough.
- Keep Fleet sortable and dense. With the shared busy fixture, show Attention and at least one
  sandbox on the first screen at 320×568. Keep live threads, terminal observation and explicit
  Attach, and file diffs reachable in sandbox context.
- Preserve the locked account-usage area, with a compact empty state when needed. Add third-party
  licenses under the Operator menu. Keep the existing copyright credit and external project link
  visible separately, with space on narrow screens and a full header. Use representative attribution
  in anonymized council material and verify the actual credit locally.
- Settings contains Extensions and operator-only Secret Entry. Use PRD P's
  [metadata and discovery design](../../../../prd_p.md#metadata-and-discovery-design) for local
  extension search, preview, registration management and the discovery specimen. Package-authored
  metadata has provenance distinct from host-reported validation and status.
- Show live observation and saved captures inside the sandbox Browser, and saved captures across
  sandboxes in the workspace Browser. Distinguish a live, disconnected or stopped session from an
  artifact. Show source, stage and time for saved captures and link a handoff capture to the
  relevant completed-step checkpoint.

## Clickable workflow journey

| Operator action | What the prototype shows |
| --- | --- |
| Find or edit a definition | Open `/workflows.html` with Runs and Definitions tabs. Open a run or follow its definition link to the relevant revision. Expand the definition editor in place and return to the list on cancel. Show global/project scope, copy to project, built-in source and version, and later built-in revisions. Show the stage diagram, effects, limits and plan digest. Label deterministic host actions at step level. Use staged diffs for orchestrator-proposed edits. |
| Start or queue a run | Start from the definition, enter run inputs and review the exact lease in the Approval Inbox. Show capacity and blocked states on the affected run. A queued step with one eligible sandbox also appears in that sandbox. A pool confined to one project can appear in the project queue; a cross-project pool stays at workflow level. |
| Follow the ship lane and verification | Show stage state, log and evidence, with links to the exact conversation, approval and Human Inbox gate. Distinguish an LLM lane, deterministic host action, and human gate. Return from Extensions to the selected run and stage. |
| Respond to a blocker or hold | Show the requested Inbox action with a concise, attributed description and a link to evidence. Reply to the description author, or open the exact blocked conversation. Show the active watcher holding an otherwise ready transition, release from another window, and the Inbox item clearing. Give operator messages queued before the transition their turn. |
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
  can leave a notice and continue. A QA merge recommendation links to exact-head evidence.
  Supervisor judgments follow operator-authored prompts and grants. The Approval Inbox governs
  new grants and exact revisions; the Human Inbox presents requests for human decisions.
- Use synthetic fixtures. Retain distinct trusted labels and attributed authored content, and add
  state and hostile-content coverage. At desktop and narrow widths, check keyboard navigation
  and focus, the busy Fleet state, the crew path from definition through completed run, and
  restoration of the run after the Extensions detour.
