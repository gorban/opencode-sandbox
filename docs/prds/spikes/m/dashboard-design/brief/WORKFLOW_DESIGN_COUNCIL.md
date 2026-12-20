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
outside blind scoring. Keep the local V0 reference unchanged. External designers receive only an
anonymized V0 copy, with synthetic fixtures, account details, hosts and project data and
representative attribution in place of personal credit and real repository identifiers, including
in prompts and screenshots. Verify the actual credit, project link and verbatim license locally.
Withhold any artifact whose required notices cannot be shared under this rule.
Compare equivalent states using **Busy fleet** before scoring. Record the reference revision,
what changed, which decision authorized each change and any missed requirements. Resolve
conflicts with the operator before kickoff. Keep, merge or kill can select a V0 facet.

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
  Workflows, Settings, Browser, then Metrics and the design views. Metrics contains Overview,
  System-1 and Workflow. Keep the existing `oc-ui@1` Surface catalog under design examples;
  it is neither an operational metrics view nor a substitute for actual run-bound surfaces.
  Keep one tree row per sandbox, with a compact Workflow marker and a contextual run link.
  Show Attention and at least one sandbox on the first screen at 320×568 in **Busy fleet**.
- Give account usage a compact empty state when needed. Add third-party licenses under Operator.
  Keep the ownership note from the [locked design](../DESIGN.md) visible in the shell and on
  sign-in. Check both themes with a full header and at narrow widths. Use representative
  attribution in anonymized council material and verify the actual copyright line and project
  link locally. Leave the license verbatim. Show readable synthetic third-party notices in the
  prototype.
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
| Find or edit a definition | Enter Workflows on Definitions, the first tab. Put Runs second. Keep the direct `/workflows.html` capture on Runs with Ship current. Open a run or follow its definition link to the relevant revision. Choose the copy and open the [nested Edit page](../../../../prd_n3.md#editing-a-workflow-with-the-orchestrator). Cancel returns to the originating definition or list row. Show global/project scope, copy to project, built-in source and version, and later built-in revisions. Show a view-only stage diagram, effects, limits and plan digest. Label deterministic host actions at step level. Link to the host folder for direct file edits, with validation on save and the last valid definition active after a failed save. In-app edits stage a side-by-side diff and require approval of the exact candidate before activation. |
| Start or queue a run | Open the [planning wizard](../../../../prd_n4.md) from the definition. Prepare or edit inputs, iterate on the PRD and review the exact lease in the contextual Approval Inbox. Show capacity and blockers on the affected run. Disable Approve & Start Run while prerequisite blockers remain. A queued step with one eligible sandbox also appears in that sandbox. Show a pool confined to one project in its project queue. Keep a cross-project pool at workflow level. |
| Follow the ship lane and verification | Show stage state, log and evidence, with links to the exact conversation, approval and Human Inbox gate. Distinguish an LLM lane, deterministic host action, and human gate. Return from Extensions to the selected run and stage. |
| Respond to a blocker or hold | In the Human Inbox, show the requested action with a concise, attributed description and a link to evidence. Reply to the description author, or open the exact blocked conversation. Show the active watcher holding an otherwise ready transition, release from another window, and the Human Inbox item clearing. Give operator messages queued before the transition their turn. |
| Continue from saved work | Move finished workflow conversations into History, reachable from both run and sandbox. Continue from the handoff with an explicit choice to start fresh or carry context. Show sealed handoffs and live shared folders, with one writer by default and concurrent writing explicitly enabled. Represent several source resources in the same run. |
| Ask a side question | Nest the child under the parent thread. Choose explicitly between current files and an available dated checkpoint, with current files first. A human-started child builds and tests in an isolated writable copy whose changes stay there. Mark workflow-spawned children with their workflow provenance. Show two labeled buttons or a chevron menu where a human must choose. |

## Interaction checks

Apply the written decisions below when an older screenshot differs. These checks describe
the canonical design. They do not mark a production feature or accessibility audit complete.

### Locate the work

- Name the scenario **Busy fleet** in every revision. Omit version numbers and comparison
  qualifiers from the label. Include this seven-sandbox scenario in every walkthrough to
  exercise active Health notices, competing attention reasons and populated Account usage.
  Keep the crew journey separate across navigation, including Health, usage and inbox counts.
- At 320×568, check the complete first Attention reason above Account usage before scrolling.
  Preserve the snapshot clock, local date, count and time zone alignment. Use aligned severity
  glyphs and compact counts. Show paid fallback and provider 5h and 7d meters with percentages
  when present. Keep absent quota data compact. Check disclosure focus and legibility.
- With a successful snapshot and zero notices, show **No health notices 21:58 UTC** in the
  Health ribbon, substituting the actual Fleet snapshot time and zone. Verify the time matches
  on Fleet and stays visible on Definitions. Switch to a later snapshot and check that the
  time updates. Switch to Busy fleet and check the actual notices replace the empty state.
  Test stale and unavailable states separately. Never infer an empty result from missing data.
- Link unread counts to first unread, approval and human reasons to separate contextual drawers,
  and a participating sandbox’s small Workflow marker to its actual run. Keep direct Threads.
  Header buttons open lists. From a gate, open the exact item in place. At narrow widths use
  the main area. Restore the invoking filter, sort, expanded row, stage, scroll and focus on
  dismissal or Back. Use aligned linked breadcrumbs. Never infer a return from fixture presence.
- Give the latest explicit context one pane: stage, evidence, lease approval and inbox content
  replace one another rather than competing beside each other. Exercise both directions and
  Lease pending → Definitions, hold item → Browser, Human Inbox → Projects and one project's
  lease → another project. Also test thread, artifact and mobile changes. Preserve drafts by
  target, current versus selected stage, filters and scroll on a genuine return. Close or Escape
  restores the latest opener; ordinary navigation focuses the selected destination. Switching
  never approves, cancels, loses a draft or silently releases a persistent hold. Remask secrets
  before leaving scope.
- Give the Fleet sandbox name its glyph and one compact attributed inline workflow symbol
  and underlined name, without visible Open. Keep the Built-in source label in its attributed
  well, allow natural wrapping and preserve the accessible action and contextual return.
  Repeat this workflow link in the tree. Separate complete Attention icon-and-reason links
  with an 8 px gap and wrap between groups. Combine each inbox
  glyph, count and reason into one vertically aligned link. Open the matching inbox item.
  Keep expanded sandbox details compact, with space above the Sandbox source label. Rotate
  right-pointing chevrons down when expanded, matching the tree.
- Place breadcrumbs at the top of child views. Follow [origin and return rules](../../../../prd_n3.md#navigation-and-review-outcomes).
  In the sandbox Workflow tab vertically center Open active step beside the stage. Give it
  one destination. Verify Return to thread restores the exact tab and work context.
  Align proportional links, separators, source labels and monospaced names. Align Health and
  its empty-state timestamp, while keeping populated, loading, stale and unavailable states distinct.
- Scope the tree automatically to a run’s participants, retaining project groups and pinned
  Root. Put the active count in parentheses after Filters. Show the values and Clear below.
  Omit the extra scope banner. Group options in a bordered area and align Needs attention
  with the other options. Check two active runs. Keep Needs attention compact. Avoid strips
  of action buttons and boxed buttons inside menus.
  Place actions beside their objects, independent destinations in the selector and simulation
  controls in Scenarios. Keep product copy free of fixture jargon.

### Understand the workflow

- Use Host-generated and Orchestrator-authored on every run-linked surface and the catalog.
  Reserve “deterministic” for a host step. Keep individual source labels independent of the
  surface and the operator who approved it. Show the lock and tray with accessible inbox names
  and omit internal tier numbers and letters from product copy.
- Use multiple initially collapsed Extensions-style definition rows with attributed name,
  effective revision and active count when supplied. Expand in place for the description,
  scope table, usage and actions; a single open definition must not dominate the collection.
  Demonstrate [editing with the orchestrator](../../../../prd_n3.md#editing-a-workflow-with-the-orchestrator).
  Show the locked target above an editable message, two iterations and the cumulative
  comparison. From Threads show a compact edit result linking to the same diff. Show
  Start / Queue run on the definition page. Demonstrate distinct View destinations for each copy.
- Give each definition scope, effective revision, active count including zero, View, Edit,
  and View runs. Keep Start / Queue run available for the effective definition. Show the
  matching project copy before Global and preserve its source version. Offer Edit global,
  Edit project copy, Copy to project and edit, and a visibly actionable Archive and recopy.
  Show new seed versions. Existing runs stay pinned.
- Use the same top-down diagram in definition, both sides of edit and live run. Use arrows
  along the forward path and links from the last stage to each terminal state. Mark each
  destination Terminal in its details. Omit the horizontal divider above terminal outcomes.
  Number stages consistently, with optional attributed names. Use robot, gear and person
  with accessible step kinds. Differentiate Completed,
  Rejected and Failed with words and distinct symbols. Write “Can return to Stage 1 · Ship
  lane”. Omit bare guarded numbers. Keep complete transitions in a compact
  expandable text view. Show effects, limits, digest, revision, grants and lease changes.
  Offer Cancel, Stage for approval and operator-only Review and approve now on the exact diff.
- Give Runs and Project queue matching aligned columns, with labelled stacking on small screens.
  Keep words intact. Use an obvious Open run and a separate short linked blocker with its inbox
  symbol. Preserve the named terminal stage and checked Completed status. In the Runs table
  only, compact the instance and terminal name wells to inline text without a dotted border.
  Preserve bounded escaped content, isolation, visible control markers and a programmatically
  associated source. Keep the owner separate. Elsewhere retain the dashed wells.
- Mark the current stage with a double border, contrasting fill and explicit state. Use a
  lighter completion label with a check for finished steps. The run can be Running while
  a lane waits. Use a small static play symbol in the header. Show a separate pause for
  lease reconfirmation. Distinguish the bold inner
  inspected treatment from the outer keyboard ring, without visible Inspect or Inspecting
  text on the stage nodes. Keep accessible names, pointer, hover, pressed and touch activation.
  Give the inspector its stage number and name,
  full-height divider, aligned stage log including seconds, relevant primary action and linked
  evidence. Close or Escape restores its exact trigger. Reopen it, including on mobile.
- Compare [N3’s inbox outcomes](../../../../prd_n3.md#navigation-and-review-outcomes).
  Expand the selected Human Inbox item directly under its row. Align labels and inset
  values while keeping evidence blocks full width. Underline the entire sandbox link,
  including its separator. Put technical identifiers under Full evidence. Keep the pending
  target visible and resolved history closed by default. Test stale
  evidence, oversized and paged decisions, warnings, changed batch membership and unavailable
  outcomes. A changed or absent result never inherits an old receipt.

### Plan and communicate

- Show Project, the selected recipient and the effective planning workflow above the
  conversation, with the editable delivery draft below. Demonstrate the [two-step wizard](../../../../prd_n4.md#prepare-the-first-message),
  a project override, authorized Root fallback and a folder outside Git. Verify Markdown
  edits survive cancellation of the Back warning. Show research progress, access requests,
  cancellation and a returned PRD. Walk Request changes → revised proposal → explicit delivery
  approval. Keep ordinary zero-spend observation separate from scoped planning permission.
- Reconcile Request changes into the actual PRD in that same planning thread. Demonstrate
  Verification · Build only → Verification · Build and tests, preserving unrelated manual
  edits and comparing the revised PRD with the original. Retire the previous proposal in
  every window and require fresh review. Keep free-text feedback in conversation, distinct
  from the final PRD. Unsupported changes stay outstanding for manual reconciliation or
  clarification before resubmission; appending feedback alone never claims the PRD was updated.
- Give planning and ordinary threads an editable-looking composer, toolbar and caret,
  Formatted / Markdown views and Copy Markdown. Include a sent message and reply with
  headings, emphasis, nested lists, quote, table, inline code and a labelled HTML fence.
  Pair highlighted inert source and Copy source with a separate attributed Preview / Source
  drawer showing a static Lavish-style milestone plan. Keep raw HTML inert and preserve the
  draft and focus on close. Static examples suffice for editing and artifact rendering.
- Keep writer, queue, transcript and side question independently readable above the composer.
  Apply the [watch and handoff rules](../../../../prd_m3.md#writer-side-questions-and-handoff).
  Show Holding, Follow only and Release by window. Keep a persistent hold explicit. Expand
  Ask a side question in place with a blank writable field. Label both sends and restore the
  parent via the child breadcrumb. Link current step and originating message step separately.
- Keep Terminal observation separate from Attach. Start compact per-file patches collapsed.
  Dismiss contextual diffs back to the original thread and tab, including with reduced motion.
  In Browser put a single accessible connection icon before the address, lock only for observed
  TLS. Explain it on hover and focus. Name a genuine detour Return to Workspace Browser and
  restore its capture and position. Show green play with Live, changing to red square with
  Stop on hover or keyboard focus, plus a discoverable touch equivalent. Only explicit
  activation stops observation. Center Reconnect below the disconnected message. Put the image above each short
  separated caption. Match intermediate and final captures across views and distinguish the
  handoff capture time from the linked checkpoint time.

### Set up the workspace

- Use Settings tabs for Extensions, Secrets, Shared workers, Projects, Resources and access,
  Planning, GitHub and providers, and Side-turn capacity. Omit repeated Settings and tab
  breadcrumbs on primary tabs; keep nested breadcrumbs and genuine Return to detours.
  Project and Root conversations open directly
  in Threads from the tree. Manage project orchestrators in Projects. Keep the pinned Root.
- Replace a generic Projects shortcut beside Filters with a right-aligned hammer per project,
  named Edit project plus its name. It opens Settings → Projects with that project expanded,
  focused and visible. Folder expansion remains separate. Return to the initiating project
  control with its prior view and filters.
- Start project rows collapsed with a chevron, bold name, plain folder path, copy and explorer
  icons when applicable. Expand aligned fields for folder, resources, setting names only,
  workflows, skills and orchestrators. Omit absent categories. Link underlined Root and project
  orchestrator names directly to their threads; omit a separate Open thread action. Keep setup
  help light. Test adding orchestrators independently to two projects. For removal use the
  Extensions trash action and an inline confirmation below the row naming its target. Put
  Cancel at the original pointer position and focus it first, support Escape and announce
  the outcome. Root stays pinned.
- Apply the same whole-summary disclosure and spacing as Extensions to Definitions, Projects
  and secret folders, in both expanded and collapsed states. Use one keyboard disclosure with
  announced expansion; links, inputs, copy, explorer, state and trash controls remain independent.
  Keep help, transitions, logs and secondary evidence light, and comparisons tabular.
- Keep Global instructions and the default planner under Planning. Link Set planning instructions
  in Projects to Projects. Each project override, instructions and inherited source belong only
  under that project. Preserve request → project → Global → seed precedence and separate scoped
  planning permissions. Demonstration controls belong on Start under Scenarios.
- For Add project, Add secret and Ask a side question, replace the opener with a single
  keyboard-operable chevron heading. Focus the first input and allow collapse. Keep submit
  and Cancel distinct. Apply [secret scope and remasking](../../../../prd_l3.md#secret-scope-and-planning-defaults).
  Use fictional values only. Search fields replace the inset magnifier with a clear action
  when populated and retain focus on clear. Verify the [extension journey](../../../../prd_p.md#dashboard-registration-journey).
- Demonstrate Add project → empty project in list and tree. Independently test the
  [New sandbox flow](../../../../prd_m3.md#new-sandbox) including renamed target, busy worker,
  refused and successful launches, and navigation from both Fleet and tree to the new thread.
- Walk the changed paths at 1440×900, 1280×800, 390×844 and 320×568 in both themes.
  Record start, action, expected and observed state, input method, focus return, engine and
  unresolved gaps. Test keyboard access, touch targets, contrast, text spacing, status
  announcements, reflow and header/footer clearance. Check HTTP, CSP, errors, all existing
  entry routes and new links against the assigned preview. Record actual outcomes and limitations;
  local simulations and screenshots do not replace the separate formal audit.

### Review PRs and scoped permissions

- Show PR identity, the exact head, checks, distinct human reviewers and an attributed QA
  recommendation. Put file and line comments next to a synthetic changed file. Choose Comment
  by default, Request changes or Approve, then use one contextual Submit review action with
  a head-bound outcome. Keep head simulation in Scenarios. A changed head invalidates old
  evidence and review decisions and returns to Verify; it never inherits an old approval.
  Check reviewer eligibility at submission and when counting approvals. An Approve counts only
  from a reviewer independent of the PR author and only for the verified head. The author's
  comments stay visible, but the author's own review never satisfies required review.
- Keep review choice, review submission, merge recommendation and merge authority separate.
  Show the Human Inbox link beside missing authority, with the exact head, request, evidence
  and conversation connected. Replies stay in conversation. A grant request sits beside its
  permission and only the protected Approval Inbox can authorize new access; a review never
  grants merge rights.
- Resources and access uses aligned Permission, Current access and Action rows for repository
  read, push, force push, branch deletion, PR review and merge. Show PR review allowed with merge
  denied. Link a pending request to its exact review and distinguish denied, required and
  optional outcomes. Preserve existing safety restrictions on each operation; presenting a
  permission row grants nothing.

### Inspect Metrics and System-1

- Metrics follows Browser in the current-view selector, with Overview, System-1 and Workflow.
  Show only authorized, available host activity, usage, worker health, errors and spend; use
  synthetic examples in the prototype. Browse existing run-bound surfaces by project and
  workflow with a genuine return to the run. Preserve host versus orchestrator provenance,
  limited overlay navigation and run-specific permissions. Keep Surface catalog design-only.
- Use a labelled synthetic supervisor example separate from crew and Busy fleet. Select
  project, supervisor, revision, run, period and sample group. Compare alert/no-alert decisions
  against intervention/healthy reference verdicts, including TP/FP/TN/FN, class mismatches,
  audited examples, trends, sampling coverage, delays, dropped checks, abstentions and costs.
  Distinguish triggered leading, trailing, uniform and near-threshold samples. Explain
  exclusions and unavailable data instead of inventing observations or estimates.
- Distinguish false share among alerts FP/(TP+FP), which the existing calibration `fp_rate`
  reports, from Type I FP/(FP+TN), Type II FN/(FN+TP), precision TP/(TP+FP) and recall
  TP/(TP+FN). Show eligible paired samples and denominators. A missing denominator or
  incompatible sample group is Unavailable. Label adjusted estimates separately; document
  missing data or contract needs rather than fabricating operational metrics.
- Show the effective read-only prompt, source, signals, supplied weights, metrics, output
  choices and trigger mapping. Show missing settings explicitly. Discuss with orchestrator
  opens a scoped `/btw` tuning thread with the selected evidence and a genuine classifier diff,
  not the delivery Verify example. No arbitrary metric creation or unsupported weight controls.
- Show advisory drift in Human Inbox, a proposed candidate, protected replay request bound to
  exact rubric, samples, scope and cost, and a before/after scorecard. A separate protected
  revision approval shows security changes before activation. Demonstrate rejection and stale
  recovery. No alert, conversation, overlay or replay activates a revision. Follow
  [N2's calibration requirements](../../../../prd_n2.md) and retain all existing authority boundaries.

## Show where later interactions fit

- Put compact + Add project and + New sandbox actions below the tree. Add project opens
  Settings → Projects. New sandbox has its own launch flow. Keep shared workers in Settings.
  A project folder can group multiple separately located repositories or other sources.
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
  and focus, **Busy fleet**, the crew path from definition through completed run, and
  restoration of the run after the Extensions detour.
