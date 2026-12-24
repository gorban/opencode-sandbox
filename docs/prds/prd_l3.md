# L3: Layered workstation settings and named skill sets

Parent: [L](prd_l.md) · related: [host settings editor](prd_j.md#later-configuration-and-editor),
[provider settings](prd_i4d.md#one-configuration-model),
[model and reasoning variants](prd_m1.md), [workflow authoring](prd_n1.md),
[workflow change review](prd_n3.md#4-workflow-views-and-change-review),
[external credential brokerage](prd_l1.md)

## Scope and precedence

- [ ] Put workstation-wide preferences alongside I4d's named provider profiles under the
  trusted workstation configuration root (`~/.config/oc-sandbox/`). Use L's typed settings,
  validation and effective source readback. Show the effective value and contributing scope in
  the launch preview.
- [ ] (decision needed) Confirm the precedence for explicitly overridable scalar settings.
  Recommended order, from lowest to highest: declared defaults, common workstation settings,
  named provider profile, workflow, individual sandbox. This makes the final local adjustment
  predictable and lets workflows share defaults across providers. It requires provenance and
  clear validation of allowed overrides. Keeping provider settings fixed after profile selection
  would simplify validation, but would prevent workflow and sandbox adjustments. Allow roughly
  2–3 engineering days for the ordered resolver and focused tests after the scope contract is
  reviewed, or 1–2 for the provider-only alternative, excluding approval UI and provider adapters.
  Gate 1 must reconcile scope order with I4d's existing trusted TOML, environment and CLI input
  order, including how a trusted invocation resolves an ambiguous target scope. Precedence
  cannot change credential binding, provider entitlement, billing approval or the protected
  policy floor. Workflows and sandboxes can set only the fields explicitly delegated to them.
  Refuse a sandbox override that weakens a host or workflow floor, including required privacy
  and attribution settings, secret exclusion, workflow lease and budget caps, and pinned plan
  identity. A change to a floor requires fresh approval at the scope that owns it.
- [ ] Use these initial product defaults where the provider supports the corresponding control.

  | Setting | Default |
  | --- | --- |
  | Contribution attribution | On |
  | Optional outbound provider or client telemetry | Off |
  | Use of user data for model training | Off |
  | Codex and Daybreak use of data for training, where both controls are available | Two independent controls, each off |
  | `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` | Declared and unset. Omit it from the default Claude child environment entirely, including a value of `0`. |

  Record the exact scope of attribution and how each supported integration verifies the
  requested setting. Mark unsupported or account-managed controls explicitly. A local
  preference alone cannot establish an account setting. These telemetry defaults leave the
  separately governed local quota and health readbacks in [M1](prd_m1.md) in place.

## Orchestrator-assisted edits

- [ ] Extend L's typed proposal and revision flow to support eligible workstation preferences,
  named provider profiles, workflow settings and individual sandbox settings. Use the existing
  workflow change-review surface for workflow proposals. The orchestrator may read approved
  fields and propose a candidate. The trusted host computes the diff, shows the target, scope
  and effective impact, and applies only the exact revision and dependencies the human
  explicitly approves after viewing that diff. Stale or refused proposals leave state unchanged.
  Workflow changes require Tier A approval. Use closed security-delta classifications in the
  diff, including privacy or attribution changes, skill-set mappings, and changes to brokered
  MCP tools or model pools. The Tier B Human Inbox has no configuration approval authority.
  Render authored values as escaped plain text inside the trusted diff so they cannot imitate
  approval controls or cause executable rendering.
- [ ] Keep API keys and other secrets out of model-visible config, diffs, errors, history and
  tool results. Show only allowed presence or reference metadata. If the UI offers reveal,
  limit it to a separate operator-only view with explicit action and exclude revealed values
  from every model-accessible channel. Secret entry and rotation stay with the existing broker.
  A configuration proposal grants neither general host file access nor direct secret mutation.

## Secret scope and planning defaults

- [ ] Show Global and project folders as peers, Global first. Show available configuration
      paths, names and counts. Add secret inside an expanded folder inherits that scope.
      Identify the slot, requester and set status. Leave lists masked. An explorer action
      can open an available configuration folder. Never promise a readable secret file.
      [Storage selection](prd_i3.md#open-choices) remains open.
      Use the Extensions-style expandable summary in both states: the whole summary toggles
      one keyboard disclosure and announces expansion, while reveal, add, copy, explorer and
      removal controls remain independent. Keep secondary help light. Collapsing or changing
      scope remasks any revealed value before the new context is shown.
- [ ] Allow one explicit reveal in a separate trusted operator-only view. Re-mask before
      revealing another item, on scope change, folder collapse, closing or leaving the view.
      Back must return masked. Apply [M3’s operator boundary](prd_m3.md#7-settings-proposed-changes-and-operator-only-secret-entry)
      and exclude values from all agent channels, logging, history and ordinary UI state.
      Test only with fictional examples in the prototype.
- [ ] Expose a Global default [planning workflow](prd_n4.md), project override and explicit
      per-request selection. Show the effective source and pinned version. Allow approved
      project-specific skills, named MCP integrations and GitHub resource grants to supply
      context. A setting selects a planner. Only [scoped permission](prd_n1.md#scoped-planning-permission)
      authorizes automatic planning. Keep the general scalar precedence decision separate.
      In Settings, Planning contains Global instructions and the default, with a direct
      Set planning instructions in Projects link. Each project's override, instructions and
      inherited source appear only under that project in Projects. Preserve the separate
      request → project → Global → seed planner selection; selecting an override grants no
      additional planning or configuration authority.

## Skill sets

- [ ] Allow an operator to register a stable name for a folder on the trusted workstation.
  Every scope can reference multiple set names. A simple set uses one folder for all supported
  routes. A mapped set can associate multiple provider/model selectors with a folder and let
  a concrete route match multiple folders. Selectors can optionally narrow by model version
  and reasoning level. Omitted version means every version, and omitted reasoning level means
  every supported reasoning level. Use the canonical provider and model identities so identical
  display names across providers cannot cross-match. Reuse
  [N1's approved model and reasoning pool vocabulary](prd_n1.md) for workflow route identities.
  Folder mappings cannot expand that approved pool or its reasoning bounds.
- [ ] Require exhaustive coverage by default for every mapped set over each provider profile
  where it applies. Check the full supported model catalog and applicable reasoning variants
  for each profile in scope, including versions, before applying the set. A model or version
  added later must match explicitly or through an applicable wildcard. Missing coverage or an
  incomplete catalog blocks strict application and identifies the uncovered routes. An operator
  may explicitly opt a named set out of exhaustive matching. Preview uncovered routes and their
  empty contribution before approval. Revalidate against a changed catalog before applying.
- [ ] Compose the resolved folders in scope order: workstation, provider, workflow, sandbox.
  Merge compatible contributions with L's strict compiler rules. Detect conflicting artifacts
  or settings even across layers, identify both sources in a sanitized diagnostic, and apply
  none of the proposed configuration. In the first slice, direct the operator to correct
  the source definitions out of band. Conflict resolution patches are outside that slice.
- [ ] Support skills, commands, sandbox configuration and MCP declarations through the existing
  compiler and authority boundaries. Resolve folders through trusted host configuration, pin
  their exact resolved bytes and SHA-256 for the reviewed plan, and stage only allowed compiled
  artifacts. Apply host-state custody rules at every scope, including private ownership and
  permissions, no symlink traversal, single-link files and refusal of sources in sandbox home.
  Commands stay within the sandbox's existing authority. Credential-bearing MCP declarations
  use broker references and the existing MCP policy. A package cannot grant additional host
  access, obtain raw credentials or change provider routing. The first slice references existing
  local folders. Orchestrator-assisted package download or editing can follow under separately
  reviewed approval.

## Workflow integration and review

- [ ] PRD N agreed to consume the workflow layer and named skill-set references in its next
  workflow-authoring Gate 1. Bind the effective configuration digest and resolved package
  identities to workflow plan approval and its run lease. Use a new workflow semantics version
  and versioned canonical plan-digest inputs, preserving the existing closed schemas and valid
  legacy plans and leases. Reuse PRD N's rule for changes to a running workflow. The shared
  configuration contract stays in L, provider controls in I4d, and workflow schema and lifecycle
  in N. Use the existing editor and workflow review surfaces.
- [ ] Review the scope and source precedence, provider-specific controls, strict catalog
  coverage and conflict cases, and diff approval with secret redaction at Gate 1. Verify a
  new model, omitted version and reasoning selectors, composite model identity, stale folder
  content and a secret-bearing MCP declaration in the acceptance tests.
