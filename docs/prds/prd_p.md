# PRD P: Operator-loaded extensions (early discovery)

Status: initial requirements only. No implementation or extension API is approved by this PRD.
Related: [operator dashboard](prd_i1.md#dashboard), [frontend design](prd_m3a1.md),
[frontend foundation](prd_m3a3.md), [sandbox boundaries](prd_l.md), and
[declarative workflow surfaces](prd_n3.md).

## Built-ins first

- [ ] Start with [P1, built-in extensions and component interfaces](prd_p1.md). Split existing
      functionality behind testable local interfaces. Apply the same boundaries as planned
      features are built. Keep the existing release and defaults. This work does not require
      an external loader, public SDK or changes to the [design reference](spikes/m/dashboard-design/supplement/README.md).
- [ ] Keep the [implementation review gates](README.md#implementation-review-gates) for each
      slice. Coordinate with the existing owners before implementation. The requirements below
      cover the separate first experience for an operator adding a package.

## Intent and first slice

- [ ] Let the operator add a local extension from an unpacked directory, inspect what it declares,
      and manage the installed entry. “Load unpacked” describes the first install workflow; it
      does not imply that a Chromium extension or arbitrary script may run in the trusted dashboard.
- [ ] Start without a hosted extensions store, publisher accounts, payments, reviews, update
      service, or remote installation. Free listings and a hosted store may be considered later.
- [ ] Make the first slice reversible: the operator can disable an extension and remove its local
      registration. `(decision needed)` Specify separately what happens to extension-owned data
      before implementation.
- [x] **Target confirmed** (operator decision, 2026-12-04; PR `#338`): extensions are packages
      for oc-sandbox and its operator dashboard. “Load unpacked” describes the local install
      model. Extensions installed inside a sandbox browser are outside this PRD.

## Metadata and discovery design

- [x] **Minimum display metadata** (operator decision, 2026-12-04; PR `#338`): require a name
      and version in the local manifest. A display name alone cannot safely identify an
      extension across renames or upgrades; the stable identifier and version format remain open.
- [ ] Treat maintainer name and source repository link as optional metadata in the local phase.
      Show a field on a card only when the manifest supplies it. An absent field must not be
      represented as an endorsement or a negative trust verdict.
- [ ] Validate and safely render metadata as untrusted content. A repository link is a navigation
      link, not proof of authorship, code review, or permission to download or run code.
- [ ] Explore search and extension cards in the design supplement: local installed-extension
      search can be real in the first slice; web discovery can use a clearly labelled design
      fixture until a catalog source is specified. The design should show the name, version,
      enabled/disabled state, and only the optional fields actually present. Do not imply a
      working hosted store or one-click remote install.
- [ ] `(decision needed)` Set the minimum manifest fields beyond name and version, including a
      stable ID, compatibility range, declared capabilities, and whether a source link must be
      HTTPS. Review the schema and upgrade identity rules before coding.

### Dashboard registration journey

- [ ] Align Load unpacked and Discovery samples with search. Keep each collapsed row
      compact with the package name and right-aligned version on one line where space allows.
      Expand a named row with a right/down chevron. Align labels and visually distinct values
      in **Package says** and **Host reports**. Identify the source explicitly and associate
      it with each value. Avoid unexplained repeated Package labels. Omit absent fields.
- [ ] Use Choose folder → Preview manifest → Register (starts disabled). Choosing the folder
      alone does not preview or register it. Preview in place. Show validation and Choose
      another folder on error. Only a valid selection offers registration. Announce Registered
      and return to the installed list with the new row visible for optional Enable. The direct
      preview specimen still opens valid. Discovery links back to local loading.
- [ ] Use a single accessible, neutral-bordered state/action control per registration. At rest
      show Enabled with a green check or Disabled with a red stop symbol. On hover or focus
      offer Disable or Enable respectively. Preserve text and a discoverable touch action.
      Change state only on activation and announce it. Identify the affected package and
      version in accessible control names and removal confirmation. Announce cancellation.
- [ ] Expand a named inline confirmation from the trash icon. Place Cancel at the original
      pointer location and confirmation away from it. A repeated click must neither remove
      nor toggle the entry. Test pointer coordinates after reflow, Escape, focus return and
      cancellation. Explain the registration-only scope. Leave data disposition open.

## Architecture and trust-boundary discovery

- [ ] Inventory candidate extension points and current host-owned behavior before defining an
      interface: commands/tools, workflows, provider adapters, dashboard surfaces, and data
      imports. Record for each point the owner, process boundary, input/output contract, grant
      needed, revocation behavior, and whether it should be extensible at all.
- [ ] Preserve the required trust boundaries while that inventory is open. [PRD I1](prd_i1.md#dashboard)
      requires isolating the operator dashboard from third-party browser extensions;
      [PRD N3](prd_n3.md) requires a closed host-rendered `oc-ui@1` component catalog.
      [PRD L](prd_l.md) requires managed-tier workspace plugin lockout, but its enforcement in
      live OpenCode v2 remains unqualified. Do not treat that lockout as an established runtime
      guard or as the sole isolation for extensions. Changing these design rules requires a
      separate reviewed decision.
- [ ] Do a threat model and Gate 1 walkthrough for local loading before implementation: manifest
      parsing, path and symlink handling, code provenance, execution placement, capability grants,
      persistence, updates, disable/removal, and recovery after a bad extension. A folder chosen
      by the operator is still untrusted input. No extension code executes as the trusted host or
      receives dashboard approval or secret capabilities merely because it was loaded. Refuse
      unpacked paths and symlinks that resolve through the agent-writable sandbox home; keep local
      registration state in host-trusted directories that cannot resolve through that home.
- [ ] Inventory each operation before extracting it under [P1](prd_p1.md). Keep internal
      interfaces small. Before exposing any point to external packages, specify its versioned
      contract, compatibility test and the behavior when support is withdrawn.

## Operator-loaded package sequence

- [ ] **Requirements/design exploration.** Settle the remaining manifest fields and check
      the registration, local search and discovery journeys against the
      [supplement](spikes/m/dashboard-design/supplement/README.md). Its fixtures confer
      no authority to execute packages or install from the web.
- [ ] **Architecture Gate 1:** `(decision needed)` Select one useful first extension point.
      Map its trust boundary, write normal/failure/recovery pseudocode and tests, and obtain
      security and general review
      under the [implementation review gates](README.md#implementation-review-gates).
- [ ] **First operator-loaded implementation:** local unpacked load and management for that reviewed point, with
      no hosted store or remote install. Define acceptance tests only after Gate 1 settles the
      manifest, isolation and capability model.
- [ ] **Later discovery/store:** decide catalog ownership, provenance, search, publishing,
      updates and optional verified maintainer/source fields in a separate child PRD if needed.
      If a hosted catalog is introduced, begin with free listings and installs; payments remain
      outside the first catalog phase.

- [ ] **Human review**: checked only when the user says so
