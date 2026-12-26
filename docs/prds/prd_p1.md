# PRD P1: Built-in extensions and component interfaces

Parent: [P, operator-loaded extensions](prd_p.md) · related:
[UI SDK and agent bridge](prd_m3a2.md), [frontend foundation](prd_m3a3.md),
[workflow surfaces](prd_n3.md), [CI](prd_k1.md).

**Requirements proposal.** First split existing behavior into independently testable built-ins
in the same repository and release. Keep today's defaults and operator experience. A developer
should be able to change how a feature works, test it in isolation and substitute or omit it
without editing every caller. Apply the same rule as planned screens and services are built.
No implementation order, new dependency, public API, delivery gate or workstream is assigned here.

## What a UI component exposes

- [ ] Require an explicit local interface for **every component**, including ones that must
      remain private to the operator. Specify typed inputs, states, accessible semantics and
      callbacks for supported interactions. A static badge can have only inputs. A pure
      component should be usable in a story with no session, network or agent bridge.
- [ ] Keep the chosen primitive library behind local controls. A consumer can request a
      labelled choice and receive a typed selection without knowing a vendor's IDs, DOM
      structure or registration API. Keep the [M3a2 choice](prd_m3a2.md#open-decision) and
      qualification open. The same consumer contract must work with the bridge absent.
- [ ] Distinguish the following interfaces in review. For each contributed feature, identify
      the owner, permitted callers, data and actions, disabled behavior and tests. Reuse the
      component types, stories and existing contracts. No per-component manifest is required.

| Consumer | What it can use | What remains private |
|---|---|---|
| Parent component | Typed props, accessible state and intent callbacks | Child implementation, writable state and DOM |
| Dashboard shell | A reviewed built-in's named placement, availability, view inputs, navigation and cleanup | Sibling internals, routing authority and the underlying transport |
| Authorized agent | Only explicitly allowed fields and actions in the host projection under [M3a2](prd_m3a2.md#bridge-security) | Operator-only controls, raw component tree, DOM text and command client |
| Workflow or orchestrator | Validated declarations in the closed [N3 catalog](prd_n3.md) under its existing owner rules | Executable UI, shell registration and new owner kinds |

- [ ] Keep operator-only chrome first-party and unregistered, including both inboxes,
      credential flows, confirmation and input leases. Preserve M3a2 markup, including
      portaled roots. An accessible label, component export or installed SDK confers no
      agent visibility. Verify that surrounding rows and labels cannot reveal hidden data.
- [ ] Treat local interfaces as contracts within a reviewed build. Only deliberate
      cross-version or process boundaries need independent version negotiation and
      compatibility tests. A package registered under P gains none of these interfaces by
      default. In-process types cannot isolate untrusted code.

## Compose a feature once

- [ ] Let the host compose built-ins at named locations such as a left-navigation destination,
      a page tab or an inspector section. Require a stable feature and placement identity,
      an owning route, eligibility, ordering, an accessible label and a safe return target.
      Reject ambiguous identities. A contribution cannot shadow a host destination or displace
      a required control. Authorize direct navigation as well as the visible menu entry.
- [ ] Follow the [foundation tier rules](prd_m3a3.md#style-guide). A route composes sibling
      views. Pass the smallest authorized projection and intent callbacks down. Keep client
      access in routes and injected views. The client owns validation, transport and refresh.
      Keep feature files in their existing tiers and link them through ownership and tests.
- [ ] Share current state through session-scoped runes and the planned live query. If a
      library needs a store-shaped subscription, adapt at the boundary subject to foundation
      review. Expose only read access and teardown. Do not share a writable store, a mutable
      nested alias, credentials or an operator subscription with an agent.
- [ ] Treat coalesced invalidations as requests to refresh. Initial delivery, render, replay
      and reconnect must never dispatch a command. Use explicit typed intents and fresh host
      authorization for effects. A reaction required with zero windows belongs in the host.
      If every occurrence matters, require a committed fact, duplicate handling and recovery
      from gaps before promising delivery.
- [ ] On target change, disable or session loss, retire affected subscriptions, clear private
      data and reject late results even after re-enable. Preserve unaffected views. If a
      selected tab disappears, restore focus to a permitted host control and explain why.
      Leave protected evidence fetching subject to the existing explicit pager action.

### UI acceptance example

- [ ] Exercise an existing run inspection path when the [conversion and client
      prerequisites](prd_m3a3.md#order-of-work) permit it. Show the selected stage's lane
      status from a shared authorized run read. Give the presentation only the necessary
      labels, current state, freshness and a selection callback. Change the renderer in a
      test without changing the caller. Neither implementation may require a second transport.
- [ ] Cover pending, empty, stale, failed and revoked states in the same stories and fixtures
      used by the app. Compare keyboard, touch and narrow layout in both shells. Verify that
      inspecting Verify survives another lane advancing and a trip through Settings. Removing
      an optional section must preserve basic run status, inspection and a keyboard return.
- [ ] With two windows and a delayed reply, switch targets, remove and restore the feature,
      reconnect and sign out. Assert independent focus, no stale disclosure, no automatic
      evidence read and no duplicate effect. Repeat with the agent bridge off. With it on,
      assert only the allowed projection is visible and protected chrome remains unreachable.

## Split existing behavior before adding alternatives

- [ ] Inventory one concrete operation at a time. Record owner, caller, process, inputs,
      outputs, required authority, dependencies, failure, cancellation, recovery and what
      survives withdrawal. Characterize the current successful and refused paths first.
      Register the reviewed implementation in release composition. Keep domain callers
      independent of concrete imports and test fixtures.
- [ ] Preserve eligible built-ins as enabled by default. Enabling makes an implementation
      available. It neither starts a service nor grants access. Keep disabled, unavailable,
      unqualified and policy-blocked states distinct. Preserve P's disabled initial state for
      operator-loaded packages. A missing required feature blocks the operation visibly.
- [ ] Keep authorization, approval, identity, accounting, evidence, cancellation and recovery
      available independently of optional features. Disabling a feature stops new affected
      work. Recheck queued work, reconcile active effects and preserve readable history.
      Never silently substitute another account, provider, worker or harness.

| Existing or planned area | Candidate built-in responsibility | Shared responsibility |
|---|---|---|
| CLI and dashboard | Present a command or view, validate feature inputs | Common operation, discovery, conflict handling, output compatibility and recovery |
| Workflow | Supply a recipe or implement a step | Reviewed plan, scheduling, limits, gates and independent verification |
| Inference | Discover models and translate provider requests and responses | Account eligibility, data scope, billing, final authorization and receipts |
| Coding harness | Render OpenCode configuration, launch its pinned artifact and interpret native turns | Admit the job, supervise it and verify effects |
| Sandbox execution | Implement Podman placement and lifecycle on the chosen worker | Select local or remote target, enforce isolation requirements and reconcile cleanup |

### Example proof using OpenCode

- [ ] Compare ordinary model discovery output and refusals before and after isolating the
      OpenCode renderer. Preserve freshness, cancellation and the stricter prepared path.
      Follow an ordinary production launch through the built-in. Preserve Full and Mini,
      managed and legacy behavior, image identity, exit status and cleanup.
- [ ] Exercise one read-only question through the same caller with the native decoder on
      synthetic events and a test-only implementation returning a single answer. The latter
      needs no OpenCode config, home, updater, server, picker or resumable session. Keep it
      unreachable from release settings. Refuse an incompatible write before launch or spend.
- [ ] For the existing managed write proof, independently require a matching broker receipt
      and exact file evidence even when the native turn reports success. Reject late results
      after cancellation. Keep proof-specific checks with that operation.
- [ ] Check dependency direction and run focused tests across all folders owned by a feature.
      Include consumers of shared contracts, primitives, launchers and image inputs. Fall back
      to full checks for unknown impact. Compare with the full suite under [K1](prd_k1.md)
      before relying on selection. Keep required CI, Sonar and real-host gates unchanged.

## Decisions deferred beyond the split

- [ ] (decision needed) Choose the first extraction and its scope after the inventory and
      [implementation reviews](README.md#implementation-review-gates). The UI and OpenCode
      examples are acceptance cases. They set no implementation priority or new Wave 0 dependency.
- [ ] (decision needed) Evaluate additional built-ins separately. Examples include CLI actions,
      inference transforms, a different worker runtime or a coding harness such as Claude Code,
      Codex CLI, Grok Build or DeepSeek Harness. Qualify each version, mode, worker, tool set
      and billing route together. An alternative may ship disabled.
- [ ] (decision needed) Consider project preferences, sandbox constraints and workflow step
      requirements. Bind a reviewed choice to the attempt. A change of harness starts a fresh
      session with an authorized handoff. Preserve current plan bytes and provider selectors.
- [ ] (decision needed) Review external package execution, publisher verification, managed
      policy locks and delegated automation separately. This split grants no authority to
      replace human decisions, intercept inference or load third-party code in trusted UI.
