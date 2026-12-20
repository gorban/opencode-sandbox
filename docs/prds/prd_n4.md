# N4 · Planning a workflow run

Parent [N · Workflows](prd_n.md) · [N1 · Admission](prd_n1.md#scoped-planning-permission) ·
[N3 · Review](prd_n3.md#4-workflow-views-and-change-review) · [L3 · Settings](prd_l3.md) ·
[M3 · Project context](prd_m3.md#projects-and-orchestrator-threads)

**Status.** Operator design decisions, 15 December 2026. Implementation, contract changes and
their reviews are open. This chapter describes the target experience. Existing launch restrictions
remain effective until the scoped permission is implemented and reviewed.

A delivery workflow describes the work to perform. A planning workflow helps the operator
decide what to request. For example, select PRD delivery, ask Standard planning to consult a
project document and inspect a repository, then review the resulting PRD and proposed delivery
run together. Clarification can happen several times without launching delivery.

## Choose the project and planner

- [ ] Open **Start / Queue run** as a dedicated page from a definition. Keep the delivery
      workflow, effective scope and revision visible, with its effects, limits and digest
      available. Put the planning conversation above the editable delivery draft. Preserve
      both when switching views on a narrow screen. Cancel returns to the source definition.
- [ ] Put **Project** before **Planning orchestrator**. Resolve the eligible project
      orchestrator first, falling back to the workstation Root when authorized. Allow an
      explicit eligible alternative, including a non-main orchestrator. Show who receives
      the message and which project governs the request. If none is eligible, explain why
      and retain manual drafting. Never create an orchestrator just by choosing a project.
- [ ] On project change, resolve the recipient, available tools, accessible resources,
      planning default and effective delivery definition again. Keep conversation, draft,
      attachments, pending proposals and returns isolated by project. Restore previous work
      when the operator switches back. Never send or copy a draft into a new scope silently.
- [ ] Supply **Standard planning** as an immutable built-in seed with editable Global and
      project copies. Reuse the definition editor, approval, source version, revision history
      and archive/recopy rules. Show the effective default and its source. A per-request
      choice takes precedence over the project override, then the Global default, then the
      seed. Offer conversation without a pipeline and direct manual entry. Keep an unavailable
      explicit selection visible for correction. Selecting a default conveys no permission.
- [ ] Let project owners configure the planner with approved skills, named MCP tools and
      resource grants. Examples include a Jira issue, a Notion PRD and GitHub repository
      context. The orchestrator may help prepare a change for review. Availability depends
      on installed integrations and existing authority. No connector, credential or access
      is implied by a template.

## Prepare the first message

- [ ] Give each workflow a reviewed description of required inputs, optional inputs, defaults,
      help and initial planning instructions. Use it to populate the wizard and identify
      missing delivery inputs. A planning message is editable authored text, separate from
      N1’s compiled host action templates. Keep these presentation fields out of the existing
      delivery wire schema.

| Step 1 field | Initial value and behavior |
| --- | --- |
| Prompt | Editable `Plan a <workflow_name> run.` Substitute the selected delivery workflow’s name. |
| Instance name | Suggest a unique valid name. Allow editing and recheck collisions at submission. |
| Folder | Default to the project folder. Let a folderless project proceed with missing context visible. |
| Git | Only when the selected folder is a Git repository, show its current branch or, for detached HEAD, the commit SHA. Recompute on folder changes. |
| Task title | Optional, initially blank. |
| Details | Optional, initially blank, multiline. Default to Markdown with a Formatted view of the same content. |

- [ ] **Next** composes an unsent first message from these fields and the selected planner’s
      instructions. Identify both planning and delivery workflows. Present a formatted preview,
      editable Markdown and Copy Markdown. For example, “Plan a PRD delivery pipeline run.
      Use Standard planning to resolve open questions and draft the PRD.” Include the entered
      context and omit empty optional lines. Show missing inputs separately.
- [ ] **Back** preserves wizard values. When manual message edits would be lost on regeneration,
      warn before discarding them and offer to stay. An unchanged preview returns directly.
      **Send** starts the conversation and requests the chosen planning path. Neither selecting
      a planner nor previewing a message starts work. Send confers no additional authority.

## Research and clarification

- [ ] Show the admission outcome from [N1](prd_n1.md#scoped-planning-permission). Explain
      whether prior permission applies or open the exact protected request with its scope,
      costs and reason. Keep planning permission separate from access to a particular source.
- [ ] Standard planning checks existing sources first, asks one material question at a time,
      presents viable alternatives and a recommendation, and incorporates each answer before
      continuing. Show settled decisions, gaps and changed assumptions. Keep the draft editable.
      Use the conversation for live clarification and link a waiting human step to its Human
      Inbox item when the operator can respond later. Resume the same step after the answer.
- [ ] Show source, revision or repository commit and access status. Allow attaching or pasting
      material. Distinguish unavailable sources from denied ones. Let approved repository
      research continue while a document awaits additional access. A required operation waits
      for the matching Approval Inbox decision. An optional omission stays visible in the PRD.
- [ ] A selected planner may coordinate research inside its scope and remaining budget. A
      separate child workflow must independently meet admission rules. Show queued, working,
      waiting, failed, cancelled and completed states with progress, Open run and Cancel.
      Preserve conversation and edits on cancellation. Return findings, citations, paths and
      unresolved questions to the originating thread. Research alone never submits delivery.

## From PRD to review

- [ ] Keep the agreed Markdown brief separate from the conversation and source artifacts.
      Show the latest proposed values and changes alongside operator edits. A project folder
      can group several unrelated repositories. Resolve the actual delivery repository and
      pin its commit before requesting a run. Ask when ambiguous. Never substitute a branch
      label, a configuration folder or an unrelated repository for the requested target.
- [ ] For the existing PRD pipeline follow the [canonical validator](../../oc_workflow/canonical.py)
      and [dashboard adapter](../../oc_workflow/dashboard_adapter.py). Require exactly
      `instance_name`, `repo_id`, `base_commit_sha` (40 lowercase hexadecimal characters),
      `task_title` (nonblank, single line, at most 200 UTF-8 bytes) and `task_brief_md`
      (nonblank, at most 8,192 UTF-8 bytes). Optional wizard fields may still be missing at
      Send. Resolve them before delivery. Count the submitted brief alone and explain overflow.
      Never silently truncate a PRD. Other workflow limits come from their own contracts.
- [ ] When the selected planner finishes, return its PRD and prepare the exact delivery request.
      Honor the operator’s start or queue choice. If the intent is undecided, offer request
      start, queue or keep editing. A prior choice permits the final planning step to submit
      the proposal automatically. There is no mandatory second plan sign-off. A queued request,
      research completion or planner reply cannot authorize execution.
- [ ] For a pending approval ID, open that exact protected Approval Inbox pane in place. Show
      the submitted PRD, target, input values, revision, plan digest, effects, limits, costs,
      grants and lease changes. Close restores draft and focus. Without an ID show the real
      queue position or blocker. Disable approval while prerequisites remain unmet.
- [ ] **Request changes** accepts feedback in the review pane. Retire the old proposal before
      resubmission, route the feedback to the same planning conversation and show what changed.
      Reconcile supported requests into the actual PRD against its original base, preserving
      unrelated manual edits. Keep the free-text feedback in conversation; appending it alone
      does not revise the PRD. Retire stale proposals in every window and require fresh review.
      Unsupported requests remain outstanding for manual reconciliation or clarification
      before resubmission; never silently mark them applied.
      Preserve the manual edit path without requiring a planner. Recheck the current revision
      and show the actual outcome if another window already decided it. **Reject** ends that
      proposal. Only explicit approval of the current bound request permits delivery. Keep
      feedback separate from the existing code-review gate and from configuration approval.

## Review a delivery pull request

This is the resulting code-review step, presented through the
[N3 review view](prd_n3.md#4-workflow-views-and-change-review) and separate from planning-proposal
feedback above. These are target interaction requirements; they do not grant review, repository
or merge authority.

- [ ] Show repository and PR identity, the exact current head, checks, distinct human reviewers
      and the attributed QA recommendation with its evidence. Keep a recommendation separate
      from a submitted review or a permission grant. Unavailable or stale evidence stays visible.
- [ ] Put file and line comments beside the changed file, retaining their file, line and head
      context. Choose **Comment** by default, with **Request changes** and **Approve** as separate
      review choices and one contextual **Submit review** action. Show which choice, comments
      and exact head will be submitted, then the actual head-bound outcome. Review selection
      alone submits nothing and confers no merge rights.
- [ ] Check reviewer eligibility at submission and again when counting approvals. An **Approve**
      counts only from an eligible reviewer independent of the PR author, and only for the
      verified current head. The author's comments and replies stay visible and attributed, but
      the author's own review never satisfies a required review.
- [ ] Verify the exact head and its required current evidence before submission. A changed head
      invalidates prior current-head evidence and decisions and returns the view to **Verify**.
      Preserve authored feedback with its old-head context for reconciliation; never silently
      retarget a line comment or represent an old review as approval of new bytes. Keep head
      change simulation under design Scenarios, separate from real repository state.
- [ ] Put the relevant **Human Inbox** link beside missing human review or escalation authority.
      Keep the exact head, request, evidence and originating thread connected. Replies belong
      in conversation; the access request belongs beside the permission it needs. Only
      **Approval Inbox** can authorize new access. A human reply, QA recommendation or PR review
      is not a merge grant. Merge rights require their own applicable approval and current-head
      verification before the merge path can proceed.
- [ ] Present repository permissions as aligned **Permission / Current access / Action** rows.
      Show actual effective scope and state, distinguish missing, denied, required and optional
      access, and link a pending request to its exact protected review. Keep scopes and grants
      separate rather than presenting several competing blanket grant buttons.

| Permission | Current access | Action |
| --- | --- | --- |
| Repository read | Effective repository/source scope and access state | Open available evidence or request the missing read access. |
| Push | Effective repository/ref scope and access state | Request push access for the intended target when needed. |
| Force push | Its own effective scope and access state | Request separately when needed; ordinary push does not imply it. |
| Branch deletion | Its own effective branch scope and access state | Request separately for the identified branch when needed. |
| PR review | Effective review scope, reviewer eligibility and access state | Open the exact protected request for missing review access; review access never implies merge. |
| Merge | Applicable merge grant and its target/head constraints | Open the exact pending approval or request the missing merge authority; review approval alone is insufficient. |

## Acceptance checks

- [ ] Test project override and Root fallback, an unavailable planner, no Git, detached HEAD,
      two possible repositories, a duplicate name, a changed branch and Back with and without
      manual edits. Verify blank optional fields work at Send and incomplete delivery is blocked.
- [ ] Exercise a matching scoped permission, missing access, exhausted budget, cancellation,
      one delayed answer, revision after feedback and a stale review in another window. Check
      that a denied or outdated request cannot run. Reopen the same planning draft and verify
      its sources and recipient. Check exact byte boundaries with multibyte text.
- [ ] Demonstrate a complete synthetic wizard → conversation → PRD → Request changes →
      revised approval → delivery path in the next design pass. Track production support
      separately from the prototype and preserve the existing rollout gates.
- [ ] Demonstrate file/line comments and each review choice, with Comment initially selected;
      submit one exact-head review, then change the head and return to Verify. Show missing
      merge authority, its Human Inbox context and separate protected permission request.
      Verify that conversation replies and PR approval cannot enable merge by themselves.
      Show that the PR author's own Approve cannot satisfy review, that an eligible independent
      review counts only for the verified head, and that PR review allowed with merge denied
      cannot merge.
