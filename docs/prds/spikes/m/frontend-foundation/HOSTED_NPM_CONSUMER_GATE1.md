# Hosted npm review consumer and receipt: Gate 1 draft

## Scope and status

This is a pseudocode design for the **Wave 0 review-consumer side only** of the Step 2A confined
lock review and hosted npm prerequisite. It does not design or assume the Egress acquisition
producer, relay deployment, runner, approval mechanism, or cache handover implementation.
Here `dashboard-base` is the reviewed Step 2A PR and merged source tree, not a claimed existing
binary/container release. `artifact_targets` means only the closed, retained receipt, attestation
and any separately authorized image records derived from that exact tree; the manifest, storage
location and signer remain unresolved. No artifact is published by this draft.

It is a focused companion to the [Wave 0 walkthrough](WALKTHROUGH.md) and the
[Step 2A prerequisites](../../../prd_m.md#wave-0-egress-relay). This copy was composed against
actual protected main `adcc0c13ab18d797898e52fe2d4d7c8784ec76f9` (tree
`74165dc491a965bddec931ce6f5a88b67741afe9`). Those identifiers are documentation-composition
inputs, not review, implementation, or operational qualification claims. Before implementation,
refresh the design against the then-current protected main; resolve every choice below; and obtain
the security and general reviews required by the
[implementation review gates](../../../README.md#implementation-review-gates).

### Release-boundary feasibility and open decision

A read-only feasibility spike found no documented GitHub API that implements the strict release
transaction required below. GraphQL
[`updateRefs`](https://docs.github.com/en/graphql/reference/git#updaterefs) atomically compares and
updates refs through `beforeOid`, but its documented transaction covers ref updates, not a PR's
review, ruleset, accepted-check identity and freshest-attempt snapshot or an external signed
wrapper. GitHub's
[merge queue](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue)
authoritatively runs required checks after combining an entry with the latest target branch and
entries ahead of it, so its base and merge-group commit are intentionally dynamic rather than the
fixed `B`/`T` in this draft. The REST
[rule-suite endpoints](https://docs.github.com/en/rest/repos/rule-suites?apiVersion=2022-11-28)
provide post-update evaluation records; the documented endpoints do not make that read part of the
ref transaction or roll back a ref after a failed post-update decision.

This finding does **not** silently weaken invariant 10. It makes the release model an open Gate 1
decision and keeps Step 2A blocked. Estimates below include focused design, implementation,
security/general review fixes and hosted positive/negative qualification, but not unrelated npm
consumer work.

| Option | Pros | Cons | Estimate |
|---|---|---|---|
| **A. Organization-owned merge queue, exact merge-group qualification, then signed post-merge outcome and artifact gate (conditional)** | GitHub remains authoritative for reviews, rulesets and required checks; the queue tests a candidate on the latest target state; a signed outcome can bind the merge-group SHA, actual merged commit/tree, rule-suite result and receipt before any dashboard artifact publication | GitHub merge queues are unavailable for this user-owned repository. This requires a separately approved transfer to an organization, re-binding remotes, rulesets, Actions policies, environments and SonarCloud, plus `merge_group` support in the protected gate. Repository-local `merge_group` workflows run from the candidate merge-group commit and are PR-editable; any relay/signing credential or authoritative check must instead live in an organization-pinned required workflow or an external protected-base orchestrator. Fixed `B`/`T` and pre-merge atomicity change; a bad post-merge outcome blocks artifacts but cannot undo a merge | **15–25 working days after transfer approval**, plus migration/rebinding time to be scoped |
| **B. Custom GitHub App using `updateRefs` CAS plus independently captured policy/check snapshot and signed pre/post outcome** | Can atomically bind `main`'s before/after OIDs and tailor receipt/idempotence behavior; preserves a fixed-base ref CAS | Documented APIs still do not atomically couple the PR/review/ruleset/check snapshot to the ref CAS; would need a separately approved authority/serialization model and bypass controls; substantially more credentials, code and recovery surface | **15–25 working days**, with residual feasibility risk |
| **C. Preserve the strict invariant and defer release until a qualifying platform transaction exists** | No security-model relaxation; least implementation risk now | Step 2A cannot release; availability date is external and unbounded; requires periodic platform re-evaluation | **1–2 days** to formalize the hold and recheck procedure, plus an unbounded wait |

**Recommendation:** preserve Option C as the current fail-closed disposition. If the operator accepts
an organization transfer, Option A is the preferred candidate for a separately reviewed amendment;
it is unavailable on the current user-owned repository. Such an amendment must replace invariant 1
as well as invariants 10–12, the release phases, recovery table and probes. It must prove that no
candidate-editable `merge_group` YAML can receive relay/signing credentials or issue an
authoritative release check, and that an organization-pinned required workflow or external
protected-base orchestrator holds that authority. The candidate merge-group commit and its
dynamic base cannot be represented as the fixed `B`/`T` in this draft. Option B remains a separate
high-risk design choice. No option is selected or authorized here.

The release sequence is: select a model, obtain security/general review of its Gate 1 amendment,
implement the reviewed model, then run hosted positive and negative qualification before considering
Step 2A release. Negative probes must cover at least base/merge-group movement, stale or foreign
checks, queue regrouping, missing/failed post-merge outcome, artifact-publication refusal and crash
recovery. This document claims no current production release mechanism.

Wave 0 owns:

- reading an exact PR head and protected base as Git objects;
- consuming relay-provided registry, key, signature and OSV data through a closed interface;
- the protected-base online lock review and confined npm operations;
- judging the results and retaining one final operational receipt.

Egress owns acquisition and verified handover. This design neither chooses its transport nor
claims that a handover is trustworthy merely because Egress produced it. Wave 0 must validate
the handover against its own request, the committed graph and the operation that consumes it.

## Trust boundaries and invariants

1. **Protected code, untrusted PR data.** Under the current strict design, orchestration and all consumers come from the captured
   protected base `B`. No executable, workflow, action, npm configuration outside the four
   committed inputs, package script, or helper from PR head `H` is run. Git replacement objects,
   repository/global attributes, hooks, filters, submodules and user/system configuration are
   disabled. PR objects are read as data only. A repository-local `merge_group` workflow would
   instead execute candidate-editable YAML on the merge-group ref; it cannot inherit this invariant
   or receive relay/signing credentials. Option A requires a separately reviewed protected-base
   orchestrator or organization-pinned required workflow before it can replace this rule.
2. **One exact candidate tree.** Capture an open PR targeting `main`, full lowercase head `H`, and
   current protected `main` `B`. Construct the reviewed merge of `B` and `H` with protected-base
   code and refuse conflicts or unrelated histories. Bind every later result to `H`, `B`, the
   resulting candidate tree `T`, and the mode, blob object ID and SHA-256 of these paths in `T`:
   `apps/dashboard/package.json`, `apps/dashboard/.npmrc`,
   `apps/dashboard/package-lock.json`, and
   `apps/dashboard/package-lock.review.json`. Missing, non-regular, non-`100644`, duplicate or
   path-confused inputs are red.
3. **The base policy is authority; the candidate policy is untrusted input.** Read
   `tools/dashboard/review-policy.json` independently from `B` as `P_base` and from `T` as
   `P_candidate`. Record each path, mode, blob object ID and SHA-256. The protected-base
   `lock_review.py` and `P_base` decide what is allowed. `P_candidate` is parsed as untrusted data,
   checked against the stamp, and must be no more permissive than `P_base` (`P_candidate <= P_base`)
   unconditionally, including key and exception changes. Runtime authority is the narrowing
   intersection of both policies, with `P_base` alone setting the outer ceiling. Current
   `lock_review.py` treats some candidate widenings as notices outside its `is_t` path; this
   consumer requires a protected-base implementation change that makes such widening terminal
   in every hosted path before qualification.
   There is no approval, stamp, receipt or reviewer exception to that ordering inside this
   consumer. A widening must first land through a separate reviewed protected-main policy change;
   the hosted proof then captures that new main as `B` and starts again. The stamp's policy digest
   must match the exact candidate-policy blob it reviewed, and the online review request, result and
   immutable transcript bind both exact policy blobs while protected-base live rules govern.
4. **Stamp and tool identity are part of the proof.** Validate the review stamp with the exact
   protected-base reviewer and both policy roles above. Record reviewer mode, blob object ID and
   SHA-256, pinned Node/npm versions, and every stamp binding, including lock, candidate policy,
   reviewer, `before`, exclusions and tool versions. The candidate stamp cannot select Node/npm or
   relax the policy: those versions and reviewer identity come independently from `B`; stamp
   `policy_sha256`, `reviewer_sha256`, `node` and `npm` must equal the bound candidate policy,
   protected reviewer and protected toolchain values exactly. The current `lock_review.py` checks
   syntax but does not enforce all of those equalities, so this is a required implementation change.
   A stamp is evidence about the exact lock; it
   is not network or install authority.
5. **Relay data remains data.** The relay grants no code-execution authority. Each response must
   match a closed request kind, registry/OSV origin, package/version or advisory key, response
   limit, and content digest. Redirects, extra records, missing records, ambiguous duplicates and
   unsolicited destinations are refused. The consumer independently verifies integrity,
   signatures, key validity, graph membership and completeness. Each online phase has a separate
   closed request plus an immutable pre-acquired Egress handover and a separately sealed
   post-consumption transcript identity. Current `oc_egress` is a TLS splice and cannot see HTTP
   paths or tarball SRIs inside TLS. A reviewed local replay of pre-verified immutable bytes can
   serve confined npm with no live upstream egress; the post-consumption transcript must prove
   exactly which validated bytes were served. A live splice alone is insufficient. Another phase's
   successful handover or a mutable shared cache is not evidence. Relay transport success alone is not a
   review result.
6. **Confinement is positive evidence.** Every networked operation uses only the qualified relay
   route and otherwise has no network. The offline operation has no relay socket or network path.
   Empty isolated homes, closed environment/configuration, read-only input mounts, fresh output
   directories, pinned images/toolchain, resource bounds and cleanup are asserted and recorded.
   Missing confinement evidence is failure, not “unknown but green.”
7. **Package scripts never run.** Both environment and npm command line force scripts off.
   Lifecycle scripts, hooks, `node-gyp`, workspace discovery outside the staged project and npm
   configuration capable of reenabling scripts are refused. No installed package executable is
   invoked before the inventory-bound signature audit passes. The audit and inventory are run by
   protected-base tooling, not package code.
8. **The unsafe ordinary workflow is a release blocker.** Before publishing or releasing
   `dashboard-base`, the PR-editable ordinary `.github/workflows/dashboard.yml` in `T` must have its
   current direct-network `lock_review.py --online` steps (including the candidate reviewer edit
   path) and default-network npm re-resolution, install, audit and tree-check steps replaced by the
   qualified protected confined path or disabled. The static proof binds the exact protected
   `.github/workflows/dashboard-trusted.yml` path/mode/blob/SHA-256 from `B` and a passing
   `workflow-pin` result for `H`/`B`/`T`; a same-named check or candidate workflow is insufficient.
9. **Static and operational proof are distinct.** The trusted static judge proves object selection,
   file policy and offline review for `H`/`B`. It cannot prove a hosted re-resolution, install,
   confinement, inventory, signature audit or offline tree check occurred. Release requires both
   the static result and the operational receipt below for the same `H`/`B`/`T` and input blobs.
10. **Release is an atomic base-coupled transition (strict invariant, currently unsupported).** A read of `main == B` followed by a merge or
    publication is insufficient. The actual Step 2A merge operation must atomically compare the
    exact protected repository's `main` with `B`, the open PR head with `H`, and the candidate merge
    tree with `T`, then update `main` and emit an authenticated final release wrapper as one release
    transaction or fail with neither wrapper publication nor ref change. The wrapper binds the
    frozen candidate-receipt digest to the actual merged commit, tree and parents and the release-
    time authorization snapshot; it is not byte-identical to the pre-release candidate. The result
    must have the reviewed parents and tree `T`. `gh pr merge --match-head-commit` binds the head
    only and is explicitly insufficient because it does not bind the base. No current production
    primitive is claimed.
    The feasibility finding above found no documented GitHub mechanism for this transaction.
    Step 2A remains blocked unless such a primitive is designed, Gate 1 reviewed, implemented,
    qualified and explicitly handed off, or the operator selects a reviewed replacement model.
11. **Platform authorization remains authoritative.** The same atomic release boundary must either
    enforce or call the protected platform's authoritative enforcement for required reviews and
    ruleset checks. It binds accepted GitHub App/workflow identities; discovers every same-head
    same-name run and attempt; applies the reviewed timing rules to select the freshest resolved
    attempt; rejects pending, cancelled, stale, duplicate, foreign-app or unresolved evidence; and
    binds the selected check IDs to `H`/`B`/`T`. A receipt or consumer-side green result cannot
    waive platform review, ruleset, identity or freshness requirements. If the platform cannot
    expose and enforce that state inside the compare-and-swap boundary, release is unavailable.
12. **Post-merge artifact publication is durable and idempotent.** The atomic release transaction
    creates an authenticated `ready` publication record keyed only by the pre-wrapper values
    `(transaction_id, candidate_receipt_digest)`. The canonical wrapper binds that key; after wrapper
    serialization, its digest is stored as a record value, never as a component of its own key or
    bytes. The record binds the actual merged commit/tree/parents, candidate-receipt and stored
    wrapper digests, and the closed artifact target set. Publication advances it durably per target
    until `published`. After a crash, the exact same bound request may resume or return the stored
    already-published result; a changed field, changed target, reused key for another release, or
    distinct second publication is rejected. Because the merge has already happened, this recovery
    verifies the authenticated wrapper, actual merge result and durable publication record; it does
    not require the PR to remain open or protected `main` still to equal old base `B`.

## Normal flow

```text
procedure qualify_hosted_npm(pr_number):
    # Phase A: capture and stage data with protected-base code.
    pr = api_read_open_pr(pr_number)
    require(pr.repository == EXPECTED_PROTECTED_REPOSITORY)
    require(pr.base_ref == "main")
    H = require_full_commit(pr.head_sha)
    B = require_full_commit(read_protected_main())
    disable_git_config_hooks_filters_replacements_attributes_and_submodules()
    require(fetch_exact_objects(H, B, no_tags=true, no_recurse_submodules=true,
                                transfer_fsck_objects=true, fetch_fsck_objects=true) is complete)
    require(fetched_object_ids_and_types_match_exact_requests(H, B))
    T = protected_merge_tree(B, H)
    require(T is conflict_free)
    require(reviewed_commit_ancestry_relation(B, H))

    inputs = extract_regular_100644_blobs(T, [
        "apps/dashboard/package.json",
        "apps/dashboard/.npmrc",
        "apps/dashboard/package-lock.json",
        "apps/dashboard/package-lock.review.json",
    ])
    binding = bind(H, B, T, path_mode_blob_oid_and_sha256(inputs))
    require(api_read_open_pr(pr_number).head_sha == H)
    require(read_protected_main() == B)

    # Phase B: static object, workflow and stamp judgment.
    P_base = exact_blob(B, "tools/dashboard/review-policy.json")
    P_candidate = exact_blob(T, "tools/dashboard/review-policy.json")
    reviewer = exact_blob(B, "tools/dashboard/lock_review.py")
    pinned_toolchain = read_protected_toolchain_pins(
        exact_blob(B, "tools/dashboard/toolchain.py"),
        exact_blob(B, "tools/dashboard/mise.toml"),
        exact_blob(B, "tools/dashboard/mise.lock"))
    protected_workflow = exact_blob(B, ".github/workflows/dashboard-trusted.yml")
    ordinary_workflow = exact_blob(T, ".github/workflows/dashboard.yml")
    require(all_are_regular_100644_and_bound_by_mode_oid_sha256(
        P_base, P_candidate, reviewer, protected_workflow, ordinary_workflow,
        pinned_toolchain.source_blobs))
    require(ordinary_direct_network_lock_review_and_default_network_npm_steps_replaced_or_disabled(
        ordinary_workflow))
    workflow_pin = run_protected_base_workflow_pin(B, H, T, protected_workflow)
    # Local R is a pre-commit operator check, sealed before H/B/T exist. It is not a hosted gate.
    # Phase D and G independently prove re-resolution and the installed tree on this exact pair.
    static = run_protected_base_offline_judges(B, T, inputs, P_base, P_candidate)
    stamp = validate_stamp_with_base_authority_and_candidate_policy(
        reviewer, P_base, P_candidate, inputs)
    require(workflow_pin.pass and static.pass and stamp.pass)
    require(policy_is_no_more_permissive_unconditionally(P_candidate, P_base))
    require(runtime_policy == narrowing_intersection(P_base, P_candidate))
    require(inputs.npmrc == exact_protected_NPMRC_CONTENT(B))
    require(stamp.lock_sha256 == sha256(inputs.package_lock))
    require(stamp.policy_sha256 == sha256(P_candidate))
    require(stamp.reviewer_sha256 == sha256(reviewer))
    require(stamp.node == pinned_toolchain.node and stamp.npm == pinned_toolchain.npm)
    require(stamp.before_and_exclusions_match_reviewed_inputs_and_policy)
    run_job_check_identity = capture_exact_protected_run_job_check_identity(
        protected_workflow, H, B, T)

    # Phase C: online review through the qualified relay handover.
    review_request = derive_closed_review_request(binding, inputs, stamp, P_base, P_candidate)
    review_session = receive_preacquired_immutable_egress_handover(review_request)
    # Handover is untrusted until every response is parsed, bounded and independently checked.
    online = protected_online_review(B, inputs, stamp, P_base, P_candidate,
                                     validated_relay_data(review_session, review_request))
    require(online.pass and online covers the exact review delta)
    require(sealed_consumption_transcript_exact_complete(review_session, review_request))
    require(review_session binds exact P_base and P_candidate blobs and digests)

    # Phase D: confined re-resolution. This creates no install and runs no package scripts.
    require(validated_stamp_config_tokens(stamp.before, stamp.exclude_values,
                                          forbid_newline_cr_equals_and_config_key_injection=true))
    resolve_request = derive_closed_reresolution_request(binding, inputs, stamp)
    resolve_session = receive_preacquired_immutable_egress_handover(resolve_request)
    rbox = fresh_confined_box(binding, network="qualified-relay-only",
                              relay_session=resolve_session,
                              scripts="disabled", home="empty",
                              input_mounts="read-only", upstream_network="none")
    resolved_lock = rbox.npm_package_lock_only(
        npm=pinned_toolchain.npm,
        node=pinned_toolchain.node,
        package_json=inputs.package_json,
        npmrc=inputs.npmrc,
        seed_lock=inputs.package_lock,
        before=stamp.before,
        exclusions=stamp.exclude_values,
        ignore_scripts=true,
    )
    require(rbox.confinement_attestation.pass)
    require(inputs_unchanged(inputs))
    require(byte_equal(resolved_lock, inputs.package_lock))
    require(sealed_consumption_transcript_exact_complete(resolve_session, resolve_request))
    require(resolve_session.served_responses == validated_resolver_inputs_for(resolved_lock))

    # Phase E: scripts-disabled frozen install and trusted inventory.
    platform = protected_pinned_target_platform(os="linux", cpu="x64", libc="glibc")
    eligible_graph = classify_lock_v3_platform_reachability(
        inputs.package_lock, platform, require_correct_mixed_positive_negative_predicates=true,
        require_optional_only_skips_have_no_non_skipped_root_path=true)
    install_request = derive_closed_install_request_from_lock(
        binding, eligible_graph, platform, exact_eligible_tarballs_only=true)
    install_session = receive_preacquired_immutable_egress_handover(install_request)
    ibox = fresh_confined_box(binding, network="qualified-relay-only",
                              relay_session=install_session,
                              scripts="disabled", home="empty",
                              node=pinned_toolchain.node,
                              npm=pinned_toolchain.npm,
                              input_mounts="read-only", upstream_network="none")
    installed = ibox.npm_ci(exact_inputs=inputs, ignore_scripts=true)
    require(ibox.confinement_attestation.pass)
    require(inputs_unchanged(inputs))
    require(sealed_consumption_transcript_exact_complete(install_session, install_request))
    require(each_served_response_or_tarball_matches_install_request(install_session,
                                                                    install_request))
    require(each_served_tarball_matches_one_requested_resolved_url_and_sri(
        install_session, inputs.package_lock))
    require(no_missing_extra_or_duplicate_response_or_tarball_evidence(install_session,
                                                                        install_request))
    inventory = protected_inventory(installed, expected_graph=inputs.package_lock)
    mapping = classify_and_biject_installed_graph(eligible_graph, inventory, install_session)
    require(mapping.complete and mapping.exact_set_and_count)

    # Phase F: audit that exact immutable inventory before any installed package code runs.
    audit_request = derive_closed_signature_request(
        binding, inputs.package_lock, inventory, mapping,
        pinned_registry_keys=P_base.registry_keys,
        candidate_narrowing_keys=P_candidate.registry_keys)
    audit_session = receive_preacquired_immutable_egress_handover(audit_request)
    signature = protected_signature_audit(
        inputs.package_lock, inventory, mapping,
        validated_relay_data(audit_session, audit_request),
        pinned_registry_keys=P_base.registry_keys,
        candidate_narrowing_keys=P_candidate.registry_keys,
        require_publish_time_key_expiry_check=true,
    )
    require(sealed_consumption_transcript_exact_complete(audit_session, audit_request))
    require(signature.pass and signature.inventory_digest == inventory.digest)
    require(signature.rows_biject_exactly_with(mapping.installed_rows))
    require(installed_tree_digest(installed) == inventory.tree_digest)

    # Phase G: prove the installed node_modules tree check is offline. This is distinct from the
    # local pre-commit R check, which is lock-only. The protected command form is separately
    # reviewed and MUST NOT contain --package-lock-only.
    lbox = same_immutable_tree_or_verified_copy(
        installed, inventory, node=pinned_toolchain.node, npm=pinned_toolchain.npm,
        home="empty", scripts="disabled", ignore_scripts=true, workspaces=false,
        installed_mount="read-only", input_mounts="read-only", closed_environment=true)
    remove_relay_socket_and_all_network(lbox)
    ls_command = exact_separately_reviewed_protected_installed_tree_npm_ls_command()
    require("--package-lock-only" not in ls_command)
    ls = lbox.run(ls_command, inspect="node_modules", exact_inputs=inputs)
    require(lbox.confinement_attestation.pass and inputs_unchanged(inputs))
    require(ls.exit == 0 and lbox.observed_network_attempts == 0)
    require(installed_tree_digest(lbox.tree) == inventory.tree_digest)

    # Phase H: create an unpublished candidate evidence receipt first. It has no release authority
    # and cannot claim release-time authorization or result fields.
    candidate_receipt = canonical_receipt_candidate(
        schema_version, pr_number, H, B, T, inputs, reviewer, P_base, P_candidate,
        stamp, pinned_toolchain, static, workflow_pin, online,
        protected_workflow, ordinary_workflow, rbox, resolved_lock, ibox, inventory,
        mapping, signature, lbox, ls,
        exact_session_cache_transcript_request_and_response_bindings(
            review_session, resolve_session, install_session, audit_session),
        run_job_check_identity,
    )
    validate_receipt_schema_and_cross_bindings(candidate_receipt)
    keep_unpublished(candidate_receipt)

    # Phase I: prepare the final evidence, but do not treat a read-then-act sequence as release.
    final_pr = api_read_pr_from_exact_protected_repository(pr_number)
    require(final_pr.repository == EXPECTED_PROTECTED_REPOSITORY)
    require(final_pr.state == "open" and final_pr.base_ref == "main")
    require(final_pr.head_sha == H)
    require(read_exact_protected_repository_main() == B)
    authorization_expectations = protected_code_read_authoritative_platform_requirements(
        EXPECTED_PROTECTED_REPOSITORY, B, protected_workflow)
    require(authorization_expectations includes required_reviews, required_ruleset_checks,
            accepted_app_and_workflow_identities, static_trusted_check_identity,
            run_job_check_identity and same_head_same_name_attempt_freshness_rule)
    require(run_job_check_identity is an accepted exact H/B/T check)
    preflight_attempts = read_all_same_head_same_name_attempts(H)
    require(preflight_attempts satisfies authorization_expectations.freshness_rule)
    selected_check_ids = exact_selected_ids(
        authorization_expectations.static_trusted_check_identity,
        run_job_check_identity, preflight_attempts)
    # The candidate remains unpublished after this preflight read.
    keep_unpublished(candidate_receipt)

    # Phase J: the actual release is a qualified compare-and-swap boundary. The primitive checks
    # repository, main=B, open target=main, PR head=H, candidate tree=T, and the authoritative
    # platform review/ruleset/check state in the same transaction that updates main and
    # emits the authenticated final wrapper. A prior API read, branch protection observed
    # outside the transaction, or --match-head-commit is not it. On any failed comparison it
    # publishes nothing and makes no ref change.
    require(qualified_base_coupled_release_primitive_is_available())
    artifact_targets = derive_closed_dashboard_artifact_targets(T, inputs)
    release = atomic_release_compare_and_swap(
        repository=EXPECTED_PROTECTED_REPOSITORY,
        expected_main=B,
        pr_number=pr_number,
        expected_open_target="main",
        expected_head=H,
        expected_candidate_tree=T,
        required_platform_authorization={
            authorization_expectations.required_reviews,
            authorization_expectations.required_ruleset_checks,
            authorization_expectations.accepted_app_and_workflow_identities,
            authorization_expectations.same_head_same_name_attempt_freshness_rule,
            selected_check_ids,
        },
        unpublished_candidate_receipt_digest=candidate_receipt.digest,
        artifact_targets=artifact_targets,
    )
    require(release.success)
    require(release.merged.parents == reviewed_merge_parents(B, H))
    require(release.merged.tree == T)
    merged = read_exact_commit_from_repository(EXPECTED_PROTECTED_REPOSITORY,
                                                release.merged.commit)
    require(merged.tree == T and merged.parents == reviewed_merge_parents(B, H))
    require(commit_is_on_protected_main(EXPECTED_PROTECTED_REPOSITORY, merged.commit))
    require(release.platform_outcome.pass)
    require(release.enforced_platform_config == authorization_expectations)
    require(release.accepted_identities ==
            authorization_expectations.accepted_app_and_workflow_identities)
    require(release.attempt_snapshot contains every relevant same-head same-name attempt
            and zero unresolved, newer, stale or foreign accepted attempts)
    require(release.selected_check_ids includes
            authorization_expectations.static_trusted_check_identity and
            run_job_check_identity)
    require(selected_check_ids == release.selected_check_ids or release records
            independently verified fresh replacement attempts under the same protected rule)
    final_wrapper = release.authenticated_final_wrapper
    require(validate_authenticated_final_wrapper(
        final_wrapper,
        candidate_receipt_digest=candidate_receipt.digest,
        repository=EXPECTED_PROTECTED_REPOSITORY,
        transaction_id=release.transaction_id,
        publication_state_key=(release.transaction_id, candidate_receipt.digest),
        expected_base=B,
        expected_head=H,
        expected_candidate_tree=T,
        merged_commit=release.merged.commit,
        merged_tree=T,
        merged_parents=reviewed_merge_parents(B, H),
        authoritative_ruleset_and_review_config=authorization_expectations,
        authoritative_ruleset_and_review_outcome=independently_verified_platform_outcome(
            EXPECTED_PROTECTED_REPOSITORY, merged.commit, release.platform_outcome),
        accepted_app_and_workflow_identities=
            authorization_expectations.accepted_app_and_workflow_identities,
        complete_same_head_same_name_attempt_snapshot=independently_verified_attempt_snapshot(
            H, release.attempt_snapshot, authorization_expectations.freshness_rule),
        selected_check_ids=independently_verified_selected_check_ids(
            release.selected_check_ids, authorization_expectations,
            run_job_check_identity),
        artifact_targets=artifact_targets,
    ))
    require(final_wrapper.transaction_id_is_unique_and_committed_once_by_release)
    require(release.publication_state.key ==
            (final_wrapper.transaction_id, candidate_receipt.digest))
    require(release.publication_state.stored_final_wrapper_digest == final_wrapper.digest)

    # The atomic release created durable READY publication state. Dashboard-base artifacts are
    # still unpublished. Publishing or crash recovery names the exact merged commit, tree,
    # candidate and final-wrapper digests and closed targets, never "latest main". An exact retry
    # resumes or returns ALREADY_PUBLISHED; any differing input or second publication is rejected.
    publication = publish_or_resume_dashboard_base_artifacts(
        state_key=(final_wrapper.transaction_id, candidate_receipt.digest),
        commit=release.merged.commit, tree=T,
        candidate_receipt_digest=candidate_receipt.digest,
        final_wrapper_digest=final_wrapper.digest,
        artifact_targets=artifact_targets)
    require(publication.status in {PUBLISHED, ALREADY_PUBLISHED})
    require(publication bindings exactly equal state key, commit, tree, candidate digest,
            stored wrapper digest and artifact targets)
    return PASS(release.merged.commit, final_wrapper.digest, publication.result_digest)
```

The normative graph mapping first classifies the complete lockfileVersion 3 graph for the pinned
Linux/x64/glibc target, before requesting tarballs. It partitions every reachable registry package
lock entry into exactly one `installed` or `skipped_optional_platform` row. The project root is bound
as an input, not treated as an installed dependency. A skip is permitted only when the entry is
optional and either its complete `os`/`cpu`/`libc` predicates prove it inapplicable or every path
from the root to that optional-only transitive subtree crosses such a skipped ancestor. There must
be zero non-skipped path to a skipped entry. Mixed positive and negated predicate arrays require
correct full evaluation; current `gate.py:platform_skipped` is insufficient for such arrays and
cannot be reused verbatim. Every skip records the lock key, ancestor path if applicable, and reason.
The install request contains exactly the eligible tarballs; any unexpected metadata request from
`npm ci` fails and requires a separately reviewed closed request amendment. Every installed row has a one-to-one
binding among inventory path/content, lock package key, name, version, `resolved` URL and SRI,
one exact served-tarball evidence row, and one verified registry signature/key evidence row.
Logical reuse of identical tarball or signature bytes still produces separately bound rows for
each installed lock entry. The exact installed and skipped sets and counts must exhaust the
eligible lock graph. Extra, duplicate, unaudited, unclassified or missing entries are red. The
inventory format and audit implementation remain unresolved; this bijection is the required
outcome.

The pre-release candidate receipt records a pass/fail status for each operation; exact start/end
times; protected
workflow, workflow-pin, run, attempt, job and check identities; the `H`/`B`/`T` binding; all four
input blob bindings; both policy roles; protected reviewer identity; Node/npm and confinement
identities; stamp fields; every phase's immutable relay request/session/cache/transcript identity
and validated response/tarball set (not secrets or raw unsafe payloads); lock-to-inventory-to-
tarball-to-signature rows and skip rows; re-resolved lock digest; inventory and immutable-tree
digests; signature-audit coverage; and installed-tree offline `npm ls` command, exit status and
network-attempt count. A candidate receipt with a missing field, duplicate operation, inconsistent
digest, unknown status, truncated evidence or an unverified authenticity chain is red.

The authenticated final wrapper is a separate object emitted only by the atomic primitive. It binds
the exact candidate-receipt digest; protected repository; unique transaction ID; actual merged
commit, tree and ordered parents; authoritative required-review and ruleset configuration and
outcome evaluated at the transition; accepted GitHub App and workflow identities; the complete
same-head same-name run/attempt snapshot used for freshness; and selected check IDs. Its schema,
authenticator and anti-replay state are closed and independently verified. It also binds the closed
artifact target set and the non-self-referential durable publication key
`(transaction_id, candidate_receipt_digest)` created by the release transaction. The wrapper does
not contain its own digest. After its canonical serialization, the record stores the resulting
wrapper digest as a value. Missing, extra, inconsistent or unauthenticated fields fail. An identical request may
resume the one recorded publication or return its already-published result; the same transaction ID
or wrapper cannot authorize a distinct second publication, another repository/head/base/tree,
different candidate digest or changed artifact target. The exact serialization, signer/attestor,
durable store and publication-state mechanism remain unresolved choices below; this draft requires
these bindings and behavior, not a specific implementation.

The durable publication record is keyed by `(transaction_id, candidate_receipt_digest)` and starts
as `ready` in the same transaction that updates `main` and emits the wrapper. The transaction first
constructs and authenticates canonical wrapper bytes containing that key, computes the wrapper
digest, then stores the digest as a value in the keyed record. It repeats the exact merged
commit/tree/parents, candidate and stored wrapper digests and canonical target manifest. A publisher
may transition only that record through per-target progress to `published`. Each target write is
content-verified before its completion is recorded. If a crash occurs after an external target write
but before its durable completion write, recovery verifies that the target already holds the exact
expected object and records completion; it never creates a second artifact. `published` returns the
stored result for an identical request. Any mismatch or attempted second target set is terminal.
Post-merge recovery authenticates this chain and the actual merge commit; it deliberately does not
reapply pre-merge requirements that are no longer true, such as an open PR or `main == B`.

The release consumer does not trust publication alone. Before release it verifies the candidate
receipt authenticator and canonical bytes, protected workflow blob, workflow-pin, ordinary-workflow
replacement invariant and all static/operational bindings, then invokes only the qualified atomic
transition above. Afterward it independently verifies the final wrapper authenticator, candidate
digest, actual merge result, transaction identity and complete release-time platform snapshot. The
primitive repeats repository/open/target/`H`/`B`/`T` checks and authoritative required-review,
ruleset, accepted-identity and freshest-attempt checks inside the merge operation; the consumer does
not convert a successful preflight read into authority. If an in-merge comparison fails, no merge
and no dashboard-base artifact publication occurs; Wave 0 repeats the entire hosted proof on the
new exact pair. If independent final-wrapper verification fails after the merge, no artifact
publishes and recovery uses only the authenticated actual-commit record under the post-merge rule
below. After success, the artifact publisher accepts only the returned exact commit with tree `T`,
bound candidate digest, authenticated final wrapper and matching durable publication state, not a
moving branch name.

## Failure and recovery

Candidate qualification and ref-state rows above the first post-merge row apply only before the
atomic release. A successful merge closes the PR and advances `main` by design; neither event
invalidates the committed transaction or sends post-merge recovery back to the old `H`/`B` pair.
After release, use only the authenticated actual-commit, final-wrapper and durable-publication
chain for recovery.

| Failure | Fail-closed behavior | Recovery |
|---|---|---|
| Before atomic release, `H` changes, PR closes/retargets, or protected `main` differs from `B` | Stop; discard the unpublished hosted qualification and receipt candidate; make no ref change | Capture the new exact head/base and repeat every phase, including online review and install |
| Candidate merge conflicts, object fetch is incomplete, or an input is absent/wrong type/mode | Stop before review or npm | Correct the PR and start a fresh run; never borrow a blob from another revision |
| Ordinary workflow retains any direct-network `lock_review.py --online` path (including the candidate-reviewer edit case) or active default-network npm resolve/install/audit/tree-check path, protected workflow blob is wrong, or workflow-pin is not bound and passing | Block publication and release regardless of other green checks | Replace/disable the unsafe paths in a separately reviewed change and rerun the exact static and operational proof |
| `P_base`, `P_candidate`, reviewer, toolchain, stamp or four-input binding differs; candidate policy widens authority | Stop before relay access or install | Regenerate/review the committed inputs or policy through the normal lane, publish a new head, and rerun; candidate policy never overrides base authority |
| Relay handover/session/cache/transcript is missing, mutable, malformed, too large, extra, stale, ambiguous, incomplete or mismatched to that phase's closed request | Treat the phase as failed; execute no package code | Egress repairs or repeats acquisition; Wave 0 revalidates a fresh immutable handover without weakening checks |
| Online review, cooldown, OSV, licence, registry, integrity, key or signature rule fails | Stop before re-resolution/install | Change the dependency graph or wait for policy/cooldown resolution; no runtime override |
| Re-resolution is not byte-identical | Stop before install | Diagnose resolver/tool/config drift, update reviewed inputs if warranted, create a new head and repeat |
| Any evidence suggests scripts were enabled or confinement was absent | Stop and invalidate the full run, even if npm exited zero | Repair the protected consumer/runner design, return material changes to Gate 1, use a fresh environment |
| Install mutates inputs; eligible tarball request is incomplete or asks for unreviewed metadata; inventory/lock/tarball/signature rows are not a closed bijection; optional-subtree or mixed-predicate skip semantics fail; pinned-key/publish-time audit fails; or tree changes later | Execute no installed package code; invalidate install and later results | Correct the graph or protected parser/audit design, then fresh frozen install, inventory, complete mapping, pinned-key audit and offline tree check |
| Hosted `npm ls` uses `--package-lock-only`, does not inspect `node_modules`, has network access/attempts, exits non-zero, or sees a different tree | Fail the operational proof | Repair and separately review the protected installed-tree command or graph, then repeat install through receipt generation |
| Before atomic release, a candidate receipt is presented as release authority or its evidence is incomplete | Candidate has no release authority; make no ref change and publish no dashboard-base artifact | Discard the unpublished candidate; repeat the full hosted proof and final preflight on the current exact `H`/`B` pair before another release attempt |
| No qualified base-coupled release primitive exists | Step 2A remains blocked; a final reread or `--match-head-commit` is not a fallback | Design the primitive, return it to Gate 1, implement and qualify it before retrying release |
| A required review or ruleset check is absent, pending or failed; a same-name run/attempt is newer or unresolved; an accepted app/workflow identity does not match; or the platform cannot enforce that state atomically | The release primitive publishes no final wrapper or artifact and makes no ref change | Resolve the authoritative platform state, then repeat the complete exact-head/base qualification; never substitute candidate-receipt claims or a consumer-side green result |
| Protected `main` advances after final preflight but before the atomic release operation, or PR `H`/tree `T` changes | The compare-and-swap fails with no final wrapper, dashboard-base artifact or ref publication | Discard the unpublished candidate and completely requalify the new exact head/base/tree |
| After atomic release, the final wrapper has the wrong candidate digest, repository, transaction ID, commit/tree/parents, platform configuration/outcome, accepted identities, attempt snapshot or selected check IDs | Publish no dashboard-base artifacts and treat release as failed security evidence; the merge has already happened | Stop for investigation and recover only from an authenticated post-merge record that binds the actual commit; never repeat finalization against `B` or describe this as an unmerged candidate |
| Crash or runner loss after merge and before/during artifact publication | Preserve the authenticated wrapper and durable per-target state; create no different artifact or second publication | Resume with the exact commit/tree/candidate digest/wrapper digest/target manifest, verify any externally written target, finish missing durable completion writes, or return the stored already-published result; do not require an open PR or `main == B` |
| Publication retry changes either state-key component, commit, tree, candidate digest, stored wrapper digest or target manifest; or requests a distinct second publication | Reject without changing durable state or artifacts; the original transaction gains no broader authority | Use the exact recorded request for recovery, or investigate and qualify a genuinely new release rather than reusing the wrapper |
| Before atomic release, the consumer cannot repeat repository/open/target/head/base/workflow-pin/ordinary-workflow checks | No release; an earlier valid candidate receipt cannot clear current mutable state | Restore complete evidence or repeat the hosted proof on the current exact pair |
| After atomic release, recovery cannot authenticate the wrapper, actual merge commit or matching durable publication record | Do not publish or alter targets; do not fall back to pre-release reads | Restore the durable authenticated chain or stop for investigation; the already-completed merge is not repeated |

Recovery never resumes after the failed phase with reused mutable state. Relay data may be reused
only if the final handover contract proves it immutable, complete, request-bound and still valid;
until that choice is reviewed, reacquire it. Installed trees are never reused across a failed or
cancelled attempt.

## Verification plan

### Offline and structural tests

- Object-selection tests cover moved head/base, conflicts, replacement objects, malicious Git
  config/attributes/filters, symlinks, wrong modes, missing blobs, submodules, duplicate/odd paths,
  dirty checkout independence and a path inherited from `B` rather than changed by `H`.
- Binding tests mutate each of `H`, `B`, `T`, all four blobs, `P_base`, `P_candidate`, reviewer,
  protected workflow, workflow-pin, Node/npm, stamp fields, relay request/session/cache/transcript
  identities, inventory digest and run/job/check identities one at a time; every mutation must
  invalidate the receipt. Any candidate-policy widening fails even with an approval, matching stamp
  or otherwise valid receipt; swapping either policy only in the online request, result or
  transcript also fails.
- Relay-consumer contract tests use bounded fixtures for redirects/off-origin URLs, duplicate and
  unsolicited records, missing versions/keys/signatures/OSV responses, invalid integrity, expired
  keys, decompression/JSON limits, wrong request bindings and reordered data. They do not exercise
  or stand in for the Egress producer.
- Workflow/source tests prove orchestration and helpers come from `B`, the protected workflow blob
  and workflow-pin are exact, PR objects are never executed, and all npm resolve/install invocations
  carry scripts-off controls. A negative fixture retaining either one ordinary-workflow direct-network
  `lock_review.py --online` step or one default-network npm step blocks publication and release even
  when every named check is green. Fetch hardening precedes object acquisition and refuses hooks,
  config, replacement, filters, tags or submodule recursion. A candidate stamp with syntactically
  valid but wrong policy/reviewer digest or Node/npm version fails; a candidate toolchain update
  cannot select the hosted runtime before a separately reviewed protected-base pin change.
- Local R tests use the lock-only tree check as an operator pre-commit control; they do not feed
  `H`, `B` or `T` into that earlier evidence and cannot substitute for hosted proof. Hosted Phase G tests require the separately reviewed
  protected command, reject `--package-lock-only`, prove `node_modules` is present and inspected,
  and prove neither a relay mount nor another network route exists. A fake lock that is coherent
  while installed `node_modules` is corrupt must pass the lock-only control and fail hosted Phase G.
- Relay tests bind each phase to a different immutable request/session/cache/transcript identity;
  swapping transcripts, serving an unrequested or modified response/tarball, omitting a requested
  item, duplicating evidence, or satisfying one phase from another phase's mutable cache fails.
- Inventory tests cover extra/missing/duplicate packages, nested packages, links, changed
  bytes/modes, package-lock disagreement, wrong name/version/resolved/SRI, missing or extra tarball
  rows, wrong signature/key rows, mutation after audit and audit of a different inventory. Platform
  fixtures cover direct platform skips, transitive optional-only skipped subtrees, mixed positive and
  negated predicates, and reject mandatory, reachable by a non-skipped path, unproved, duplicate or
  unclassified skips. Pinned `P_base`/`P_candidate` registry-key, publish-time expiry and unknown-key
  failures are explicit; an aggregate live-key `npm audit signatures` result cannot satisfy them.
  The positive fixture asserts exact installed/skipped/mapping counts.
- Candidate-receipt and final-wrapper parser tests use separate closed canonical schemas and reject
  duplicates, unknown fields/status, partial operations, inconsistent cross-digests, unsafe text,
  oversized values and noncanonical encodings. Wrapper tests mutate the candidate digest,
  repository, transaction ID, actual commit/tree/parents, platform configuration/outcome, accepted
  identities, attempt snapshot, selected check IDs and artifact target manifest one at a time; each
  fails. Publication-record tests independently change `transaction_id` and
  `candidate_receipt_digest` in the key, change the stored final-wrapper digest, attempt a key built
  from the wrapper digest, or make the wrapper claim another key; each fails before any artifact
  change. Idempotency tests prove an exact same request resumes or returns the recorded published
  result, while a changed candidate/input/target or distinct second publication fails before any
  artifact change. Publication tests prove the candidate stays unpublished as authority through
  final preflight;
  repository/main `B`, open target, `H`, `T`, candidate-digest/final-wrapper authentication and the
  main update share one fail-closed release transaction; and the release consumer cannot substitute
  a read then act sequence. Negative platform fixtures remove a required review/check, use a foreign app or
  workflow identity, add a newer pending/failed same-name attempt, make the selected attempt stale,
  or make authoritative enforcement unavailable; each produces no final wrapper, artifact or ref
  update.
- Publication-state fault injection crashes immediately before and after every durable state write,
  per-target completion write and external artifact publication write. Recovery from every point
  either completes the exact target set once or returns the exact stored published result. A crash
  after an external write but before its completion record verifies the existing exact artifact and
  records it without republishing. Tests then close the PR and advance `main`; exact recovery still
  succeeds from the authenticated merge/wrapper/publication chain, while any changed binding fails.
  Golden fixtures include one complete pass and a failure for every table row.

### Hosted qualification tests

- A positive probe on a disposable exact `H`/`B` demonstrates online review, byte-identical
  confined re-resolution, scripts-disabled frozen install, inventory-bound signature audit and
  offline `npm ls`, followed by independent candidate-receipt and final-wrapper validation.
- The strict release probes below remain the requirement only if a qualifying strict primitive is
  selected. Before implementing Option A, a reviewed amendment must specify the design and the
  hosted probes that will, after implementation, prove exact
  [`merge_group`](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#merge_group)
  identity, organization-owned repository eligibility, no candidate-editable workflow access to
  relay/signing credentials or authoritative check issuance, pinned required-workflow or external
  protected-base orchestration, `gate.py` event/template updates, regroup/reorder invalidation,
  required checks on the final group,
  merge-group-to-result tree binding, signed post-merge outcome, failed/missing outcome artifact
  refusal and crash-safe recovery. Option B must probe the policy/check-snapshot race on both sides
  of `updateRefs` and demonstrate the explicitly approved residual authority model. Option C must
  prove that every Step 2A release and artifact-publication entry point remains disabled.
- Negative probes prove: a package with a lifecycle script cannot create its sentinel; direct
  network and off-policy registry/OSV access fail; removal of the relay breaks online phases;
  adding the relay to the offline phase is detected; a base advance during the job invalidates the
  result; a base/head advance between candidate receipt creation and release publishes nothing;
  **a protected-main advance after the final preflight read but before the atomic operation causes
  no final wrapper, artifact or ref publication and requires complete requalification**; and altering
  each committed npm input after capture cannot produce a valid receipt.
- Before atomic release, cancellation, timeout and runner-loss probes produce no acceptable wrapper
  and leave no reusable installed tree. A rerun gets a new attempt identity and repeats the full
  proof. After atomic release, runner loss uses the durable exact-bound publication recovery path;
  it does not repeat the merge or require the old PR/base state.
- The final Step 2A probe verifies the qualified primitive compares protected repository/main `B`,
  open target, `H`, `T`, required reviews/ruleset checks, accepted app/workflow identities, every
  same-head same-name attempt, freshest resolved attempt and selected check IDs at the ref update
  itself, emits the authenticated final wrapper binding the candidate digest, actual merge result,
  transaction and complete platform snapshot in that transaction, and refuses without side effects
  if any authority moved or cannot be enforced. It also proves a mismatched or replayed wrapper
  cannot publish dashboard-base artifacts, while an exact post-crash resume publishes each target
  at most once or returns the stored already-published result.

Hosted probes are Gate 2 work. This draft performs none of them.

## Unresolved choices requiring review

All items below remain deliberately unresolved; implementation must not select one implicitly.

1. **Hosted runner and isolation primitive:** runner ownership, disposable boundary, rootless
   container/VM choice, kernel and SELinux/seccomp guarantees, resource limits and cleanup proof.
2. **Protected orchestration and approval:** workflow/event, permission set, ruleset enrollment,
   who may approve relay access, freshness/anti-replay semantics and cancellation behavior. Any
   `merge_group` path requires organization ownership and a protected orchestrator that never
   executes candidate-editable YAML with relay/signing authority. Workflow/event/job edits require
   a preceding tools PR that synchronizes both templates and the protected `gate.py` structural
   pins before the new event is enrolled.
3. **Relay consumer contract:** request/response schema, authentication, custody, completeness
   marker, pre-acquired immutable handover versus sealed post-consumption transcript, local replay
   of verified bytes with zero live upstream egress, per-phase session/cache/transcript identities, size limits, storage lifetime,
   cache reuse rules and how request- and response-bound handover digests are independently
   obtained. Egress must design the producer side.
4. **Candidate merge identity:** exact reviewed merge algorithm and whether the receipt retains a
   synthetic merge commit ID or only the deterministically reproduced tree `T`. Either choice must
   match the protected trusted judge.
5. **Inventory and signature mechanisms:** canonical inventory schema, content/mode/link coverage,
   lockfileVersion 3 optional-graph/platform classifier, per-package signature/key evidence format
   and the `P_base`/`P_candidate` pinned-key and publish-time expiry audit. An aggregate
   `npm audit signatures` command that trusts live unpinned keys does not meet this rule. Close the
   exact audit API without executing package code.
6. **Candidate-receipt and final-wrapper authenticity, retention and anti-replay:** separate
   canonical serializations, signer/attestor, artifact or other durable store, independent digest
   readback, access control, expiry and release-time lookup; final-wrapper transaction-ID
   generation, uniqueness, consumption and replay state; non-self-referential publication-key
   construction and post-serialization wrapper-digest storage; durable publication-record schema and
   write ordering; exact-target idempotence and verification after an ambiguous external write; and
   how consumers independently recover the exact candidate, wrapper and publication chain. Raw logs
   alone are none of these objects.
7. **Static/operational check names and protection:** whether one protected job emits both results
   or separate required checks, and how repository rules bind the accepted app/workflow identity.
   Workflow/event/job edits require a preceding tools PR that synchronizes both templates with
   `gate.py` `WORKFLOWS_ALLOWED`, `workflow-pin`, `_check_checks_job` and
   `trusted_workflow_structure` pins.
8. **Network-attempt observation:** the qualified mechanism that proves the offline phase had zero
   route and detects attempted access, rather than inferring it only from npm success.
9. **Exact npm commands and configuration normalization:** final arguments for package-lock-only
   re-resolution, frozen install and signature audit; the separately reviewed hosted installed-tree
   `npm ls` form (which may not use `--package-lock-only`); the byte-exact committed `.npmrc`
   `gate.py:NPMRC_CONTENT` (never a broadened grammar); and how validated `before`/exclusions reach
   protected `box.py` without newlines, CR, `=` or config-key injection. Current `box.py` has no
   `--min-release-age-exclude` CLI grammar; a reviewed extension or byte-verified ephemeral scratch
   config must supply it without mutating committed inputs. Any Node/npm bump first lands as a
   separately reviewed protected-base pin change before hosted qualification; an engines-only PR
   cannot select its own runtime.
10. **Ordinary-workflow replacement form:** remove both direct-network `lock_review.py --online`
    paths and old default-network npm steps, make them
    inert, or replace them with a protected dispatch. The selected form must be statically
    distinguishable from executable fallback and must preserve the release invariant above. Both
    workflow templates and protected `gate.py` structural pins change in a preceding tools PR.
11. **Release model (decision needed):** choose among Options A–C in the feasibility section. A
    selection must settle repository authentication, base or merge-group identity, authoritative
    review/ruleset/check enforcement, accepted app/workflow identities, candidate/final-outcome
    serialization, anti-replay, artifact-publication state, crash recovery and negative probes.
    This is a new security boundary reserved to **Frontend foundation Wave 0**, coordinated with
    the PRD K required-check owner. No documented GitHub API currently satisfies the strict
    invariant, and no existing production command is accepted by this draft; specifically,
    `--match-head-commit` is not base-coupled. The selected replacement or strict hold requires its
    own Gate 1 security/general review and explicit handoff before this consumer may qualify.

Any resolution that changes a trust boundary, allows more network, executes PR/package code,
weakens exact-object binding, permits scripts, or reduces receipt contents is material and returns
to Gate 1 review before implementation.
