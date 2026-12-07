#!/usr/bin/env python3
"""Guard corrected hosted npm Gate 1 commitments before implementation review."""

from pathlib import Path
import re
import sys


def main() -> int:
    if len(sys.argv) > 2:
        print("usage: check_hosted_npm_design.py [repo-root]", file=sys.stderr)
        return 2
    root = Path(sys.argv[1]) if len(sys.argv) == 2 else Path(__file__).resolve().parents[5]
    doc = re.sub(r"\s+", " ", (root / "docs/prds/spikes/m/frontend-foundation/HOSTED_NPM_CONSUMER_GATE1.md").read_text())
    prd = re.sub(r"\s+", " ", (root / "docs/prds/prd_m.md").read_text())
    groups = {
        "merge queue ownership and trust": (
            "GitHub merge queues are unavailable for this user-owned repository",
            "candidate-editable `merge_group` YAML",
            "replace invariant 1",
            "organization-pinned required workflow or external protected-base orchestrator",
        ),
        "protected policy and toolchain": (
            "read_protected_toolchain_pins(",
            "stamp.policy_sha256 == sha256(P_candidate)",
            "stamp.reviewer_sha256 == sha256(reviewer)",
            "stamp.node == pinned_toolchain.node and stamp.npm == pinned_toolchain.npm",
            "policy_is_no_more_permissive_unconditionally",
        ),
        "workflow and confinement": (
            "disable_git_config_hooks_filters_replacements_attributes_and_submodules() require(fetch_exact_objects",
            "direct-network `lock_review.py --online` steps",
            "inputs_unchanged(inputs)",
            "lbox.confinement_attestation.pass",
            "validated_stamp_config_tokens",
        ),
        "pinned installed signature audit": (
            "pinned_registry_keys=P_base.registry_keys",
            "candidate_narrowing_keys=P_candidate.registry_keys",
            "require_publish_time_key_expiry_check=true",
        ),
        "independent final wrapper": (
            "merged.parents == reviewed_merge_parents(B, H)",
            "commit_is_on_protected_main",
            "release.platform_outcome.pass",
            "independently_verified_attempt_snapshot",
            "run_job_check_identity",
        ),
        "handover versus consumption": (
            "Current `oc_egress` is a TLS splice",
            "receive_preacquired_immutable_egress_handover",
            "sealed_consumption_transcript_exact_complete",
        ),
        "local R and optional graph": (
            "It is not a hosted gate",
            "classify_lock_v3_platform_reachability",
            "zero non-skipped path to a skipped entry",
            "Mixed positive and negated predicate arrays",
        ),
        "exact npm config and workflow pins": (
            "exact_protected_NPMRC_CONTENT",
            "`gate.py:NPMRC_CONTENT`",
            "`WORKFLOWS_ALLOWED`",
            "both templates",
        ),
        "defined artifact scope": (
            "`artifact_targets` means only the closed, retained receipt",
            "run_job_check_identity = capture_exact_protected_run_job_check_identity",
        ),
        "release order and phase-specific recovery": (
            "select a model, obtain security/general review of its Gate 1 amendment, implement the reviewed model, then run hosted positive and negative qualification",
            "Before atomic release, a candidate receipt is presented as release authority",
            "After atomic release, the final wrapper has the wrong candidate digest",
            "recover only from an authenticated post-merge record that binds the actual commit",
            "never repeat finalization against `B`",
            "A successful merge closes the PR and advances `main` by design",
            "Before atomic release, `H` changes, PR closes/retargets, or protected `main` differs from `B`",
            "If independent final-wrapper verification fails after the merge",
            "a reviewed amendment must specify the design and the hosted probes that will, after implementation, prove exact",
        ),
    }
    failures = []
    for group, fragments in groups.items():
        missing = [fragment for fragment in fragments if fragment not in doc]
        if missing:
            failures.append(f"{group}: missing {len(missing)} commitment(s)")
    if "local_r_lock_only" in doc:
        failures.append("local R: stale hosted-gate variable")
    if "strict defer remains the current fail-closed disposition" not in prd.lower():
        failures.append("PRD M: release hold is not explicit")
    if "review its Gate 1 amendment, implement it, then run hosted positive and negative qualification" not in prd:
        failures.append("PRD M: release order is not explicit")
    for failure in failures:
        print(failure, file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
