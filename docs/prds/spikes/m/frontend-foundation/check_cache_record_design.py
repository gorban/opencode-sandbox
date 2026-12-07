#!/usr/bin/env python3
"""Check the reviewed cache-record walkthrough's security-critical commitments.

This is a documentation regression probe, not an implementation judge. Pipe an old
copy of the walkthrough with --stdin to show which commitments it lacked.
"""

import argparse
from pathlib import Path
import sys


def check(document: str) -> list[str]:
    cases = {
        "three-stage rollout and closed transition": (
            "Rollout uses three reviewed PRs",
            "transitional exact dual-shape",
            "old closed judge sequence only for the unchanged current live/canonical shapes",
            "remove all old-shape acceptance",
        ),
        "historical records survive toolchain changes": (
            "byte-for-byte identical to",
            "A later Node",
            "historical Node/LTS",
            "change to another generator constant",
        ),
        "object-only CLI with both revisions": (
            "require --base-rev and --rev",
            "refuse --dir and --base-dir",
            "before open_tree",
            "from the supplied protected-base Git",
        ),
        "trusted repository is only an object source": (
            "protected checkout's `REPO_ROOT`",
            "Git object repository** after both full revisions",
            "no index or worktree-content fallback",
        ),
        "shared strict pre-seed classifier": (
            "no leaf entry",
            "exactly `apps/dashboard`",
            "app_dependency_problem",
            "both `register` and `cache-record`",
        ),
        "exact workflow shapes": (
            '/usr/bin/python3 -I -B base/tools/dashboard/gate.py cache-record --repo head --base-rev "$BASE" --rev "$HEAD"',
            '/usr/bin/python3 -I -B tools/dashboard/gate.py cache-record --base-rev "$MAIN_SHA" --rev "$MERGE_SHA"',
            "stay out of `BOOTSTRAP_HEAD_LINES`",
        ),
        "deterministic failure classes": (
            "(`FAIL`, exit 1)",
            "`CANNOT-CHECK` (exit 2)",
            "shared parser",
        ),
        "control-plane merge race is acknowledged": (
            "exclusive merge window",
            "not atomically pin the base",
            "verify the actual protected-main parents/tree",
        ),
        "post-cutover proof uses a new protected event": (
            "trigger a dedicated",
            "probe PR/event against that exact new main",
            "A push to main alone does not",
            "pre-merge PR 3 check cannot",
        ),
    }
    return [name for name, phrases in cases.items() if not all(phrase in document for phrase in phrases)]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stdin", action="store_true", help="check a document supplied on standard input")
    args = parser.parse_args()
    if args.stdin:
        document = sys.stdin.read(1_048_577)
        if len(document) > 1_048_576:
            parser.error("document exceeds 1,048,576 characters")
    else:
        document = Path(__file__).with_name("CACHE_ONLY_RECORD_JUDGE.md").read_text(encoding="utf-8")
    missing = check(document)
    for name in missing:
        print(f"missing design commitment: {name}")
    if missing:
        return 1
    print("cache-record design commitments present")
    return 0


if __name__ == "__main__":
    sys.exit(main())
