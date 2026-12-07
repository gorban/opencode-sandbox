#!/usr/bin/env python3
"""Guard the reviewed Step 2B Gate 1 commitments against accidental deletion."""

from pathlib import Path
import re
import sys


def main() -> int:
    root = Path(sys.argv[1]) if len(sys.argv) == 2 else Path(__file__).resolve().parents[5]
    if len(sys.argv) > 2:
        print("usage: check_step2b_consumer_design.py [repo-root]", file=sys.stderr)
        return 2
    document = re.sub(r"\s+", " ", (root / "docs/prds/spikes/m/frontend-foundation/STEP2B-CONSUMER-GATE1.md").read_text())
    prd = re.sub(r"\s+", " ", (root / "docs/prds/prd_m.md").read_text())
    requirements = {
        "paired handover and parser ownership": (
            "two terminal, authenticated Egress handovers",
            "without parsing untrusted lock YAML or Svelte Markdown",
            "Phase 2 request manifest",
            "Phase 2 is cryptographically back-bound to Phase 1",
        ),
        "raw Git closure and private materialization": (
            "duplicate names, out-of-order entries",
            "noncanonical octal modes",
            "A `120000` entry requires its referenced symlink-target blob",
            "A `160000` gitlink is never dereferenced",
            "private `0700` directories and `0600` files",
        ),
        "offline install prerequisites": (
            "`--network=none`, scripts-disabled `pnpm install",
            "retire `refresh-install` from `egress.py:DASHBOARD_ALLOWLISTS`",
            "pnpm 11.5.3 verified-tarball-to-offline-store ingestion",
        ),
        "strict lock parser": (
            "new strict pnpm lockfile v9 parser",
            "custom `tarball:`, `git:`, `directory:`",
            "optional `os`/`cpu`/`libc` selectors",
        ),
        "identity and purpose-bound freshness": (
            "`sv_version`",
            "`refresh_node`",
            "`independent-rederive` excludes `svelte.dev`",
            "independent re-derivation uses `window=False`",
            "cooldown exception",
        ),
        "R3 fixture gate": (
            "must be reviewed and linked as a repo-local file before Gate 1 exit",
        ),
        "workspace links": (
            "normalized internal `workspace:` or `link:` importer target",
            "excluded from the Phase 2 tarball set",
            "Test the exact selected pinned lock for these forms before Gate 1 exit",
        ),
        "OSV continuation": (
            "bounded Egress OSV envelope parsing",
            "same Phase 2 run records every raw ordered batch/continuation request",
            "`MAL-` advisory on page two is terminal",
            "non-null token on the final allowed page",
        ),
    }
    failures = []
    for group, fragments in requirements.items():
        missing = [fragment for fragment in fragments if fragment not in document]
        if missing:
            failures.append(f"{group}: missing {len(missing)} commitment(s)")
    if "two authenticated handovers and retry/replay lifecycle" not in prd:
        failures.append("PRD M: paired handover prerequisite missing")
    for failure in failures:
        print(failure, file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
