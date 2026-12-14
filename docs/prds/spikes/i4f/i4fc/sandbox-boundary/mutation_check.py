#!/usr/bin/env python3
"""Mutation check for probe.py: does test_probe.py notice when the probe is made wrong on purpose?

Each entry in mutations.json names one change (replace `old` with `new`, once). The runner copies probe.py
and test_probe.py into a scratch directory, applies one change, runs the tests there, and reports whether
they failed (the mutation is "killed") or still passed (it "survived"). A pattern that no longer matches
the source is reported as stale. Standard library only; nothing outside the scratch directory is touched.

    python3 -B docs/prds/spikes/i4f/i4fc/sandbox-boundary/mutation_check.py [--jobs N] [--timeout SECONDS]

The exit status is 0 when every mutation not marked `"equivalent": true` is killed and none is stale.
"""
import argparse
import concurrent.futures
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
FILES = ("probe.py", "test_probe.py", "BASELINE.md", "GATE1_WALKTHROUGH.md")


def tests_pass(scratch, timeout):
    """Run the tests in a scratch copy. A timeout counts as a failure."""
    try:
        result = subprocess.run([sys.executable, "-B", "-m", "unittest", "test_probe.py"], cwd=scratch,
                                capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return False
    return result.returncode == 0


def run_one(entry, timeout):
    """Apply one mutation in a scratch copy and run the tests there. Returns (name, outcome)."""
    with tempfile.TemporaryDirectory(prefix="ocmut-") as scratch:
        for name in FILES:
            shutil.copy(HERE / name, scratch)
        target = pathlib.Path(scratch) / "probe.py"
        source = target.read_text()
        if entry["old"] not in source:
            return entry["name"], "stale"
        target.write_text(source.replace(entry["old"], entry["new"], 1))
        return entry["name"], "survived" if tests_pass(scratch, timeout) else "killed"


def baseline_passes(timeout):
    """The unmutated copy must pass, or every mutation would look killed."""
    with tempfile.TemporaryDirectory(prefix="ocmut-") as scratch:
        for name in FILES:
            shutil.copy(HERE / name, scratch)
        return tests_pass(scratch, timeout)


def summarise(entries, outcomes):
    """Group names by outcome; a survivor marked equivalent is not a failure."""
    equivalent = {e["name"] for e in entries if e.get("equivalent")}
    groups = {"killed": [], "survived": [], "equivalent_survivors": [], "stale": []}
    for name, outcome in outcomes:
        if outcome == "survived" and name in equivalent:
            groups["equivalent_survivors"].append(name)
        else:
            groups[outcome].append(name)
    return groups


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", maxsplit=1)[0])
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args(argv)
    entries = json.loads((HERE / "mutations.json").read_text())
    if not baseline_passes(args.timeout):
        print("the unmutated tests fail in the scratch copy; nothing to measure")
        return 2
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        outcomes = list(pool.map(lambda e: run_one(e, args.timeout), entries))
    groups = summarise(entries, outcomes)
    for label in ("survived", "equivalent_survivors", "stale"):
        for name in groups[label]:
            print("%-20s %s" % (label, name))
    print("mutations %d: killed %d, survived %d, equivalent survivors %d, stale %d" % (
        len(entries), len(groups["killed"]), len(groups["survived"]), len(groups["equivalent_survivors"]),
        len(groups["stale"])))
    return 1 if groups["survived"] or groups["stale"] else 0


if __name__ == "__main__":
    sys.exit(main())
