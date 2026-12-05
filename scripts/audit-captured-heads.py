#!/usr/bin/env python3
"""Classify each source PR a consolidated layer captured, by its captured head (#1403 INFRA-01).

A layer PR's body holds a "Captured head" table: one row per source PR, with the
full commit it was captured at. Each captured head is graded by the check runs
GitHub recorded on that exact commit, never by a later or superseding branch:

  red         at least one check failed or timed out
  green       every check finished, none failed, at least one succeeded
  incomplete  no failure, but a check was cancelled, still running or needed action
  no-runs     no check ran on the commit at all

Usage:
  audit-captured-heads.py --layer N --body FILE|- --checks FILE.json
  audit-captured-heads.py --layer N --repo OWNER/NAME      (reads both through gh)

--checks maps each full SHA to the list of its check-run conclusions (null for
a run that has not finished). Output is TSV: layer, source, captured_head, verdict.
"""
import argparse
import json
import re
import subprocess
import sys

ROW = re.compile(r"^\|\s*\[#(\d+)\]\([^)]*\)\s*\|.*\|\s*\[`[0-9a-f]+`\]\([^)]*/commit/([0-9a-f]{40})\)\s*\|\s*$")
FAILED = {"failure", "timed_out", "startup_failure"}
PASSED = {"success", "skipped", "neutral"}


def rows(body):
    out = [(int(m.group(1)), m.group(2)) for m in map(ROW.match, body.splitlines()) if m]
    if not out:
        raise SystemExit("audit-captured-heads: the body has no captured-head table")
    return out


def verdict(conclusions):
    if not conclusions:
        return "no-runs"
    if any(c in FAILED for c in conclusions):
        return "red"
    if all(c in PASSED for c in conclusions) and "success" in conclusions:
        return "green"
    return "incomplete"


def gh_checks(repo, sha):
    res = subprocess.run(
        ["gh", "api", "--paginate", f"repos/{repo}/commits/{sha}/check-runs",
         "--jq", ".check_runs[].conclusion"],
        check=True, capture_output=True, text=True)
    return [None if c in ("", "null") else c for c in res.stdout.split("\n") if c != ""]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--layer", type=int, required=True)
    ap.add_argument("--body")
    ap.add_argument("--checks")
    ap.add_argument("--repo")
    a = ap.parse_args()
    if a.body:
        body = sys.stdin.read() if a.body == "-" else open(a.body, encoding="utf-8").read()
    elif a.repo:
        body = subprocess.run(["gh", "pr", "view", str(a.layer), "-R", a.repo, "--json", "body", "-q", ".body"],
                              check=True, capture_output=True, text=True).stdout
    else:
        ap.error("give --body or --repo")
    checks = json.load(open(a.checks, encoding="utf-8")) if a.checks else None
    if checks is None and not a.repo:
        ap.error("give --checks or --repo")
    table = rows(body)
    print("layer\tsource\tcaptured_head\tverdict")
    for src, sha in table:
        runs = checks.get(sha, []) if checks is not None else gh_checks(a.repo, sha)
        print(f"{a.layer}\t{src}\t{sha}\t{verdict(runs)}")


if __name__ == "__main__":
    main()
