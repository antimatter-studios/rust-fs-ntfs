#!/usr/bin/env python3
"""The parity ledger: every row of the original parity inventory, with its
state, owner, evidence and crash/recovery proof (#1468, #1402 PLATFORM-09).

    parity-ledger.py write          render docs/parity.md from docs/parity.toml
    parity-ledger.py check          fail if docs/parity.md is stale or a claim
                                    is not backed by the feature rows it cites
    parity-ledger.py find PATTERN   list feature rows whose text matches PATTERN

docs/parity.toml is the source. Each row names the feature rows that are its
evidence by a substring of their Feature text that matches exactly one row of
docs/features.md or a features.d/ fragment (a fragment's row moves to the
page at a release with the same text). The rendered ledger shows each cited
row's state and Checked by; its release is the row's Since on the features
page, which is not copied here because a release rewrites it.

What `check` holds, so that parity is never declared on a claim the evidence
does not carry:

- Every inventory row is present once, in order, with its exact text.
- Every cited feature row exists, exactly once, and every test file its
  Checked by names exists in the repository.
- Supported: every cited row is Supported and checked by an independent
  native oracle (Windows, chkdsk, ntfs-3g, Linux ntfs3, Slate, the Windows
  matrix or images Windows wrote), not only by this crate's own reader.
- Partial: at least one cited row is Supported, Partial or Experimental, and
  an owner issue is named.
- Upcoming: an owner issue is named.
- A row that writes (writes = true) names its crash/recovery proof: tests
  that exist, or "none yet", which a Supported row may not have.
"""
import os
import re
import sys
import tomllib

# PARITY_ROOT lets tests/scripts/parity-ledger.sh run the check on a scratch
# copy holding a deliberately wrong ledger.
ROOT = os.environ.get("PARITY_ROOT") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = os.path.join(ROOT, "docs", "parity.toml")
OUT = os.path.join(ROOT, "docs", "parity.md")
STATES = ("Supported", "Partial", "Upcoming", "Refused")
NATIVE = re.compile(
    r"windows|chkdsk|ntfs-?3g|ntfs3|ntfsinfo|ntfscat|ntfsls|slate|matrix|fsutil|win-|_win|kernel oracle"
    r"|native_read|kernel_ntfs3",
    re.I,
)
TEST_FILE = re.compile(r"`([A-Za-z0-9_./-]+\.(?:rs|sh|ps1|py))`")
OWNER = re.compile(r"^#\d+$")


def feature_rows():
    """(section, feature, state, since, tracking, checked_by, source) for the
    page and every fragment."""
    files = [os.path.join(ROOT, "docs", "features.md")]
    frag = os.path.join(ROOT, "features.d")
    files += sorted(os.path.join(frag, f) for f in os.listdir(frag)
                    if f.endswith(".md") and f != "README.md")
    rows = []
    for path in files:
        section = None
        for line in open(path, encoding="utf-8"):
            line = line.rstrip("\n")
            if line.startswith("## "):
                section = line[3:].strip()
                continue
            if not line.startswith("|") or not line.endswith("|"):
                continue
            # Every unescaped pipe is a cell boundary, as in markdown itself;
            # an empty cell is "| |".
            cells = [c.strip() for c in re.split(r"(?<!\\)\|", line[1:-1])]
            if len(cells) != 5 or cells[0] in ("Feature",) or set(cells[0]) <= set("-"):
                continue
            rows.append((section, *cells, os.path.relpath(path, ROOT)))
    # A fragment that amends a page row writes the same Feature text, and
    # replaces the page's row at the next release: it is the current state.
    amended = {r[1] for r in rows if r[6] != "docs/features.md"}
    return [r for r in rows if r[6] != "docs/features.md" or r[1] not in amended]


def repo_files():
    names = set()
    for top in ("tests", "scripts", "test-disks", "src", "fuzz", ".github"):
        for dirpath, dirs, files in os.walk(os.path.join(ROOT, top)):
            dirs[:] = [d for d in dirs if d not in ("target", "node_modules")]
            for f in files:
                rel = os.path.relpath(os.path.join(dirpath, f), ROOT)
                names.add(f)
                names.add(rel)
    return names


def inventory():
    """The original inventory's capability texts, in order (#1323)."""
    text = open(os.path.join(ROOT, "docs", "parity-inventory.txt"), encoding="utf-8").read()
    return [l for l in text.splitlines() if l and not l.startswith("#")]


def resolve(key, rows):
    hits = [r for r in rows if key in r[1]]
    return hits


def audit(ledger, rows, files):
    problems = []
    entries = ledger.get("row", [])
    want = inventory()
    got = [e.get("capability") for e in entries]
    if got != want:
        missing = [w for w in want if w not in got]
        extra = [g for g in got if g not in want]
        if missing:
            problems += [f"inventory row missing from the ledger: {m}" for m in missing]
        if extra:
            problems += [f"ledger row not in the inventory: {x}" for x in extra]
        if not missing and not extra:
            problems.append("ledger rows are not in the inventory's order")
    resolved = []
    for e in entries:
        cap = e.get("capability", "?")
        name = cap[:60]
        state = e.get("state")
        owner = e.get("owner", "")
        if state not in STATES:
            problems.append(f"{name}: state {state!r} is not one of {', '.join(STATES)}")
        if owner and not OWNER.match(owner):
            problems.append(f"{name}: owner {owner!r} is not an issue (#N)")
        cited = []
        for key in e.get("evidence", []):
            hits = resolve(key, rows)
            if len(hits) != 1:
                problems.append(f"{name}: evidence {key!r} matches {len(hits)} feature rows, not one")
                continue
            row = hits[0]
            cited.append(row)
            for t in TEST_FILE.findall(row[5]):
                if t not in files and os.path.basename(t) not in files:
                    problems.append(f"{name}: cited row {row[1][:50]!r} names {t}, which does not exist")
        states = [r[2] for r in cited]
        unnative = [r[1][:50] for r in cited if not NATIVE.search(r[5])]
        native = not unnative
        if state == "Supported":
            if not cited:
                problems.append(f"{name}: Supported with no evidence row")
            elif not all(s.startswith("Supported") for s in states):
                problems.append(f"{name}: Supported, but a cited row is not: {[s[:30] for s in states]}")
            elif not native:
                problems.append(f"{name}: Supported, but checked only by this crate's own tests: {unnative}")
        if state == "Partial":
            if not any(s.startswith(("Supported", "Partial", "Experimental")) for s in states):
                problems.append(f"{name}: Partial, but no cited row works for any part")
        if state in ("Partial", "Upcoming") and not owner:
            problems.append(f"{name}: {state} with no owner issue")
        if state == "Refused" and not all(s.startswith("Refused") for s in states):
            problems.append(f"{name}: Refused, but a cited row is not")
        crash = e.get("crash", "")
        if e.get("writes"):
            if not crash:
                problems.append(f"{name}: a writing row names no crash/recovery proof")
            elif crash.startswith("none yet"):
                if state == "Supported":
                    problems.append(f"{name}: Supported with no crash/recovery proof")
            else:
                for t in re.findall(r"[A-Za-z0-9_./-]+\.(?:rs|sh|ps1|py)", crash):
                    if t not in files and os.path.basename(t) not in files:
                        problems.append(f"{name}: crash/recovery proof {t} does not exist")
        resolved.append((e, cited, native))
    return problems, resolved


def cell(text):
    return text.replace("|", "\\|").replace("\n", " ")


def render(ledger, resolved):
    counts = {s: sum(1 for e, _, _ in resolved if e.get("state") == s) for s in STATES}
    out = [
        "# Parity ledger",
        "",
        "Every row of the original parity inventory (#1323, now #1402 PLATFORM-09), with its",
        "state today, the issue that owns what is left, the rows of the",
        "[features page](features.md) that are its evidence, and, for a row that writes, the",
        "crash and recovery proof. A row's release is the **Since** of its evidence rows on",
        "the features page; their **Checked by** is repeated here. Generated from",
        "`docs/parity.toml` by `scripts/parity-ledger.py write`; do not edit by hand.",
        "",
        "`scripts/parity-ledger.py check` (in the scripts tier) refuses a Supported row",
        "whose evidence is not all Supported, or any of it checked only by this crate's own tests,",
        "a Partial or Upcoming row without an owner, a writing row without its crash proof,",
        "and a cited row or test that does not exist. Parity is declared row by row, never",
        "for the whole inventory while a row is short of Supported.",
        "",
        "Summary: " + ", ".join(f"{counts[s]} {s}" for s in STATES) + f", of {len(resolved)} rows.",
        "",
        "| # | Capability | State | Owner | Evidence: feature row (its state; checked by) | Crash and recovery proof |",
        "|---|---|---|---|---|---|",
    ]
    for i, (e, cited, native) in enumerate(resolved, 1):
        ev = "<br>".join(
            f"{cell(r[1])} ({cell(r[2].split(':')[0].split(';')[0])}; {cell(r[5]) or 'no test named'})"
            for r in cited) or "none"
        if e.get("note"):
            ev += f"<br>*{cell(e['note'])}*"
        crash = e.get("crash") or ("n/a: reads only" if not e.get("writes") else "")
        out.append(f"| {i} | {cell(e['capability'])} | {e['state']} | {e.get('owner') or '-'} | {ev} | {cell(crash)} |")
    return "\n".join(out) + "\n"


def main(argv):
    rows = feature_rows()
    if argv[:1] == ["find"] and len(argv) == 2:
        for r in rows:
            if re.search(argv[1], r[1], re.I):
                print(f"[{r[0]}] {r[1]}\n    -> {r[2][:70]} | {r[3]} | {r[5][:90]} ({r[6]})")
        return 0
    if argv not in (["write"], ["check"]):
        print("usage: parity-ledger.py write|check|find PATTERN", file=sys.stderr)
        return 2
    ledger = tomllib.load(open(SOURCE, "rb"))
    problems, resolved = audit(ledger, rows, repo_files())
    text = render(ledger, resolved)
    if argv == ["write"]:
        open(OUT, "w", encoding="utf-8").write(text)
        print(f"parity-ledger: wrote {len(resolved)} rows to docs/parity.md")
    else:
        try:
            current = open(OUT, encoding="utf-8").read()
        except FileNotFoundError:
            current = None
        if current != text:
            problems.append("docs/parity.md is missing or stale: run scripts/parity-ledger.py write")
    for p in problems:
        print("FAIL parity-ledger: " + p, file=sys.stderr)
    if problems:
        return 1
    if argv == ["check"]:
        print(f"parity-ledger: {len(resolved)} inventory rows, every claim backed by its evidence")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
