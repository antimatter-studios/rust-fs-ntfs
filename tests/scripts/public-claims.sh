#!/usr/bin/env bash
# Public claims must not describe an earlier implementation (#1402,
# PLATFORM-09; sources #1166 and #1274). Each case names a statement that
# stopped being true, and the file that must no longer make it. The tests
# that prove the current behaviour are named in the file beside the claim.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
python3 - "$ROOT" <<'PY'
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
failures = []
checked = 0


def flat(path):
    # Comment markers and line breaks are removed, so a claim is found
    # however it is wrapped.
    text = (root / path).read_text(encoding="utf-8")
    text = re.sub(r"(?m)^\s*(///|//!)", " ", text)
    return " ".join(text.replace("*", "").split())


def absent(path, claim):
    global checked
    checked += 1
    if " ".join(claim.replace("*", "").split()) in flat(path):
        failures.append(f"{path} still says: {claim}")


gaps = "docs/missing-functionality.md"
absent(gaps, "sparse handling is read-only")
absent(gaps, "cannot allocate a new INDX block or split")
absent(gaps, "Reading LZNT1- or WOF-compressed file content is unsupported")
absent(gaps, "`$EA` (`ea_io.rs`), `$REPARSE_POINT` (`write.rs`)")
absent("src/write.rs", "Does not extend the file; does not touch compressed")
absent("src/mkfs.rs", "64 KiB; filled 0xFF")

# A write is not both refused and supported. Object ids, reparse points,
# hard links and the unnamed $DATA of a listed file are supported by their
# own rows, so no Refused row about a listed file may name them.
supported = ("hard link", "reparse point", "object id", "the unnamed `$DATA`)")
pages = [root / "docs/features.md", *sorted((root / "features.d").glob("*.md"))]
refused_rows = 0
for page in pages:
    if page.name == "README.md":
        continue
    for line in page.read_text(encoding="utf-8").splitlines():
        cells = [cell.strip() for cell in line.split(" | ")]
        if not line.startswith("| ") or len(cells) < 2:
            continue
        if not cells[1].startswith("Refused") or "$ATTRIBUTE_LIST" not in cells[0]:
            continue
        refused_rows += 1
        for write in supported:
            checked += 1
            if write in cells[0]:
                failures.append(
                    f"{page.relative_to(root)}: a Refused row names a supported write: {write}"
                )

# Zero rows would leave the contradiction check with nothing to read.
if refused_rows == 0:
    failures.append("no Refused row about $ATTRIBUTE_LIST was found to check")

for failure in failures:
    print(f"FAIL public-claims: {failure}")
if failures:
    sys.exit(1)
print(f"ok public-claims: {checked} claims checked")
PY
