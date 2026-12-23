#!/usr/bin/env bash
# The advisory Slate workflow runs Slate's copy-only writer on copies of the
# captured write-at image (#863, part of #690), from the committed write
# table tests/slate-writes.tsv. Each row's expected bytes are the bytes the
# write-at recipe in cli-oracle.sh leaves at that offset, the floor counts
# every row, and the step uploads the written copies and slate-writes.tsv,
# and the source images as a second artifact. This reads the table, the
# workflow and cli-oracle.sh as data; the write step itself is
# tests/scripts/slate-oracle.sh's contract.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
fails=0

python3 - "$ROOT" <<'PY' || fails=$((fails + 1))
import re, sys
from pathlib import Path


# The draft switch: GitHub's default three types plus ready_for_review, exactly.
# A draft takes no runner and marking it ready runs everything, so this list
# filters no ready pull request; any other key or list is still a filter.
READY_TYPES = "    types: [opened, synchronize, reopened, ready_for_review, converted_to_draft, labeled]"


def pr_trigger_unfiltered(text):
    # #1302: every pull request runs the whole workflow, so the guard is that
    # the pull_request trigger carries no paths, branches or types filter
    # beyond READY_TYPES.
    lines = text.splitlines()
    try:
        start = lines.index("on:") + 1
    except ValueError:
        return False
    for i in range(start, len(lines)):
        line = lines[i]
        if line and not line.startswith(" "):
            return False
        if line.rstrip() == "  pull_request:":
            for rest in lines[i + 1:]:
                if not rest.strip() or rest.lstrip().startswith("#"):
                    continue
                if rest.rstrip() == READY_TYPES:
                    continue
                return not rest.startswith("   ")
            return True
    return False

root = Path(sys.argv[1])
problems = []

table = root / "tests/slate-writes.tsv"
if not table.is_file():
    sys.exit("FAIL tests/slate-writes.tsv, the write table, does not exist")
lines = table.read_text().splitlines()
header = "case\tsource\troot_file\toffset\texpected_hex\treplacement_hex\tmode"
if not lines or lines[0] != header:
    problems.append(f"the write table's header is not {header!r}")
rows = [line.split("\t") for line in lines[1:] if line]

workflow = (root / ".github/workflows/slate-oracle.yml").read_text()
oracle = (root / "scripts/cli-oracle.sh").read_text()
captured = set(re.findall(r"--scenario (\S+)", workflow))

# The write-at recipe: each file holds OLD bytes of Z, then COUNT bytes of Q
# are written at AT, and any gap between OLD and AT reads as zeros.
body = re.search(r"\n    write-at\)\n(.*?)\n        ;;\n", oracle, re.S)
recipe = {}
if body:
    for name, old, at, count in re.findall(r"'(\w+) (\d+) (\d+) (\d+)'", body.group(1)):
        recipe[name] = (int(old), int(at), int(count))
if not recipe:
    problems.append("cli-oracle.sh's write-at recipe no longer lists its files")

def byte(name, offset):
    old, at, count = recipe[name]
    if at <= offset < at + count:
        return ord("Q")
    return ord("Z") if offset < old else 0

seen = set()
for row in rows:
    if len(row) != 7:
        problems.append(f"row {row} does not have seven fields")
        continue
    case, source, root_file, offset, expected, replacement, mode = row
    if not re.fullmatch(r"[A-Za-z0-9_-]+", case) or case in seen:
        problems.append(f"case {case!r} is malformed or listed twice")
    seen.add(case)
    if source != "slate-write-lab-source.img":
        problems.append(f"{case}: source {source} is not the separately Windows-graded lab source")
    if "cli-write-at-win-verify-chkdsk" not in captured:
        problems.append(f"{case}: the original write-at capture was removed")
    if mode != ("journaled" if root_file == "resident" else "direct"):
        problems.append(f"{case}: mode {mode} does not match Slate's supported write mode")
    if root_file not in recipe:
        problems.append(f"{case}: {root_file} is not a file the write-at recipe writes")
        continue
    hexes = re.compile(r"(?:[0-9a-f]{2})+")
    if not offset.isdigit() or not hexes.fullmatch(expected) or not hexes.fullmatch(replacement):
        problems.append(f"{case}: offset or hex fields are malformed")
        continue
    if len(expected) != len(replacement) or expected == replacement:
        problems.append(f"{case}: the replacement is not a different patch of the same length")
    want = bytes(byte(root_file, int(offset) + i) for i in range(len(expected) // 2)).hex()
    if expected != want:
        problems.append(f"{case}: expected {expected}, but write-at leaves {want} at /{root_file}+{offset}")
if not rows:
    problems.append("the write table has no rows")

job = re.search(r"\n  slate-check:\n(.*?)(?=\n  [A-Za-z0-9_-]+:\n|\Z)", workflow, re.S)
job = job.group(1) if job else ""
if not re.search(r'slate-oracle\.sh build "\$RUNNER_TEMP/slate-ntfs" ntfs-write-lab', job):
    problems.append("the slate-check job does not build ntfs-write-lab")
run = re.search(r"slate-oracle\.sh write\s+tests/slate-writes\.tsv\s+tmp/slate-oracle/images\s+"
                r'"\$SLATE_WRITER"\s+tmp/slate-oracle/writes\s+(\d+)', job)
if not run:
    problems.append("the slate-check job does not run the write step on tests/slate-writes.tsv")
elif int(run.group(1)) != len(rows):
    problems.append(f"write floor {run.group(1)} is not the {len(rows)} rows of the write table")
# The written copies and their sources are two artifacts, so the Windows job
# that grades the copies downloads only them.
for name, wants in [
    ("slate-oracle-writes", ["tmp/slate-oracle/writes/"]),
    ("slate-oracle-write-sources", ["tmp/slate-oracle/images/cli-write-at-win-verify-chkdsk.img",
                                    "tmp/slate-oracle/images/slate-write-lab-source.img"]),
]:
    upload = re.search(r"name: " + re.escape(name) + r"-\$\{\{ github\.sha \}\}\n(.*?)if-no-files-found: error",
                       job, re.S)
    if not upload:
        problems.append(f"the slate-check job does not upload {name}")
        continue
    for want in wants:
        if want not in upload.group(1):
            problems.append(f"the {name} artifact does not carry {want}")
    if name == "slate-oracle-writes" and "tmp/slate-oracle/images/" in upload.group(1):
        problems.append("the slate-oracle-writes artifact carries source images the Windows grading job never reads")
if "bash scripts/slate-lab-source.sh" not in workflow or "-LabSource tmp/writer-input/slate-writer/lab-source/slate-write-lab-source.img" not in workflow:
    problems.append("the lab source is not prepared and independently graded by Windows before Slate writes")
if "bash scripts/slate-lab-source.sh verify tmp/slate-oracle/cases.tsv tmp/slate-oracle/images/slate-write-lab-source.img" not in job:
    problems.append("Slate can receive a lab source without its exact clean Windows grade")
if not re.search(r'"\$SLATE_CHECKER"\s+tmp/slate-oracle/out\s+17\b', workflow):
    problems.append("the checker floor does not include all sixteen original cases and the lab source")
if not pr_trigger_unfiltered(workflow):
    for path in ["tests/slate-writes.tsv", "tests/scripts/slate-write-workflow.sh"]:
        problems.append(f"a change to {path} does not run the workflow: its pull_request trigger is filtered")

for problem in problems:
    print(f"FAIL {problem}")
sys.exit(1 if problems else 0)
PY

if [ "$fails" -gt 0 ]; then
    echo "slate-write-workflow.sh: $fails of 1 checks failed"
    exit 1
fi
echo "slate-write-workflow.sh: all checks passed"
