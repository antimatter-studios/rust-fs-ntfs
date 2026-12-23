#!/usr/bin/env bash
# Windows grades every Slate-written copy (#864, part of #690): a Windows job
# of the advisory Slate workflow takes the slate-oracle-writes artifact from
# the slate-check job and runs build-slate-oracle-cases.ps1 -SlateWrites on
# it. That writes slate-writes-graded.tsv, one row per row of the writer
# table, grades each copy with read-only chkdsk, captures the read manifest
# only for a copy Windows accepts, and names a rejected copy in the job
# summary as a Slate writer defect without failing the run. This reads the
# workflow and the script as data; Windows itself runs only in CI.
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

workflow = (root / ".github/workflows/slate-oracle.yml").read_text()
script = (root / "test-disks/build-slate-oracle-cases.ps1").read_text()

job = re.search(r"\n  slate-writes-windows:\n(.*?)(?=\n  [A-Za-z0-9_-]+:\n|\Z)", workflow, re.S)
job = job.group(1) if job else ""
if not job:
    problems.append("the workflow has no slate-writes-windows job")
for want, why in [
    (r"\n    needs: \[slate-check, slate-writes-windows-gate\]\n", "does not run after slate-check, which writes the copies"),
    # The writer's own output, not slate-check's result: a disagreement fails
    # slate-check after the copies are written, and they are still graded.
    # The draft guard may join the condition and change nothing for a ready PR.
    (r"\n    if: (?:\$\{\{ !cancelled\(\) \}\}|"
     r"(?:\(github\.event_name != 'pull_request' \|\| \(\(!github\.event\.pull_request\.draft \|\| contains\(github\.event\.pull_request\.labels\.\*\.name, 'run-pipeline:true'\)\) && \(github\.event\.action != 'labeled' \|\| github\.event\.label\.name == 'run-pipeline:true'\)\)\) && )?"
     r"\(!cancelled\(\)\)(?: && needs\.slate-check\.outputs\.writes == 'true')?)\n",
     "is skipped when the comparison disagreed, or runs when Slate wrote no copies"),
    (r"\n    runs-on: \$\{\{ needs\.slate-writes-windows-gate\.outputs\.runner \|\| 'windows-latest' \}\}\n", "does not run on Windows"),
    (r"\n    timeout-minutes: \d+\n", "has no timeout"),
    (r"name: slate-oracle-writes-\$\{\{ github\.sha \}\}\n\s+path: tmp/slate-writes-input/writes\n",
     "does not download the slate-oracle-writes artifact into tmp/slate-writes-input/writes"),
    (r"build-slate-oracle-cases\.ps1\s+-OutDir tmp/slate-write-grades\s+"
     r"-SlateWrites tmp/slate-writes-input/writes/slate-writes\.tsv\s+"
     r"-SlateWriteImages tmp/slate-writes-input/writes/images\s+-MoveWriterInputs\n",
     "does not grade the writer table's copies with build-slate-oracle-cases.ps1 -SlateWrites, moving the downloaded copies"),
]:
    if not re.search(want, job):
        problems.append(f"the slate-writes-windows job {why}")
upload = re.search(r"name: slate-oracle-write-grades-\$\{\{ github\.sha \}\}\n(.*?)if-no-files-found: error",
                   job, re.S)
if not upload:
    problems.append("the slate-writes-windows job does not upload slate-oracle-write-grades")
else:
    for want in ["tmp/slate-write-grades/slate-writes-graded.tsv", "tmp/slate-write-grades/images/*.img",
                 "tmp/slate-write-grades/chkdsk/", "tmp/slate-write-grades/windows-read/"]:
        if want not in upload.group(1):
            problems.append(f"the write-grades artifact does not carry {want}")
if not pr_trigger_unfiltered(workflow):
    problems.append("a change to tests/scripts/slate-write-grading.sh does not run the workflow: its pull_request trigger is filtered")

# The script's -SlateWrites mode.
for want, why in [
    (r"\[string\]\$SlateWrites\b", "has no -SlateWrites parameter"),
    (r"\[string\]\$SlateWriteImages\b", "has no -SlateWriteImages parameter"),
    (r'"case`timage`tsha256`twindows_verdict`twindows_exit"',
     "does not write the graded table's case, image, sha256, verdict and exit header"),
    (r"slate-writes-graded\.tsv", "does not write slate-writes-graded.tsv"),
    (r"'accepted'", "never marks a copy accepted"),
    (r"'slate-defect'", "never records a rejected copy as a Slate defect"),
    (r"\bnot-written\b", "drops a writer row that left no copy instead of recording it"),
    (r"GITHUB_STEP_SUMMARY", "does not name Slate defects in the job summary"),
    (r"written_sha256", "does not check each copy against the SHA-256 the writer recorded"),
    (r"-ne \$written\.Count", "does not require one graded row per writer row"),
]:
    if not re.search(want, script):
        problems.append(f"build-slate-oracle-cases.ps1 {why}")
# The manifest is captured only for a copy Windows accepted, so chkdsk must
# run before the read capture.
chkdsk = script.find("& pwsh -NoProfile -File $winChkdsk")
capture = script.find("Get-SlateWindowsManifest -Root")
if chkdsk < 0 or capture < 0 or chkdsk > capture:
    problems.append("build-slate-oracle-cases.ps1 does not run chkdsk before the Windows read capture")
if not re.search(r"if \(-not \$case\.Slate -or \$passed\)", script):
    problems.append("build-slate-oracle-cases.ps1 captures a manifest for a copy Windows rejected")
if re.search(r"Slate defect.*throw|throw.*Slate defect", script):
    problems.append("build-slate-oracle-cases.ps1 fails the run on a Slate defect")

for problem in problems:
    print(f"FAIL {problem}")
sys.exit(1 if problems else 0)
PY

if [ "$fails" -gt 0 ]; then
    echo "slate-write-grading.sh: $fails of 1 checks failed"
    exit 1
fi
echo "slate-write-grading.sh: all checks passed"
