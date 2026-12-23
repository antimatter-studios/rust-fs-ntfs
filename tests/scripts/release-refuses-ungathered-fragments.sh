#!/usr/bin/env bash
# A tag whose tree still holds a changelog or features fragment publishes
# nothing (#1679).
#
# A release commit gathers changelog.d/ and features.d/ into CHANGELOG.md and
# docs/features.md. A pull request that lands beside it after that, from the
# same merge queue, brings a fragment nobody gathers: the release ships the
# change, its notes leave it out, and the next release's notes claim it.
# changelog-check.sh accepts that tree, because a fragment is right on every
# commit but a tagged one, so the tag is where it has to be refused.
#
# This runs release.yml's own step, against trees made here, and holds every
# job that publishes to needing the job the step is in.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
command -v python3 >/dev/null 2>&1 || { echo 'FAIL python3 is required'; exit 1; }
python3 -c 'import yaml' 2>/dev/null || { echo 'FAIL the python3 yaml module is required (pip install pyyaml)'; exit 1; }

python3 - "$ROOT" <<'PY'
import os, subprocess, sys, tempfile
import yaml

root = sys.argv[1]
with open(os.path.join(root, ".github/workflows/release.yml"), encoding="utf-8") as handle:
    jobs = yaml.safe_load(handle)["jobs"]
STEP = "no changelog or features fragment is left ungathered"
faults = []

def needs(name):
    """Every job that has to succeed before `name` starts."""
    found, todo = set(), [name]
    while todo:
        wanted = jobs[todo.pop()].get("needs") or []
        for job in [wanted] if isinstance(wanted, str) else wanted:
            if job not in found:
                found.add(job)
                todo.append(job)
    return found

steps = [s for s in jobs["verify-tag"]["steps"] if s.get("name") == STEP]
if len(steps) != 1:
    faults.append(f"verify-tag has {len(steps)} steps named '{STEP}', so a tag with one publishes")
else:
    step = steps[0]
    for key in ("if", "continue-on-error"):
        if key in step:
            faults.append(f"the step carries `{key}`, so it may not stop the release")
for job in ("crates-publish", "cli"):
    if "verify-tag" not in needs(job):
        faults.append(f"{job} publishes without needing verify-tag")

README = {"changelog.d/README.md": "x\n", "features.d/README.md": "x\n"}
CASES = [
    ("a gathered tree", README, True),
    ("no fragment directories at all", {}, True),
    ("a changelog fragment", {**README, "changelog.d/fix-a.md": "### Fixed\n\n- a\n"}, False),
    ("a features fragment", {**README, "features.d/fix-a.md": "## A\n"}, False),
    ("a fragment with a space in its name", {**README, "changelog.d/fix a.md": "- a\n"}, False),
]
for what, files, passes in CASES if len(steps) == 1 else []:
    with tempfile.TemporaryDirectory() as tree:
        for path, text in files.items():
            full = os.path.join(tree, path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w", encoding="utf-8") as handle:
                handle.write(text)
        # As the runner starts a step: `bash -e`, or with pipefail when the
        # step names bash itself.
        flags = ["-eo", "pipefail"] if steps[0].get("shell") == "bash" else ["-e"]
        ran = subprocess.run(["bash", *flags, "-c", steps[0]["run"]], cwd=tree,
                             env={"PATH": os.environ["PATH"], "GITHUB_REF_NAME": "v1.2.3"},
                             capture_output=True, text=True)
        if (ran.returncode == 0) != passes:
            faults.append(f"{what}: exit {ran.returncode}, expected {'a pass' if passes else 'a refusal'}")
        elif not passes:
            names = [p for p in files if p not in README]
            if not all(name in ran.stdout + ran.stderr for name in names):
                faults.append(f"{what}: refused without naming {names}")

for fault in faults:
    print("FAIL " + fault)
if faults:
    sys.exit(1)
print(f"PASS a tag with an ungathered fragment publishes nothing ({len(CASES)} trees)")
PY
