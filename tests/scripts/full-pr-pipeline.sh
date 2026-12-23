#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
python3 - "$ROOT" <<'PY'
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

try:
    import yaml
except ImportError:
    raise SystemExit("full-pr-pipeline: PyYAML is required; install it before chore test:scripts")

root = Path(sys.argv[1])
required_workflows = (
    "ci.yml",
    "format-geometry.yml",
    "hardlink-readonly-index-oracle.yml",
    "logfile-nonzero-links.yml",
    "python-directory-abi.yml",
    "security-descriptor-oracle.yml",
    "slate-oracle.yml",
)
workflows = {
    name: yaml.load((root / ".github/workflows" / name).read_text(), Loader=yaml.BaseLoader)
    for name in required_workflows
}


def require(condition, message):
    if not condition:
        raise AssertionError(message)


# The draft switch (rust-fs-ext4#723): a draft pull request takes no runner,
# and marking it ready, or the label run-pipeline:true (#1666), starts the full
# pipeline. A run started by any other label does nothing. The types add ready_for_review
# to GitHub's default three, and the guard is false only on a draft, so neither
# filters which ready pull requests are validated.
READY_PR = "github.event_name != 'pull_request' || ((!github.event.pull_request.draft || contains(github.event.pull_request.labels.*.name, 'run-pipeline:true')) && (github.event.action != 'labeled' || github.event.label.name == 'run-pipeline:true'))"
# CONVERTED_TO_DRAFT IS ONE OF THEM. `pull_request.types` must list every
# action the pipeline answers, or none at all: a filtered trigger silently
# misses the event, and turning a ready pull request back into a draft is the
# one whose run #1564 exists to start (ci.yml's draft guard then skips its
# jobs).
READY_TYPES = {
    "types": [
        "opened",
        "synchronize",
        "reopened",
        "ready_for_review",
        "converted_to_draft",
        "labeled",
    ]
}


def without_draft_guard(condition):
    if condition == READY_PR:
        return None
    prefix = f"({READY_PR}) && "
    if condition and condition.startswith(prefix):
        rest = condition[len(prefix):]
        return rest[1:-1] if rest.startswith("(") and rest.endswith(")") else rest
    return condition


# The Slate jobs run only when Slate's writer produced copies, after the
# draft guard; a disagreement fails slate-check after the copies exist.
slate_write_gate = (
    f"({READY_PR}) && (!cancelled()) && "
    "needs.slate-check.outputs.writes == 'true'"
)


def validate_job_gate(name, job_name, job):
    # Lifecycle gates allow validation to run after a dependency fails.
    # !cancelled() is a lifecycle gate, not a filter: the job runs after a
    # failed dependency (always() does too) and is skipped only when the run
    # itself was cancelled. Anything narrower fails.
    require(without_draft_guard(job.get("if")) in (
        None, "always()", "${{ !cancelled() }}", "!cancelled()",
        "needs.changes.outputs.code == 'true'",
        "needs.changes.outputs.mkfs == 'true'",
    ), f"{name}/{job_name}: validation job has an unexpected gate")


def validate(configuration):
    for name, workflow in configuration.items():
        triggers = workflow.get("on", {})
        require("pull_request" in triggers, f"{name}: pull_request trigger is missing")
        require(triggers["pull_request"] in (None, "", {}, READY_TYPES), f"{name}: PR trigger must be unfiltered")
        for job_name, job in workflow["jobs"].items():
            if name == "ci.yml" and job_name in ("cargo-cache", "cargo-cache-gate"):
                continue
            if name == "slate-oracle.yml" and job_name in ("slate-writes-windows-gate", "slate-writes-windows"):
                require(job.get("if") == slate_write_gate,
                        f"{name}/{job_name}: must run when Slate produced written copies")
            else:
                validate_job_gate(name, job_name, job)
            for step in job.get("steps", []):
                condition = step.get("if", "")
                require("github.event_name" not in condition and "github.ref" not in condition,
                        f"{name}/{job_name}: validation step has an event/ref gate")
    jobs = configuration["ci.yml"]["jobs"]
    for job_name in ("test-linux-x64", "test-linux-arm64", "darwin-cross", "windows-native-read-fixtures", "integration", "cli", "kernel", "asan",
                     "validate-mkfs-windows-run", "validate-mkfs-windows", "ci-ok"):
        require(job_name in jobs, f"ci.yml: full-pipeline job {job_name} is missing")
    # Each native Linux architecture is its own job, with its own runner gate.
    # Only a push to main, after the queue validated the tree, skips ARM64.
    require("strategy" not in jobs["test-linux-x64"] and "if" not in jobs["test-linux-x64"],
            "ci.yml: the native x86_64 Linux test must run on every event")
    for job_name in ("test-linux-arm64-gate", "test-linux-arm64"):
        require(jobs[job_name].get("if") == "needs.changes.outputs.code == 'true'",
                f"ci.yml/{job_name}: ARM64 must run only when the planner requests full validation")
    darwin = jobs["darwin-cross"]
    require("if" not in darwin, "ci.yml: the Darwin build must run on every event")
    require(any(step.get("run") == "rustup target add aarch64-apple-darwin"
                for step in darwin["steps"]), "ci.yml: Darwin target installation is missing")
    require(any(step.get("run") == "cargo build --locked --release --features ffi --lib --target aarch64-apple-darwin"
                for step in darwin["steps"]), "ci.yml: Darwin cross-build is missing")
    require("darwin-cross" in jobs["ci-ok"]["needs"], "ci.yml: Darwin build must gate ci-ok")
    changes = jobs["changes"]
    for output in ("code", "mkfs"):
        require(changes["outputs"][output] == "${{ steps.code.outputs.code }}",
                f"ci.yml: {output} must follow the full-pipeline planner")
    planner = next(step for step in changes["steps"] if step.get("id") == "code")
    require(planner["run"] == "bash scripts/ci-plan.sh", "ci.yml: planner is not executed")
    require(planner["env"]["EVENT"] == "${{ github.event_name }}", "ci.yml: planner event is not bound")
    require(planner["env"]["REF"] == "${{ github.ref }}", "ci.yml: planner ref is not bound")


validate(workflows)
rejected = 0
for mutation in ("missing-trigger", "path-filter", "branch-filter", "job-gate", "step-gate",
                 "lifecycle-gate-narrowed", "slate-runner-gate-removed", "windows-filter", "missing-fixtures",
                 "missing-platform", "unplanned-arm-worker", "unplanned-arm-gate",
                 "missing-darwin", "missing-darwin-build", "ungated-darwin"):
    changed = copy.deepcopy(workflows)
    jobs = changed["ci.yml"]["jobs"]
    if mutation == "missing-trigger":
        changed["slate-oracle.yml"]["on"].pop("pull_request")
    elif mutation == "path-filter":
        changed["python-directory-abi.yml"]["on"]["pull_request"] = {"paths": ["src/**"]}
    elif mutation == "branch-filter":
        changed["ci.yml"]["on"]["pull_request"] = {"branches": ["main"]}
    elif mutation == "job-gate":
        jobs["integration"]["if"] = "github.event_name != 'pull_request'"
    elif mutation == "lifecycle-gate-narrowed":
        changed["slate-oracle.yml"]["jobs"]["slate-writes-windows"]["if"] = (
            slate_write_gate + " && github.event_name != 'pull_request'")
    elif mutation == "slate-runner-gate-removed":
        changed["slate-oracle.yml"]["jobs"]["slate-writes-windows-gate"].pop("if")
    elif mutation == "step-gate":
        jobs["test-linux-x64"]["steps"][0]["if"] = "github.event_name != 'pull_request'"
    elif mutation == "windows-filter":
        jobs["changes"]["outputs"]["mkfs"] = "${{ steps.filter.outputs.mkfs }}"
    elif mutation == "missing-fixtures":
        jobs.pop("windows-native-read-fixtures")
    elif mutation == "missing-platform":
        jobs.pop("test-linux-arm64")
    elif mutation == "unplanned-arm-worker":
        jobs["test-linux-arm64"].pop("if")
    elif mutation == "unplanned-arm-gate":
        jobs["test-linux-arm64-gate"]["if"] = "needs.changes.outputs.code != 'false'"
    elif mutation == "missing-darwin":
        jobs.pop("darwin-cross")
    elif mutation == "missing-darwin-build":
        # The build step by what it runs: the memory report, not the build, is last.
        build = next(step for step in jobs["darwin-cross"]["steps"]
                     if step.get("run") == "cargo build --locked --release --features ffi --lib --target aarch64-apple-darwin")
        build["run"] = "echo no build"
    elif mutation == "ungated-darwin":
        jobs["ci-ok"]["needs"].remove("darwin-cross")
    try:
        validate(changed)
    except AssertionError:
        rejected += 1
    else:
        raise AssertionError(f"regression was accepted: {mutation}")

for ref in ("refs/pull/1/merge", "refs/pull/2/merge", "refs/heads/docs-only", "refs/heads/main", ""):
    with tempfile.NamedTemporaryFile() as output:
        environment = dict(os.environ, EVENT="pull_request", REF=ref, GITHUB_OUTPUT=output.name)
        subprocess.run(["bash", str(root / "scripts/ci-plan.sh")], env=environment, check=True,
                       stdout=subprocess.DEVNULL)
        require(Path(output.name).read_text() == "code=true\n", f"PR {ref}: planner is not full")

needs = {name: {"result": "success"} for name in workflows["ci.yml"]["jobs"]["ci-ok"]["needs"]}
environment = dict(os.environ, EVENT="pull_request", REF="refs/pull/1/merge", CODE="true")
command = ["bash", str(root / "scripts/ci-verdict.sh"), "aggregate"]
environment["GATE_NEEDS_JSON"] = json.dumps(needs)
subprocess.run(command, env=environment, check=True, stdout=subprocess.DEVNULL)
for job_name in needs:
    for result in ("skipped", "failure", "cancelled"):
        changed = copy.deepcopy(needs)
        changed[job_name]["result"] = result
        environment["GATE_NEEDS_JSON"] = json.dumps(changed)
        verdict = subprocess.run(command, env=environment, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
        require(verdict.returncode != 0, f"PR gate accepted {job_name}={result}")
        rejected += 1

print(f"full PR pipeline: {len(workflows)} unfiltered workflows, 2 native Linux legs and Darwin build, {rejected} rejected regressions")
PY
