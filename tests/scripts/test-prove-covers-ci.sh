#!/usr/bin/env bash
# Keep the independently reported prove tasks in step with Linux CI.
# Ported from rust-fs-core (tests/scripts/test-prove-covers-ci.sh, PR #524),
# reading every command a listed task runs, the tasks it calls included.
set -euo pipefail
cd "$(dirname "$0")/../.."
python3 - <<'PY'
from pathlib import Path
import re
import shlex
import sys

import yaml


def commands(script):
    return [line.strip() for line in script.replace("\\\n", " ").splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


def raw_tiers(lines):
    pattern = (r"(?:^|[;&|]\s*)(?:bash\s+)?("
               r"(?:cargo\s+(?:\+\S+\s+)?(?:build|check|clippy|doc|fmt|nextest|run|test)\b"
               r"|(?:[.\w/-]+/)?scripts/(?:check[\w-]*|test[\w-]*|tier)\.sh\b"
               r"|python3\s+(?:-m\s+unittest\s+(?:-v\s+)?)?(?:scripts|tests)/[\w/.-]+\.py\b)"
               r"[^;&|]*)")
    return {" ".join(command.split())
            for line in lines for command in re.findall(pattern, line)}


tasks = yaml.safe_load(Path("chores.yml").read_text())["tasks"]
jobs = yaml.safe_load(Path(".github/workflows/ci.yml").read_text())["jobs"]
runner = "bash scripts/prove.sh "
calls = [cmd for cmd in tasks.get("prove", {}).get("cmds", [])
         if isinstance(cmd, str) and cmd.startswith(runner)]
if len(calls) != 1:
    sys.exit("prove must call the shared runner once")

args = iter(shlex.split(calls[0][len(runner):]))
excluded, listed = set(), []
for arg in args:
    if arg == "--not-covered":
        name, _, reason = next(args, "").partition(": ")
        if listed or not name or not reason.strip():
            sys.exit("prove must name its exclusions and reasons before its tiers")
        excluded.add(name)
    else:
        listed.append(arg)
unknown = set(listed) - tasks.keys()
if not listed or unknown or len(listed) != len(set(listed)):
    sys.exit(f"prove must list distinct existing tasks (unknown: {sorted(unknown)})")

# Each listed task is reported on its own; the tasks it calls (`task:`) are
# part of its verdict, so follow them, and every command line of each counts.
reached, local_raw = set(), set()
pending = list(listed)
while pending:
    task = pending.pop()
    if task in reached or task not in tasks:
        continue
    reached.add(task)
    for cmd in tasks[task].get("cmds", []):
        if isinstance(cmd, dict) and "task" in cmd:
            pending.append(cmd["task"])
            continue
        lines = commands(cmd["cmd"] if isinstance(cmd, dict) else cmd)
        local_raw.update(raw_tiers(lines))
        pending.extend(re.findall(r'"\{\{\.CHORE_EXE\}\}"\s+([\w:-]+)', "\n".join(lines)))

job_lines = {
    name: [line for step in job.get("steps", []) for line in commands(step.get("run", ""))]
    for name, job in jobs.items()
}
gaps = []
for name, job in jobs.items():
    lines = job_lines[name]
    # The runner a gate picks, not the words of the expression naming the gate.
    runs_on = str(job.get("runs-on", ""))
    labels = re.sub(r"\$\{\{.*?\}\}", "", runs_on)
    gate = re.search(r"needs\.([\w-]+)\.outputs\.runner", runs_on)
    if gate:
        labels += " " + " ".join(job_lines[gate[1]])

    if name.endswith("-gate") and any(line.startswith("runner-gate pick ") for line in lines):
        omission = "*-gate"
    elif name in {"changes", "ci-ok"} or re.search(r"\b(?:macos|windows)-", labels):
        omission = name
    else:
        omission = name if re.search(r"\blinux-arm64\b", labels) else None
        # A Linux job named --not-covered with a reason (cache upkeep, a
        # verdict over another job) is not a tier, and is not one here.
        if omission is None and name in excluded:
            continue
        # Sibling checkout and other GitHub runner setup precede the local tiers.
        required = {task for line in lines for task in
                    re.findall(r"(?<![\w.-])chore\s+([\w:-]+)", re.sub(r"\s#.*", "", line))
                    if not line.startswith("echo ")} - {"siblings", "linux:down"}
        raw = raw_tiers(lines)
        for command in sorted((required - reached) | (raw - local_raw)):
            gaps.append(f"job {name}: prove does not run {command}")
        if not (required or raw):
            gaps.append(f"job {name}: no matching Linux tier")

    if omission and omission not in excluded:
        gaps.append(f"job {name}: list {omission!r} as --not-covered with a reason")

if gaps:
    sys.exit("\n".join(gaps))
print("PASS  prove covers the Linux CI tiers")
PY
