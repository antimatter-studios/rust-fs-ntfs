#!/usr/bin/env bash
# A draft labelled `run-pipeline:true` runs the full pipeline, when the label is
# added and on every push; a draft without it takes no runner for a pipeline job,
# and its ci-ok FAILS, never skips, because GitHub accepts a skipped required
# check (#1666).
#
# This evaluates the workflows' own expressions for each event rather than
# matching their text: which jobs start, which runs share a concurrency group,
# what ci-ok is called and what its verdict step answers.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
python3 - "$ROOT" <<'PY'
import json
import os
from pathlib import Path
import re
import subprocess
import sys

try:
    import yaml
except ImportError:
    raise SystemExit("run-pipeline-label: PyYAML is required; install it before chore test:scripts")

root = Path(sys.argv[1])
LABEL = "run-pipeline:true"
TOKEN = re.compile(r"\s*(?:('(?:[^']|'')*')|(&&|\|\||==|!=|[!(),])|([A-Za-z_][\w.*-]*)|(\d+))")


class Expression:
    """The part of GitHub's expression language these workflows use."""

    def __init__(self, text, context):
        self.context, self.tokens, at = context, [], 0
        text = text.strip()
        while at < len(text):
            match = TOKEN.match(text, at)
            if not match:
                raise SystemExit(f"run-pipeline-label: cannot read expression at {text[at:]!r}")
            self.tokens.append(match.groups())
            at = match.end()

    def value(self):
        result = self.either()
        if self.tokens:
            raise SystemExit(f"run-pipeline-label: trailing tokens {self.tokens!r}")
        return result

    def take(self, *operators):
        if self.tokens and self.tokens[0][1] in operators:
            return self.tokens.pop(0)[1]
        return None

    def either(self):
        left = self.both()
        while self.take("||"):
            right = self.both()
            left = left or right
        return left

    def both(self):
        left = self.compared()
        while self.take("&&"):
            right = self.compared()
            left = left and right
        return left

    def compared(self):
        left = self.single()
        while operator := self.take("==", "!="):
            right = self.single()
            same = (left or "") == (right or "")
            left = same if operator == "==" else not same
        return left

    def single(self):
        if self.take("!"):
            return not self.single()
        if self.take("("):
            result = self.either()
            assert self.take(")"), "unbalanced expression"
            return result
        text, _, name, number = self.tokens.pop(0)
        if text is not None:
            return text[1:-1].replace("''", "'")
        if number is not None:
            return int(number)
        if self.take("("):
            arguments = []
            while not self.take(")"):
                arguments.append(self.either())
                self.take(",")
            return self.call(name, arguments)
        return self.lookup(name)

    def call(self, name, arguments):
        if name == "always":
            return True
        if name == "cancelled":
            return False
        if name == "startsWith":
            return (arguments[0] or "").startswith(arguments[1])
        if name == "contains":
            return arguments[1] in (arguments[0] or [])
        if name == "format":
            return arguments[0].format(*arguments[1:])
        raise SystemExit(f"run-pipeline-label: unknown function {name}")

    def lookup(self, name):
        value = self.context
        parts = name.split(".")
        for i, part in enumerate(parts):
            if part == "*":
                return [item.get(parts[i + 1]) for item in value or []]
            value = value.get(part) if isinstance(value, dict) else None
        return value


def evaluate(text, context):
    return Expression(text, context).value()


def fill(text, context):
    """A string holding ${{ }} parts, as GitHub renders it."""
    def render(match):
        value = evaluate(match.group(1), context)
        return {True: "true", False: "false", None: ""}.get(value, value if isinstance(value, str) else str(value))
    return re.sub(r"\$\{\{(.*?)\}\}", render, text, flags=re.S)


def condition(text, context):
    match = re.fullmatch(r"\$\{\{(.*)\}\}", text.strip(), re.S)
    return bool(evaluate(match.group(1) if match else text, context))


run_ids = iter(range(1000, 100000))


def pull_request(action, draft, labels=(), label=None, title="fix: x", head="fix/x"):
    event = {"action": action, "pull_request": {
        "number": 7, "draft": draft, "title": title, "labels": [{"name": n} for n in labels]}}
    if label:
        event["label"] = {"name": label}
    return {"github": {"workflow": "W", "event_name": "pull_request", "head_ref": head,
                       "ref": "refs/pull/7/merge", "run_id": next(run_ids), "event": event}}


def other(name):
    return {"github": {"workflow": "W", "event_name": name, "ref": "refs/heads/main",
                       "run_id": next(run_ids), "event": {}}}


# What each event's run must do: "works", "held" (a draft without the label) or
# "ignored" (started by a label that decides nothing).
CASES = {
    "a labelled draft is opened": ("works", pull_request("opened", True, [LABEL])),
    "a labelled draft is pushed": ("works", pull_request("synchronize", True, ["claimed", LABEL])),
    "a labelled draft is reopened": ("works", pull_request("reopened", True, [LABEL])),
    "a draft gets the label": ("works", pull_request("labeled", True, [LABEL], LABEL)),
    "a labelled pull request becomes a draft": ("works", pull_request("converted_to_draft", True, [LABEL])),
    "a ready pull request is pushed": ("works", pull_request("synchronize", False)),
    "a draft is marked ready": ("works", pull_request("ready_for_review", False)),
    "a merge group": ("works", other("merge_group")),
    "a manual run": ("works", other("workflow_dispatch")),
    "a push": ("works", other("push")),
    "a draft is opened": ("held", pull_request("opened", True)),
    "a draft is pushed": ("held", pull_request("synchronize", True, ["claimed"])),
    "a pull request becomes a draft": ("held", pull_request("converted_to_draft", True)),
    "a draft gets another label": ("ignored", pull_request("labeled", True, ["claimed"], "claimed")),
    "a labelled draft gets another label": ("ignored", pull_request("labeled", True, [LABEL, "claimed"], "claimed")),
    "a ready pull request gets another label": ("ignored", pull_request("labeled", False, ["claimed"], "claimed")),
}

failures = []
checks = 0


def check(passed, message):
    global checks
    checks += 1
    if not passed:
        failures.append(message)


def listed(value):
    return [] if value is None else [value] if isinstance(value, str) else list(value)


def started(jobs, context):
    """The jobs that do not skip, taking every job that starts as succeeding."""
    state = {}

    def starts(name):
        if name not in state:
            job, needs = jobs[name], [starts(n) for n in listed(jobs[name].get("needs"))]
            text = job.get("if", "")
            # Without always() or cancelled() a condition has an implicit success().
            free = re.search(r"\b(?:always|cancelled)\(\)", text)
            plan = dict(context, needs={n: {"outputs": {"code": "true", "mkfs": "true", "writes": "true"}}
                                        if state[n] else {"outputs": {}} for n in listed(job.get("needs"))})
            state[name] = bool((free or all(needs)) and (not text or condition(text, plan)))
        return state[name]

    return {name for name in jobs if starts(name)}


def grouping(workflow, context):
    concurrency = workflow["concurrency"]
    return (fill(concurrency["group"], context), fill(concurrency["cancel-in-progress"], context) == "true")


checked = []
for path in sorted((root / ".github/workflows").glob("*.yml")):
    workflow = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
    triggers = workflow.get("on", {})
    if "pull_request" not in triggers or listed((triggers["pull_request"] or {}).get("types")) == ["closed"]:
        continue
    checked.append(path.name)
    where, jobs = path.name, workflow["jobs"]
    check("labeled" in triggers["pull_request"]["types"], f"{where}: adding a label starts no run")

    ready = started(jobs, pull_request("synchronize", False))
    check(ready, f"{where}: a ready pull request starts no job")
    for name, (kind, context) in CASES.items():
        running = started(jobs, context) - {"ci-ok"}
        if kind != "works":
            check(not running, f"{where}: {name}, and {len(running)} pipeline jobs start")
        elif context["github"]["event_name"] == "pull_request":
            check(running == ready - {"ci-ok"},
                  f"{where}: {name}, and {len(running)} of {len(ready - {'ci-ok'})} pipeline jobs start")

    # Which runs share a group. The newer push of a labelled draft cancels the
    # older run; a run that does no work shares a group with nothing, except the
    # conversion to draft, which exists to stop the ready run (#1564).
    shared = grouping(workflow, CASES["a ready pull request is pushed"][1])
    check(shared[1], f"{where}: a push to a ready pull request does not cancel its older run")
    for name, (kind, context) in CASES.items():
        if context["github"]["event_name"] != "pull_request":
            continue
        group, cancels = grouping(workflow, context)
        if kind == "works" or context["github"]["event"]["action"] == "converted_to_draft":
            check((group, cancels) == shared, f"{where}: {name}, and its run does not replace the older one")
        else:
            check(group != shared[0] and not cancels, f"{where}: {name}, and its run can cancel one that works")
    red = [grouping(workflow, pull_request("synchronize", True, [LABEL], title="red: x")) for _ in range(2)]
    check(red[0][0] != red[1][0] and not red[0][1], f"{where}: a labelled red: run can be cancelled")

check("ci.yml" in checked, "ci.yml was not checked")

# ci-ok: it always reports, under its own name unless the run decides nothing,
# and its verdict step fails for a draft that was held back.
job = yaml.load((root / ".github/workflows/ci.yml").read_text(), Loader=yaml.BaseLoader)["jobs"]
ci_ok = job["ci-ok"]
verdict = [s for s in ci_ok["steps"] if "ci-verdict.sh aggregate" in s.get("run", "")]
check(len(verdict) == 1 and "if" not in verdict[0], "ci-ok has not one unconditional verdict step")
for name, (kind, context) in CASES.items():
    if context["github"]["event_name"] == "push":
        continue
    running = started(job, context)
    check("ci-ok" in running, f"ci-ok: {name}, and it is skipped, which GitHub accepts")
    shown = fill(ci_ok["name"], context)
    check((shown == "ci-ok") == (kind != "ignored"), f"ci-ok: {name}, and it reports as {shown!r}")
    for result in ("success", "failure"):
        needs = {n: {"result": result if n in running else "skipped", "outputs": {}} for n in ci_ok["needs"]}
        if "changes" in running:
            needs["changes"]["outputs"] = {"code": "true", "mkfs": "true"}
        environment = dict(os.environ)
        for key, text in verdict[0]["env"].items():
            environment[key] = json.dumps(needs) if "toJSON(needs)" in text else fill(text, dict(context, needs=needs))
        answer = subprocess.run(["bash", "-c", verdict[0]["run"]], cwd=root, env=environment,
                                capture_output=True, text=True)
        want = kind == "ignored" or (kind == "works" and result == "success")
        check((answer.returncode == 0) == want,
              f"ci-ok: {name}, its jobs {'end in ' + result if kind == 'works' else 'are skipped'}, "
              f"and the verdict exits {answer.returncode}")
        if kind == "held":
            check(LABEL in answer.stdout + answer.stderr, f"ci-ok: {name}, and the failure does not name the label")

if failures:
    raise SystemExit(f"run-pipeline-label: {len(failures)} of {checks} checks failed:\n  " + "\n  ".join(failures))
print(f"run-pipeline-label.sh: all checks passed ({checks} checks, {len(checked)} workflows)")
PY
