#!/usr/bin/env bash
# CI's Cargo caches have one writer per key and hold dependencies only (#1439).
#
# Before this, every job saved its own `target/`, test programs included, from a
# pull request ref: about 6.15 GB a run against a 10 GB repository limit, so
# the caches evicted each other, `main` held none to inherit, and two jobs
# raced for one key. So, in ci.yml:
#
#   - only the main-only `cargo-cache` job saves the compiled dependencies;
#   - integration and CLI restore that same archive, with the same key;
#   - `cargo-cache` removes this crate's own artifacts before it saves;
#   - the kernel job restores only Cargo's registry and Git dependencies
#     from a separate main-only writer;
#   - no job runs one identical step twice.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
python3 - "$ROOT" <<'PY'
import copy
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    raise SystemExit("ci-cargo-cache: PyYAML is required; install it before chore test:scripts")

workflows = Path(sys.argv[1]) / ".github/workflows"
jobs = yaml.load((workflows / "ci.yml").read_text(), Loader=yaml.BaseLoader)["jobs"]
PATHS = ["~/.cargo/registry", "~/.cargo/git", "target"]
PREFIX = "cargo-deps-${{ runner.os }}-${{ runner.arch }}-"
REGISTRY_PREFIX = "cargo-registry-${{ runner.os }}-${{ runner.arch }}-"
HASH = "${{ hashFiles('Cargo.lock', 'Cargo.toml', 'rust-toolchain.toml') }}"
KEY = PREFIX + HASH
REGISTRY_KEY = REGISTRY_PREFIX + HASH
MAIN_ONLY = "github.event_name == 'push' && github.ref == 'refs/heads/main'"
# These restore a cache; a job dropped from the list would build cold unnoticed.
# integration and cli restored keys nothing saved until #1592.
READERS = ("readonly-file-name", "test-linux-x64", "test-linux-arm64",
           "windows-native-read-fixtures", "windows-4kn-fixture", "asan",
           "semver", "integration", "cli")


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def action(step):
    return step.get("uses", "").split("@")[0]


def paths(step):
    return step.get("with", {}).get("path", "").split()


def validate(jobs):
    readers = set()
    for name, job in jobs.items():
        seen = []
        for step in job.get("steps", []):
            if "run" in step:
                body = (step.get("name"), step["run"], step.get("if"))
                require("cargo test" not in step["run"] or body not in seen,
                        f"{name}: the step {step.get('name')!r} runs twice")
                seen.append(body)
            kind = action(step)
            if kind.startswith("actions/cache") and step.get("with", {}).get("key") == REGISTRY_KEY:
                require(name == "kernel" and kind == "actions/cache/restore",
                        f"{name}: only kernel restores the registry-only cache in ci.yml")
            if not kind.startswith("actions/cache") or "target" not in paths(step):
                continue
            require(paths(step) == PATHS, f"{name}: Cargo cache paths differ: {paths(step)}")
            require(step["with"].get("key") == KEY, f"{name}: Cargo cache key differs")
            if name == "cargo-cache":
                require(kind in ("actions/cache/restore", "actions/cache/save"),
                        f"{name}: restores and saves are separate steps")
                continue
            require(kind == "actions/cache/restore",
                    f"{name}: only cargo-cache may save a Cargo cache, not {kind}")
            require(step["with"].get("restore-keys", "").strip() == PREFIX,
                    f"{name}: a lockfile change must still restore the nearest cache")
            readers.add(name)
    require(readers == set(READERS), f"Cargo cache readers differ: {sorted(readers)}")

    require("cargo-cache" in jobs, "the main-only cargo-cache job is missing")
    seed = jobs["cargo-cache"]
    ready_pr = "github.event_name != 'pull_request' || ((!github.event.pull_request.draft || contains(github.event.pull_request.labels.*.name, 'run-pipeline:true')) && (github.event.action != 'labeled' || github.event.label.name == 'run-pipeline:true'))"
    require(seed.get("if") == MAIN_ONLY, "cargo-cache: must run only on a push to main")
    require(jobs["cargo-cache-gate"].get("if") == f"({ready_pr}) && ({MAIN_ONLY})",
            "cargo-cache-gate: must run only on a push to main and share the draft guard")
    require(set(seed["strategy"]["matrix"]["os"]) == {"linux-x64", "linux-arm64", "windows-x64"},
            "cargo-cache must seed every platform that restores")
    steps = seed["steps"]
    saves = [i for i, s in enumerate(steps) if action(s) == "actions/cache/save"]
    require(len(saves) == 1, "cargo-cache saves exactly once")
    runs = [(i, line.strip()) for i, s in enumerate(steps)
            for line in s.get("run", "").splitlines()]
    builds = [line for _, line in runs if line.startswith("cargo test ")]
    require(builds and all("--lib" in b and "--no-run" in b for b in builds),
            "cargo-cache builds no integration test programs and runs no tests")
    cleans = [(i, line) for i, line in runs
              if line.startswith("cargo clean ") and "-p rust-fs-ntfs" in line]
    require(any("--profile test-opt" in line for _, line in cleans)
            and any("--profile" not in line for _, line in cleans),
            "cargo-cache must remove the crate's own artifacts in both profiles")
    require(all(i < saves[0] for i, _ in cleans), "cargo-cache must clean before it saves")
    require("cargo-cache" not in jobs["ci-ok"]["needs"], "cargo-cache must not lengthen the queue")

    kernel_cache = [s for s in jobs["kernel"]["steps"] if action(s).startswith("actions/cache")]
    require(len(kernel_cache) == 1 and action(kernel_cache[0]) == "actions/cache/restore"
            and paths(kernel_cache[0]) == PATHS[:2],
            "kernel restores only the Cargo registry and Git dependencies")
    require(kernel_cache[0]["with"].get("key") == REGISTRY_KEY,
            "kernel must restore the registry key that main seeds")
    require(kernel_cache[0]["with"].get("restore-keys", "").strip() == REGISTRY_PREFIX,
            "kernel must be able to restore a registry cache when the lockfile changes")


def validate_registry_seed(workflow):
    require(workflow.get("on") == {"push": {"branches": ["main"]}},
            "the registry-only cache is seeded only on pushes to main")
    cache_steps = [step for job in workflow["jobs"].values() for step in job["steps"]
                   if action(step).startswith("actions/cache")]
    require([action(step) for step in cache_steps] == ["actions/cache/restore", "actions/cache/save"],
            "the registry-only seed restores and saves once each")
    restore, save = cache_steps
    require(all(paths(step) == PATHS[:2] and step["with"].get("key") == REGISTRY_KEY
                for step in cache_steps),
            "the seed and kernel must share the same registry-only archive")
    require(restore["with"].get("restore-keys", "").strip() == REGISTRY_PREFIX,
            "the registry seed must reuse earlier entries when the lockfile changes")
    require(save.get("if") == f"steps.{restore['id']}.outputs.cache-hit != 'true'",
            "the registry seed must save only when the exact key is absent")


validate(jobs)
seed_path = workflows / "cargo-registry-cache.yml"
require(seed_path.is_file(), "the main-only registry cache seed is missing")
registry_seed = yaml.load(seed_path.read_text(), Loader=yaml.BaseLoader)
validate_registry_seed(registry_seed)


def cache_step(jobs, name, kind):
    return next(s for s in jobs[name]["steps"]
                if action(s) == kind and "target" in paths(s))


mutations = {
    "second writer": lambda j: cache_step(j, "test-linux-x64", "actions/cache/restore").update(
        uses="actions/cache@v4"),
    "own key": lambda j: cache_step(j, "readonly-file-name", "actions/cache/restore")["with"].update(key="cli"),
    "ungated seed": lambda j: j["cargo-cache"].pop("if"),
    "no clean": lambda j: j["cargo-cache"].update(steps=[
        s for s in j["cargo-cache"]["steps"] if "cargo clean" not in s.get("run", "")]),
    "lost reader": lambda j: j["semver"].update(steps=[
        s for s in j["semver"]["steps"] if "target" not in paths(s)]),
    "unsaved key": lambda j: cache_step(j, "integration", "actions/cache/restore")["with"].update(
        key="Linux-cargo-integration-registry"),
    "unsaved kernel key": lambda j: next(
        s for s in j["kernel"]["steps"] if action(s) == "actions/cache/restore"
    )["with"].update(key="Linux-X64-kernel-cargo-registry"),
    "repeated step": lambda j: j["test-linux-x64"]["steps"].extend(
        [{"name": "twice", "run": "cargo test"}] * 2),
}
for label, mutate in mutations.items():
    changed = copy.deepcopy(jobs)
    mutate(changed)
    try:
        validate(changed)
    except AssertionError:
        continue
    raise AssertionError(f"regression was accepted: {label}")

bad_seed = copy.deepcopy(registry_seed)
bad_seed["on"]["push"]["branches"].append("release")
try:
    validate_registry_seed(bad_seed)
except AssertionError:
    pass
else:
    raise AssertionError("regression was accepted: registry seed outside main")

print(f"ci cargo cache: one writer per key, {len(READERS) + 1} restoring jobs, "
      f"{len(mutations) + 1} rejected regressions")
PY
