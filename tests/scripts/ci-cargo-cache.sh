#!/usr/bin/env bash
# CI's Cargo caches have one writer per key and hold dependencies only (#1439).
#
# Before this, every job saved its own `target/`, test programs included, from a
# pull request ref: about 6.15 GB a run against a 10 GB repository limit, so
# the caches evicted each other, `main` held none to inherit, and two jobs
# raced for one key. So, in ci.yml:
#
#   - only the main-only `cargo-cache` job saves a Cargo cache;
#   - every other job restores, with the same paths and the same key, so no
#     job restores a key nothing saves;
#   - `cargo-cache` removes this crate's own artifacts before it saves;
#   - the kernel job restores the Vagrant box that `box-cache` saves;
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

jobs = yaml.load((Path(sys.argv[1]) / ".github/workflows/ci.yml").read_text(),
                 Loader=yaml.BaseLoader)["jobs"]
PATHS = ["~/.cargo/registry", "~/.cargo/git", "target"]
KEY = ("cargo-deps-${{ runner.os }}-${{ runner.arch }}-"
       "${{ hashFiles('Cargo.lock', 'Cargo.toml', 'rust-toolchain.toml') }}")
PREFIX = "cargo-deps-${{ runner.os }}-${{ runner.arch }}-"
MAIN_ONLY = "github.event_name == 'push' && github.ref == 'refs/heads/main'"
# These restore a cache; a job dropped from the list would build cold unnoticed.
# integration, cli and kernel restored keys nothing saved until #1592, so they
# always built cold.
READERS = ("readonly-file-name", "test-linux-x64", "test-linux-arm64",
           "windows-native-read-fixtures", "windows-4kn-fixture", "asan",
           "semver", "integration", "cli", "kernel")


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
    ready_pr = "github.event_name != 'pull_request' || !github.event.pull_request.draft"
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

    box = [s for s in jobs["kernel"]["steps"]
           if "~/.vagrant.d/boxes" in paths(s)]
    require(len(box) == 1 and action(box[0]) == "actions/cache/restore",
            "kernel restores the Vagrant box and leaves saving to box-cache")


validate(jobs)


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
    "unsaved key": lambda j: cache_step(j, "kernel", "actions/cache/restore")["with"].update(
        key="Linux-X64-kernel-cargo-registry"),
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

print(f"ci cargo cache: one writer, {len(READERS)} restoring jobs, {len(mutations)} rejected regressions")
PY
