#!/usr/bin/env python3
"""Run what `cargo test` runs, one target at a time, deleting each test program after it runs.

usage: cargo-test-each.py [--ignored-log FILE] -- cargo test CARGO_ARGS... [-- TEST_ARGS...]

`cargo test` over the whole package builds every test program first and only
then runs them, so all of them sit in target/ at once. With about 240
integration tests, each a separate executable that links the whole crate, that
is several gigabytes, and the CI runner loses its pod to ephemeral-storage
pressure before the suite ends. This runs the same targets, with the same
arguments and the same environment, but builds, runs and deletes them one at a
time. The shared work -- the dependencies, the library's rlib, the package's
binaries that integration tests reach through CARGO_BIN_EXE_* -- is built once
and kept, so nothing is compiled twice.

WHAT RUNS IS WHAT `cargo test` RUNS. The selection follows cargo's default for
`cargo test` with no target flags:

  * the library's unit tests, when the library has `test = true`;
  * each binary's unit tests, when the binary has `test = true`;
  * every integration test;
  * each example and bench with `test = true`, run as a test;
  * each example without it, built (not run), as `cargo test` does to prove
    that examples compile;
  * the library's doctests, when it has `doctest = true`;

and any target whose `required-features` the given features do not enable is
left out, exactly as cargo leaves it out. Each test target is run by cargo
itself (`cargo test CARGO_ARGS --test NAME -- TEST_ARGS`), so the working
directory, CARGO_* variables and library paths are cargo's, not a copy of
them. The output is cargo's: a `Running` line per program and its test
results, which is what the executed-test floors read.

Target selection flags (--lib, --test, --workspace, ...) are refused: this
replaces a whole-package run and nothing else.

--no-fail-fast behaves as it does for cargo: every target runs, and the exit
status is non-zero if any failed. Without it, the first failure stops the run.

--ignored-log FILE also runs each target with `--ignored` while its program
still exists, appending that output to FILE and never affecting the exit
status. It replaces a second whole-package `cargo test -- --ignored`, which
would build every program a second time.

This would serve every rust-fs driver. It lives here until it moves to
rust-fs-core.
"""

import json
import os
import pathlib
import subprocess
import sys

LIB_KINDS = {"lib", "rlib", "dylib", "staticlib", "cdylib", "proc-macro"}
SELECTION_FLAGS = {
    "--lib", "--bin", "--bins", "--test", "--tests", "--example", "--examples",
    "--bench", "--benches", "--all-targets", "--doc", "-p", "--package",
    "--workspace", "--all", "--exclude", "--no-run",
}
# Flags `cargo test` takes and `cargo build` refuses.
TEST_ONLY_FLAGS = {"--no-fail-fast"}
# Flags that take a value as the next argument, so the value is not mistaken
# for a flag of its own.
VALUE_FLAGS = {
    "--features", "-F", "--profile", "--target", "--target-dir",
    "--manifest-path", "-j", "--jobs", "--color", "--config", "-Z",
    "--message-format", "--lockfile-path",
}


def die(message):
    print(f"cargo-test-each: {message}", file=sys.stderr, flush=True)
    sys.exit(2)


def parse(argv):
    ignored_log = None
    while argv and argv[0] != "--":
        if argv[0] == "--ignored-log" and len(argv) > 1:
            ignored_log = argv[1]
            argv = argv[2:]
        else:
            die(f"unknown argument '{argv[0]}'")
    if argv[:3] != ["--", "cargo", "test"]:
        die("usage: cargo-test-each.py [--ignored-log FILE] -- cargo test CARGO_ARGS... [-- TEST_ARGS...]")
    rest = argv[3:]
    if "--" in rest:
        split = rest.index("--")
        cargo_args, test_args = rest[:split], rest[split + 1:]
    else:
        cargo_args, test_args = rest, []
    return ignored_log, cargo_args, test_args


def features_of(cargo_args):
    """The feature names the arguments ask for, and whether default is on."""
    asked, default, everything = set(), True, False
    i = 0
    while i < len(cargo_args):
        arg = cargo_args[i]
        name = arg.split("=", 1)[0]
        if name in SELECTION_FLAGS:
            die(f"'{arg}' selects targets; this runs the whole package's tests and nothing else")
        if arg in ("--features", "-F"):
            i += 1
            if i == len(cargo_args):
                die(f"'{arg}' needs a value")
            value = cargo_args[i]
        elif arg.startswith("--features="):
            value = arg.split("=", 1)[1]
        elif arg.startswith("-F") and len(arg) > 2:
            value = arg[2:]
        else:
            value = None
            if arg == "--no-default-features":
                default = False
            elif arg == "--all-features":
                everything = True
            elif arg in VALUE_FLAGS:
                i += 1
        if value is not None:
            asked.update(f for f in value.replace(",", " ").split() if f)
        i += 1
    return asked, default, everything


def value_of(cargo_args, flag):
    for i, arg in enumerate(cargo_args):
        if arg == flag and i + 1 < len(cargo_args):
            return cargo_args[i + 1]
        if arg.startswith(flag + "="):
            return arg.split("=", 1)[1]
    return None


def package(cargo_args):
    command = ["cargo", "metadata", "--no-deps", "--format-version", "1"]
    for flag in ("--manifest-path",):
        value = value_of(cargo_args, flag)
        if value is not None:
            command += [flag, value]
    if "--locked" in cargo_args:
        command.append("--locked")
    result = subprocess.run(command, stdout=subprocess.PIPE, check=False)
    if result.returncode != 0:
        die(f"{' '.join(command)} failed (exit {result.returncode})")
    metadata = json.loads(result.stdout)
    manifest = value_of(cargo_args, "--manifest-path") or "Cargo.toml"
    manifest = str(pathlib.Path(manifest).resolve())
    for candidate in metadata["packages"]:
        if str(pathlib.Path(candidate["manifest_path"]).resolve()) == manifest:
            return candidate
    die(f"no package has the manifest {manifest}")


def enabled_features(pkg, cargo_args):
    asked, default, everything = features_of(cargo_args)
    table = pkg.get("features", {})
    if everything:
        return set(table)
    own = {f.split("/", 1)[1] if f.startswith(pkg["name"] + "/") else f for f in asked}
    pending = list(own | ({"default"} if default and "default" in table else set()))
    enabled = set()
    while pending:
        feature = pending.pop()
        if feature in enabled:
            continue
        enabled.add(feature)
        for implied in table.get(feature, []):
            if implied in table:
                pending.append(implied)
    return enabled


def plan(pkg, enabled):
    """(selector, kind, name, mode) for every unit `cargo test` would build, in cargo's order."""
    units = {"lib": [], "bin": [], "test": [], "example": [], "bench": []}
    doctest = False
    for target in pkg["targets"]:
        if not set(target.get("required-features", [])) <= enabled:
            continue
        kinds = target["kind"]
        name = target["name"]
        if LIB_KINDS & set(kinds):
            if target.get("test", True):
                units["lib"].append(("--lib", "lib", name, "test"))
            doctest = doctest or target.get("doctest", False)
        elif "bin" in kinds:
            if target.get("test", True):
                units["bin"].append(("--bin", "bin", name, "test"))
        elif "test" in kinds:
            units["test"].append(("--test", "test", name, "test"))
        elif "example" in kinds:
            mode = "test" if target.get("test", False) else "build"
            units["example"].append(("--example", "example", name, mode))
        elif "bench" in kinds:
            if target.get("test", False):
                units["bench"].append(("--bench", "bench", name, "test"))
    ordered = []
    for kind in ("lib", "bin", "test", "example", "bench"):
        ordered += sorted(units[kind], key=lambda unit: unit[2])
    if doctest:
        ordered.append(("--doc", "doc", "", "test"))
    return ordered


def selector_args(selector, name):
    return [selector] if selector in ("--lib", "--doc") else [selector, name]


def artifacts(cargo_args, selector, name, mode):
    """The files the unit wrote, read from cargo's own report of a fresh build."""
    if mode == "test":
        command = ["cargo", "test", "--no-run"] + cargo_args
    else:
        command = ["cargo", "build"] + [a for a in cargo_args if a not in TEST_ONLY_FLAGS]
    command += ["--quiet", "--message-format=json"] + selector_args(selector, name)
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False)
    paths = set()
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if message.get("reason") != "compiler-artifact":
            continue
        target = message["target"]
        kinds = LIB_KINDS if selector == "--lib" else {selector.lstrip("-")}
        if target["name"] != name or not kinds & set(target["kind"]):
            continue
        if bool(message["profile"]["test"]) != (mode == "test"):
            continue
        if message.get("executable"):
            paths.add(message["executable"])
            paths.update(message.get("filenames", []))
    return paths


def delete(paths):
    for raw in paths:
        path = pathlib.Path(raw)
        stem = path.with_suffix("") if path.suffix == ".exe" else path
        for victim in (path, stem.with_name(stem.name + ".d"), stem.with_name(stem.name + ".pdb"),
                       stem.with_name(stem.name + ".dwp"), path.with_name(path.name + ".dSYM")):
            if victim.is_dir() and not victim.is_symlink():
                for root, dirs, files in os.walk(victim, topdown=False):
                    for f in files:
                        os.unlink(os.path.join(root, f))
                    for d in dirs:
                        os.rmdir(os.path.join(root, d))
                victim.rmdir()
            elif victim.exists() or victim.is_symlink():
                victim.unlink()


def main():
    ignored_log, cargo_args, test_args = parse(sys.argv[1:])
    pkg = package(cargo_args)
    units = plan(pkg, enabled_features(pkg, cargo_args))
    if not units:
        die("the package has no test targets for these features")
    if ignored_log is not None:
        pathlib.Path(ignored_log).parent.mkdir(parents=True, exist_ok=True)
        open(ignored_log, "wb").close()
    keep_going = "--no-fail-fast" in cargo_args
    build_args = [a for a in cargo_args if a not in TEST_ONLY_FLAGS]
    failed = []
    for selector, kind, name, mode in units:
        label = f"{kind} {name}".strip()
        sys.stdout.flush()
        if mode == "test":
            status = subprocess.call(["cargo", "test"] + cargo_args + selector_args(selector, name)
                                     + ["--"] + test_args)
            if ignored_log is not None:
                with open(ignored_log, "ab") as log:
                    subprocess.call(["cargo", "test"] + cargo_args + selector_args(selector, name)
                                    + ["--", "--ignored"] + test_args,
                                    stdout=log, stderr=subprocess.STDOUT)
        else:
            status = subprocess.call(["cargo", "build"] + build_args + selector_args(selector, name))
        if kind != "doc":
            delete(artifacts(cargo_args, selector, name, mode))
        if status != 0:
            failed.append(f"{label} (exit {status})")
            if not keep_going:
                break
    if failed:
        print(f"cargo-test-each: {len(failed)} target(s) failed: {', '.join(failed)}",
              file=sys.stderr, flush=True)
        return 101
    return 0


if __name__ == "__main__":
    sys.exit(main())
