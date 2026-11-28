#!/usr/bin/env bash
# scripts/cargo-test-each.py runs what a whole-package `cargo test` runs, one
# target at a time, and deletes each test program after it ran.
#
# Driven against a stand-in `cargo` on PATH, so nothing is compiled: the
# stand-in answers `cargo metadata` with a package of every kind of target,
# "builds" a test program by writing its file, and reports artifacts the way
# cargo's JSON does. Requires:
#
#   * the selection is cargo's default: the lib, binaries and examples with
#     `test = true`, every integration test, the doctests; an example without
#     `test = true` is built and not run; a bench without it is left out;
#   * a target whose required-features are not enabled is left out, and one
#     enabled through a feature that implies it is kept;
#   * each target runs through `cargo test` with the given arguments and the
#     test arguments after `--`;
#   * no two test programs exist at once, none is left at the end, and the
#     package's plain binary (CARGO_BIN_EXE_*) is kept;
#   * --no-fail-fast runs every target past a failure and still fails; without
#     it the first failure stops the run;
#   * --ignored-log gets each target's `--ignored` run, and the run's own
#     output does not;
#   * a target selection flag is refused.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
pass=0
fail=0
ok()  { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); printf 'FAIL cargo-test-each: %s\n' "$*"; }

sandbox="$(mktemp -d)"
trap 'rm -rf "$sandbox"' EXIT
mkdir -p "$sandbox/bin" "$sandbox/pkg"
: > "$sandbox/pkg/Cargo.toml"

cat > "$sandbox/bin/cargo" <<'PY'
#!/usr/bin/env python3
import json, os, pathlib, sys

args = sys.argv[1:]
root = pathlib.Path.cwd()
target = root / "target" / "test-opt"
calls = pathlib.Path(os.environ["FAKE_CARGO_CALLS"])

def t(name, kind, **extra):
    return dict({"name": name, "kind": kind, "required-features": [], "test": True, "doctest": False}, **extra)

if args[0] == "metadata":
    print(json.dumps({"packages": [{
        "name": "pkg",
        "manifest_path": str(root / "Cargo.toml"),
        "features": {"cli": ["plan-file", "dep:clap"], "plan-file": [], "kernel": []},
        "targets": [
            t("pkg", ["staticlib", "rlib"], doctest=True),
            t("tool", ["bin"]),
            t("untested-tool", ["bin"], test=False),
            t("alpha", ["test"]),
            t("broken", ["test"]),
            t("needs_plan", ["test"], **{"required-features": ["plan-file"]}),
            t("needs_kernel", ["test"], **{"required-features": ["kernel"]}),
            t("ex_run", ["example"], test=True),
            t("ex_build", ["example"], test=False),
            t("bench_off", ["bench"], test=False),
        ],
    }]}))
    sys.exit(0)

sep = args.index("--") if "--" in args else len(args)
cargo_args, test_args = args[:sep], args[sep + 1:]
sel = next(((a, cargo_args[i + 1] if a in ("--bin", "--test", "--example", "--bench") else "")
            for i, a in enumerate(cargo_args)
            if a in ("--lib", "--bin", "--test", "--example", "--bench", "--doc")), None)
kind = {"--lib": "lib", "--bin": "bin", "--test": "test", "--example": "example", "--bench": "bench", "--doc": "doc"}[sel[0]]
name = sel[1] or "pkg"
build = args[0] == "build"
exe = target / ("examples" if kind == "example" else "deps") / f"{name.replace('-', '_')}-hash"
plain = target / "tool"

if "--message-format=json" in cargo_args:
    if not build and kind != "doc":
        print(json.dumps({"reason": "compiler-artifact",
                          "target": {"name": "tool", "kind": ["bin"]},
                          "profile": {"test": False}, "executable": str(plain), "filenames": [str(plain)]}))
    print(json.dumps({"reason": "compiler-artifact",
                      "target": {"name": name, "kind": ["staticlib", "rlib"] if kind == "lib" else [kind]},
                      "profile": {"test": not build}, "executable": str(exe), "filenames": [str(exe)]}))
    sys.exit(0)

with calls.open("a") as log:
    log.write(" ".join([args[0], kind, name] + test_args) + "\n")
others = [p for d in ("deps", "examples") for p in (target / d).glob("*-hash") if p != exe] if target.exists() else []
if others:
    with calls.open("a") as log:
        log.write("OVERLAP " + " ".join(sorted(p.name for p in others)) + "\n")
if kind != "doc":
    exe.parent.mkdir(parents=True, exist_ok=True)
    exe.write_text("program")
    exe.with_name(exe.name + ".d").write_text("deps")
    plain.write_text("plain binary")
if build:
    sys.exit(0)
if "--ignored" in test_args:
    print(f"test {name}_ignored ... FAILED")
    sys.exit(101)
print(f"     Running {kind} {name}")
if name == "broken":
    print("test result: FAILED. 0 passed; 1 failed")
    sys.exit(101)
print("test result: ok. 1 passed; 0 failed")
PY
chmod +x "$sandbox/bin/cargo"

run() {
    : > "$sandbox/calls"
    rm -rf "$sandbox/pkg/target"
    (cd "$sandbox/pkg" && PATH="$sandbox/bin:$PATH" FAKE_CARGO_CALLS="$sandbox/calls" \
        python3 "$ROOT/scripts/cargo-test-each.py" "$@") > "$sandbox/out" 2>&1
}

run --ignored-log "$sandbox/pkg/tmp/ignored.log" -- cargo test --profile test-opt --features cli --no-fail-fast -- --nocapture
status=$?
[ "$status" -eq 101 ] && ok || bad "a failing target with --no-fail-fast exits $status, not 101"

expected="test lib pkg --nocapture
test lib pkg --ignored --nocapture
test bin tool --nocapture
test bin tool --ignored --nocapture
test test alpha --nocapture
test test alpha --ignored --nocapture
test test broken --nocapture
test test broken --ignored --nocapture
test test needs_plan --nocapture
test test needs_plan --ignored --nocapture
build example ex_build
test example ex_run --nocapture
test example ex_run --ignored --nocapture
test doc pkg --nocapture
test doc pkg --ignored --nocapture"
actual="$(grep -v '^OVERLAP' "$sandbox/calls")"
[ "$actual" = "$expected" ] && ok || bad "ran
$actual
expected
$expected"

grep -q '^OVERLAP' "$sandbox/calls" && bad "two test programs existed at once: $(grep '^OVERLAP' "$sandbox/calls" | head -1)" || ok

left="$(find "$sandbox/pkg/target" -name '*-hash*' | sort)"
[ -z "$left" ] && ok || bad "test programs left behind: $left"
[ -f "$sandbox/pkg/target/test-opt/tool" ] && ok || bad "the package's plain binary was deleted"

[ "$(grep -c '^test result: ok' "$sandbox/out")" -eq 6 ] && ok || bad "the run's output does not hold six passing results"
grep -q '_ignored' "$sandbox/out" && bad "ignored runs reached the run's own output" || ok
[ "$(grep -c '_ignored ... FAILED' "$sandbox/pkg/tmp/ignored.log")" -eq 7 ] && ok \
    || bad "the ignored log does not hold all seven ignored runs"
grep -q 'broken (exit 101)' "$sandbox/out" && ok || bad "the failing target is not named"

run -- cargo test --profile test-opt --features cli
status=$?
[ "$status" -eq 101 ] && ok || bad "a failing target without --no-fail-fast exits $status, not 101"
grep -q 'needs_plan' "$sandbox/calls" && bad "without --no-fail-fast a target after the failure ran" || ok

run -- cargo test --profile test-opt --no-fail-fast
grep -q 'needs_plan' "$sandbox/calls" && bad "a target whose required feature is off ran" || ok

run -- cargo test --profile test-opt --test alpha
status=$?
[ "$status" -eq 2 ] && ok || bad "a target selection flag exits $status, not 2"

if [ "$fail" -eq 0 ]; then
    echo "cargo-test-each: $pass checks passed"
fi
[ "$fail" -eq 0 ]
