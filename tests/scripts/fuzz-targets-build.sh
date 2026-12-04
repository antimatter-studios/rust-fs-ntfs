#!/usr/bin/env bash
# Every fuzz target builds (#1477).
#
# The scheduled fuzz job built each target with cargo-fuzz, and one that does not compile
# is reported there as "fuzzing found crashes in: <target>" with no crash and no artifact:
# `operation_sequence` was that for days (run 46739840401), because the test modules it
# compiles in (tests/common/*.rs) use `sha2` and `fs_core`, which fuzz/Cargo.toml did not
# declare. A pull request that breaks a target is caught here instead of by the schedule.
# `cargo check` needs neither nightly nor the sanitizer, only the C++ compiler that
# libfuzzer-sys's build script uses.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT" || exit 1

bins=$(awk '/^\[\[bin\]\]/{b=1;next} b && /^name = /{gsub(/"/,"",$3); print $3; b=0}' fuzz/Cargo.toml)
[ -n "$bins" ] || { echo "FAIL  fuzz/Cargo.toml names no fuzz target"; exit 1; }
targets=$(find fuzz/fuzz_targets -name '*.rs' | wc -l)
declared=$(printf '%s\n' "$bins" | wc -l)
if [ "$targets" -ne "$declared" ]; then
    echo "FAIL  fuzz/fuzz_targets has $targets files and fuzz/Cargo.toml declares $declared targets: one is never built"
    exit 1
fi
# Checking only asks whether the targets compile: without debug info and incremental state a
# cold run writes about half as much. Building under target/ lets CI's cargo cache keep the
# dependencies. It has its own directory because the profile and fuzz/Cargo.lock differ from
# the main build's: checking into the main target/ saved 4 s and kept more bytes.
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}/fuzz-check"
out=$(cargo check --manifest-path fuzz/Cargo.toml --locked --bins 2>&1)
rc=$?
if [ "$rc" -ne 0 ]; then
    printf '%s\n' "$out" | grep -E '^error' | head -8
    echo "FAIL  a fuzz target does not build"
    exit 1
fi
echo "PASS  all $declared fuzz targets build"
