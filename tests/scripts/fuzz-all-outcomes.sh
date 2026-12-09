#!/usr/bin/env bash
# The scheduled fuzz job names a target that did not build apart from one
# that crashed. Run 47263153945 said "fuzzing found crashes in:
# operation_sequence" when the target had only failed to compile: every
# non-zero exit went into the crash list, so a build error read as a
# possible data-loss finding. A crash is now claimed only when the fuzzer
# left a reproducer; a failure with none is reported as another failure.
# Every outcome still fails the job.
#
# No fuzzer runs here. cargo, the tier wrapper, the explorer and the
# ntfs-3g tools are stubs in a scratch copy of the scripts.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/fuzz-all-outcomes.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
pass=0
fail=0
check() {
    if [ "$1" = ok ]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL: $2" >&2; fi
}

repo="$WORK/repo"
bin="$WORK/bin"
mkdir -p "$repo/scripts" "$repo/fuzz" "$bin" "$WORK/rust-fs-core/scripts"
cp "$ROOT/scripts/fuzz-all.sh" "$ROOT/scripts/fuzz-op-sequence.sh" "$repo/scripts/"
echo 'suite 100 10000' > "$repo/scripts/tier-budgets.txt"
cat > "$repo/fuzz/Cargo.toml" <<'TOML'
[package]
name = "fake-fuzz"
[[bin]]
name = "good"
[[bin]]
name = "broken"
[[bin]]
name = "crashy"
[[bin]]
name = "flaky"
[[bin]]
name = "operation_sequence"
TOML

# The tier wrapper runs what follows its `--`.
cat > "$WORK/rust-fs-core/scripts/tier.sh" <<'SH'
while [ "$1" != -- ]; do shift; done
shift
exec "$@"
SH

# FAKE_BUILD_FAIL / FAKE_CRASH / FAKE_FAIL list targets, space-separated.
# `fuzz run` builds first, as the real one does, so a broken target fails
# there too -- without a reproducer.
cat > "$bin/cargo" <<'SH'
#!/usr/bin/env bash
[ "$1" = +nightly ] && shift
[ "$1" = fuzz ] || { echo "stub cargo: unexpected $*" >&2; exit 101; }
verb="$2" target="$3"
has() { case " $1 " in *" $target "*) return 0 ;; esac; return 1; }
if has "${FAKE_BUILD_FAIL:-}"; then
    echo "error[E0425]: cannot find value in this scope ($target)" >&2
    exit 101
fi
[ "$verb" = build ] && exit 0
if has "${FAKE_CRASH:-}"; then
    mkdir -p "fuzz/artifacts/$target"
    echo boom > "fuzz/artifacts/$target/crash-$RANDOM$RANDOM"
    exit 77
fi
has "${FAKE_FAIL:-}" && exit 1
exit 0
SH
for tool in ntfsfix ntfsls ntfscat; do printf '#!/bin/sh\nexit 0\n' > "$bin/$tool"; done
chmod +x "$bin"/*

# The explorer leaves its reproducer under its own artifact prefix.
cat > "$repo/scripts/op-sequence-explorer.py" <<'PY'
import os, pathlib, sys
targets = " " + os.environ.get("FAKE_CRASH", "") + " "
if " operation_sequence " in targets:
    out = pathlib.Path("tmp/op-sequence-model/explorer")
    out.mkdir(parents=True, exist_ok=True)
    (out / "crash-feedface").write_text("boom")
    sys.exit("operation explorer: operation explorer failed: exit 77")
if " operation_sequence " in " " + os.environ.get("FAKE_FAIL", "") + " ":
    sys.exit("operation explorer: missing executed-input floor")
PY

run() {
    rm -rf "$repo/fuzz/artifacts" "$repo/tmp"
    out="$(cd "$repo" && env PATH="$bin:$PATH" FAKE_BUILD_FAIL="$1" FAKE_CRASH="$2" FAKE_FAIL="$3" \
        bash scripts/fuzz-all.sh 1 2>&1)"
    rc=$?
}
has_line() { grep -qxF -- "$1" <<<"$out"; }
lacks() { ! grep -qF -- "$1" <<<"$out"; }

# Every target passes.
run "" "" ""
[ "$rc" -eq 0 ] && check ok || check no "a clean run exited $rc"
has_line "every target ran 1s without finding a crash" && check ok || check no "a clean run did not say so"
lacks "::error::" && check ok || check no "a clean run reported an error"

# A build error, a crash and another failure in one run.
run "broken operation_sequence" "crashy" "flaky"
[ "$rc" -ne 0 ] && check ok || check no "a run with failures exited 0"
has_line "::error::fuzzing failed to build: broken operation_sequence" && check ok \
    || check no "build failures not named apart: $out"
has_line "::error::fuzzing found crashes in: crashy" && check ok \
    || check no "the crash with a reproducer not named alone: $out"
has_line "::error::fuzzing failed without a reproducer in: flaky" && check ok \
    || check no "the failure with no reproducer not named apart: $out"

# Only a build error: no crash is claimed, and the job still fails.
run "operation_sequence" "" ""
[ "$rc" -ne 0 ] && check ok || check no "a build failure exited 0"
has_line "::error::fuzzing failed to build: operation_sequence" && check ok \
    || check no "the operation_sequence build failure not named: $out"
lacks "found crashes" && check ok || check no "a build failure was reported as a crash: $out"

# A crash in the operation explorer is a crash.
run "" "operation_sequence" ""
[ "$rc" -ne 0 ] && check ok || check no "an explorer crash exited 0"
has_line "::error::fuzzing found crashes in: operation_sequence" && check ok \
    || check no "the explorer's reproducer not reported as a crash: $out"
lacks "failed to build" && check ok || check no "an explorer crash was reported as a build failure: $out"

# The explorer failing with no reproducer is not a crash.
run "" "" "operation_sequence"
[ "$rc" -ne 0 ] && check ok || check no "an explorer failure exited 0"
has_line "::error::fuzzing failed without a reproducer in: operation_sequence" && check ok \
    || check no "the explorer failure without a reproducer not named apart: $out"

echo "fuzz-all outcomes: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
