#!/usr/bin/env bash
# Run every fuzz target for a bounded time.
#
# This is the explorer, not the gate. It is allowed to find something
# and fail; what it is not allowed to do is run for an unbounded time,
# which is why every target gets the same budget and the script reports
# which ones found something rather than stopping at the first.
#
# Anything it finds belongs in fuzz/corpus/, where tests/fuzz_decoders.rs
# replays it on every pull request from then on.
#
# Usage: scripts/fuzz-all.sh [seconds-per-target]
set -uo pipefail

budget="${1:-60}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$here" || exit 1

targets=$(sed -n 's/^name = "\(.*\)"$/\1/p' fuzz/Cargo.toml | tail -n +2)
[ -n "$targets" ] || { echo "no fuzz targets declared in fuzz/Cargo.toml" >&2; exit 1; }

scratch="$(mktemp -d "${TMPDIR:-/tmp}/ntfs-fuzz-scratch.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT

# THREE OUTCOMES, NAMED APART. Run 47263153945 reported "found crashes
# in: operation_sequence" when the target had only failed to compile,
# because every non-zero exit went into one list. A crash is a possible
# data-loss defect; a build error is not, and the report must not let one
# read as the other. So a target is listed as crashed only when the
# fuzzer left a reproducer behind; a failure that left none is listed on
# its own. All three still fail the job.
not_built=""
crashed=""
other=""

# The reproducers a target's directory holds: libFuzzer names each after
# what it found.
findings() {
    [ -d "$1" ] || return 0
    find "$1" -maxdepth 1 -type f \( -name 'crash-*' -o -name 'timeout-*' \
        -o -name 'oom-*' -o -name 'leak-*' -o -name 'slow-unit-*' \) | sort
}

# Whether a run left a reproducer that was not there before it.
new_finding() {
    findings "$1" > "$scratch/after"
    [ -n "$(comm -13 "$scratch/before" "$scratch/after")" ]
}

for target in $targets; do
    echo "::group::fuzz $target (${budget}s)"
    if [ "$target" = operation_sequence ]; then
        explorer=tmp/op-sequence-model/explorer
        findings "$explorer" > "$scratch/before"
        bash scripts/fuzz-op-sequence.sh "$budget"
        status=$?
        if [ "$status" -eq 0 ]; then
            echo "$target: clean"
        elif [ "$status" -eq 3 ]; then
            echo "::error::fuzz target '$target' did not build"
            not_built="$not_built $target"
        elif new_finding "$explorer"; then
            echo "::error::fuzz target '$target' found an input that crashed or hung"
            crashed="$crashed $target"
        else
            echo "::error::fuzz target '$target' failed (exit $status) and left no reproducer"
            other="$other $target"
        fi
        echo "::endgroup::"
        continue
    fi

    # Built on its own first, so a compile error is told apart from what
    # the fuzzer finds. `fuzz run` reuses this build.
    if ! cargo +nightly fuzz build "$target"; then
        echo "::error::fuzz target '$target' did not build"
        not_built="$not_built $target"
        echo "::endgroup::"
        continue
    fi
    # The committed corpus is a seed, not a scratch pad. libFuzzer
    # writes every coverage-expanding input back into the FIRST corpus
    # directory it is given, so it gets a throwaway one and the
    # committed seeds are passed after it, read-only. Without this a
    # local run leaves dozens of hash-named blobs in fuzz/corpus/, and
    # the curated seeds -- real structures, and the reproducer for each
    # defect ever found -- get lost among them.
    # WHICH CORPUS THIS TARGET READS. Four of them take a fragment of
    # an MFT record rather than a structure of their own -- a data-run
    # list and an EA list are attribute *values*, and picking one out
    # means parsing the record the fuzzer is about to mutate. They share
    # the record corpus instead of each keeping an identical copy, which
    # would make it look four times the size it is and need updating
    # four times.
    case "$target" in
        decode_runs|decode_eas|iter_attributes|decompress_unit|inventory_links) seeds=mft_record ;;
        *) seeds="$target" ;;
    esac

    mkdir -p "$scratch/$target"
    findings "fuzz/artifacts/$target" > "$scratch/before"
    cargo +nightly fuzz run "$target" "$scratch/$target" "fuzz/corpus/$seeds" \
        -- -max_total_time="$budget" -timeout=60 -malloc_limit_mb=768
    status=$?
    if [ "$status" -eq 0 ]; then
        echo "$target: clean"
    elif new_finding "fuzz/artifacts/$target"; then
        echo "::error::fuzz target '$target' found an input that crashed or hung"
        crashed="$crashed $target"
    else
        echo "::error::fuzz target '$target' failed (exit $status) and left no reproducer"
        other="$other $target"
    fi
    echo "::endgroup::"
done

[ -z "$not_built" ] || echo "::error::fuzzing failed to build:$not_built"
if [ -n "$crashed" ]; then
    echo "::error::fuzzing found crashes in:$crashed"
    echo "Each reproducer is under fuzz/artifacts/<target>/, or for"
    echo "operation_sequence under tmp/op-sequence-model/explorer/. Commit it to"
    echo "fuzz/corpus/<target>/ so tests/fuzz_decoders.rs replays it from now on."
fi
[ -z "$other" ] || echo "::error::fuzzing failed without a reproducer in:$other"
[ -z "$not_built$crashed$other" ] || exit 1
echo "every target ran ${budget}s without finding a crash"
