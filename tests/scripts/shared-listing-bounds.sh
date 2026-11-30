#!/usr/bin/env bash
# `fs.ntfs ls --recursive` takes its arguments, defaults and bound-reached
# error from rust-fs-core's `cli::listing`, so every driver in the family
# shows the same defaults (rust-fs-core#406). The walk stays here, because it
# depends on NTFS record identity; only its bounds are shared.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
fails=0

fail() {
    echo "FAIL shared-listing-bounds: $1" >&2
    fails=$((fails + 1))
}

cli="$ROOT/src/cli"

grep -rq 'cli::listing::' "$cli" \
    || fail "src/cli does not use rust-fs-core's cli::listing"

# A local definition of either bound, or of the error, is a copy that can drift.
for pattern in \
    'Arg::new("max-depth")' \
    'Arg::new("limit")' \
    'unwrap_or(64)' \
    'unwrap_or(100_000)' \
    'reached at {'; do
    if hits=$(grep -rnF -- "$pattern" "$cli"); then
        fail "src/cli defines its own listing bound: $pattern"$'\n'"$hits"
    fi
done

if [ "$fails" -ne 0 ]; then
    echo "FAIL shared-listing-bounds: $fails problem(s)" >&2
    exit 1
fi
echo "ok shared-listing-bounds: ls --recursive takes its bounds from rust-fs-core"
