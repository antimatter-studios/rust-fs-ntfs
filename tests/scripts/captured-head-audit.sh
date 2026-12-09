#!/usr/bin/env bash
# #1403 INFRA-01: every source PR a consolidated layer captured is classified
# from its captured head's own check runs. A head with a failing check is red,
# even when a later superseding branch is green; a head with no check runs, or
# one left cancelled, is never counted green.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
fx="$here/fixtures/captured-head-audit"
script="$here/../../scripts/audit-captured-heads.py"

out="$(python3 "$script" --layer 1341 --body "$fx/layer.md" --checks "$fx/checks.json")"
expected="$(printf '%s\n' \
  "layer	source	captured_head	verdict" \
  "1341	1177	e41a624e5d4a31833796a12d8a4961699297e3b0	green" \
  "1341	1236	e6012be8cda8ed5f1be05220114c12be6ccdcfcf	red" \
  "1341	1239	67cdbef962bf17e3704ded6d8eabc0fed1eef6f2	incomplete" \
  "1341	1300	0000000000aa00000000000000000000000000aa	no-runs")"
if [ "$out" != "$expected" ]; then
    echo "captured-head-audit: unexpected classification" >&2
    diff <(echo "$expected") <(echo "$out") >&2 || true
    exit 1
fi

# A body with no captured-head table is refused, not reported as an empty audit.
if printf 'no table\n' | python3 "$script" --layer 1 --body - --checks "$fx/checks.json" 2>/dev/null; then
    echo "captured-head-audit: a body without a table passed" >&2
    exit 1
fi
echo "captured-head-audit: ok"
