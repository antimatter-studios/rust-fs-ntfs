#!/usr/bin/env bash
# The Slate oracle's Windows grading is split into shards (#1445):
# test-disks/slate-oracle-shards.ps1 gives every case one shard, the lab source
# its capture's; scripts/slate-oracle-cases-merge.sh puts the shards' tables
# back in order and refuses a case graded twice or not at all; and the
# workflow's matrix, the -Shards it passes and the merge step's count agree.
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
fails=0
ok()   { echo "ok $*"; }
fail() { echo "not ok $*" >&2; fails=$(( fails + 1 )); }

command -v pwsh >/dev/null || { echo "FAIL pwsh is required to load the shard map: install PowerShell on the runner" >&2; exit 1; }

mkdir -p "$REPO/tmp"
sandbox="$(mktemp -d "$REPO/tmp/slate-oracle-shards.XXXXXX")"
trap 'rm -rf "$sandbox"' EXIT

# --- the shard map ---------------------------------------------------------
map="$(pwsh -NoProfile -Command '
    . "'"$REPO"'/test-disks/slate-oracle-shards.ps1"
    $order = @("win-4k","win-64k","ours-4k","ours-64k","cli-populate","cli-write-at-win-verify-chkdsk","cli-truncate","slate-write-lab-source")
    $m = Get-SlateOracleShardMap -Order $order -Shards 3 -Follow @{ "slate-write-lab-source" = "cli-write-at-win-verify-chkdsk" }
    foreach ($k in $m.Keys) { "$k=$($m[$k])" }
    $one = Get-SlateOracleShardMap -Order $order -Shards 1
    "one=" + (@($one.Values | Sort-Object -Unique) -join ",")
    try { Get-SlateOracleShardMap -Order @("a","a") -Shards 2 | Out-Null; "dup=accepted" } catch { "dup=refused" }
' 2>&1)"
want="win-4k=0 win-64k=1 ours-4k=2 ours-64k=0 cli-populate=1 cli-write-at-win-verify-chkdsk=2 cli-truncate=0 slate-write-lab-source=2 one=0 dup=refused"
got="$(printf '%s\n' "$map" | tr -d '\r' | tr '\n' ' ' | sed 's/ $//')"
if [ "$got" = "$want" ]; then
    ok "every case has one shard, every third in turn, and the lab source follows its capture"
else
    fail "shard map: expected '$want', got '$got'"
fi

# --- the merge -------------------------------------------------------------
merge() { bash "$REPO/scripts/slate-oracle-cases-merge.sh" "$@"; }
header=$'case\torigin\timage\tsha256\twindows_verdict\twindows_exit'
row() { printf '%s\twindows\t%s.img\t%064d\tclean\t0\n' "$1" "$1" 0; }
fresh() {
    rm -rf "$sandbox/d"; mkdir -p "$sandbox/d"
    printf 'a\nb\nc\nd\n' >"$sandbox/d/case-order.txt"
    { echo "$header"; row a; row d; } >"$sandbox/d/cases.shard-0.tsv"
    { echo "$header"; row b; } >"$sandbox/d/cases.shard-1.tsv"
    { echo "$header"; row c; } >"$sandbox/d/cases.shard-2.tsv"
}

fresh
if merge "$sandbox/d" 3 >/dev/null 2>&1 &&
    [ "$(cut -f1 "$sandbox/d/cases.tsv" | tr '\n' ' ')" = "case a b c d " ]; then
    ok "the shards' rows come back as one table in the full order"
else
    fail "merge: $(cat "$sandbox/d/cases.tsv" 2>/dev/null)"
fi

fresh; rm "$sandbox/d/cases.shard-2.tsv"
out="$(merge "$sandbox/d" 3 2>&1)" && fail "a missing shard was merged" ||
    { [[ "$out" == *"shard 2 left no"* ]] && ok "a shard that left no table is refused by number" || fail "missing shard: $out"; }

fresh; row a >>"$sandbox/d/cases.shard-1.tsv"
out="$(merge "$sandbox/d" 3 2>&1)" && fail "a case graded twice was merged" ||
    { [[ "$out" == *"a has more than one row"* ]] && ok "a case graded by two shards is refused" || fail "duplicate: $out"; }

fresh; { echo "$header"; } >"$sandbox/d/cases.shard-2.tsv"
out="$(merge "$sandbox/d" 3 2>&1)" && fail "a case no shard graded was merged" ||
    { [[ "$out" == *"c has no row"* ]] && ok "a case no shard graded is refused" || fail "missing case: $out"; }

fresh; row e >>"$sandbox/d/cases.shard-0.tsv"
out="$(merge "$sandbox/d" 3 2>&1)" && fail "a case outside the order was merged" ||
    { [[ "$out" == *"e has a row but is not in case-order.txt"* ]] && ok "a row for a case outside the order is refused" || fail "stray: $out"; }

fresh; printf 'case\tother\n' >"$sandbox/d/cases.shard-1.tsv"
out="$(merge "$sandbox/d" 3 2>&1)" && fail "differing headers were merged" ||
    { [[ "$out" == *"header differs"* ]] && ok "shards with different headers are refused" || fail "header: $out"; }

# --- the workflow ----------------------------------------------------------
python3 - "$REPO/.github/workflows/slate-oracle.yml" <<'PY' && ok "the matrix, -Shards and the merge count agree" || fail "the workflow's shard counts disagree"
import re, sys, yaml
wf = yaml.safe_load(open(sys.argv[1]))
job = wf["jobs"]["windows-cases"]
shards = job["strategy"]["matrix"]["shard"]
n = len(shards)
assert shards == list(range(n)), shards
grade = [s for s in job["steps"] if s.get("name") == "Format the cases and grade each with Windows chkdsk"][0]["run"]
assert re.search(r"-Shard \$\{\{ matrix\.shard \}\}\s+-Shards %d\b" % n, grade), grade
merge = [s for s in wf["jobs"]["slate-check"]["steps"] if "slate-oracle-cases-merge.sh" in str(s.get("run", ""))][0]["run"]
assert merge.split()[-1] == str(n), merge
assert str(job["timeout-minutes"]) == "30"
PY

[ "$fails" -eq 0 ] || { echo "$fails failed" >&2; exit 1; }
