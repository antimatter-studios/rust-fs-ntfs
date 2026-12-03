#!/usr/bin/env bash
# slate-oracle-cases-merge.sh DIR SHARDS -- put the Windows shards' case
# tables back together (#1445).
#
# The Windows job grades the Slate oracle's cases in SHARDS parallel jobs, each
# running test-disks/build-slate-oracle-cases.ps1 -Shard K -Shards SHARDS. Their
# artifacts are downloaded into one DIR: each left cases.shard-K.tsv with its
# rows and the same case-order.txt, the full order every shard computed. This
# writes DIR/cases.tsv, one header and one row per case in that order, exactly
# as a single job would have written it.
#
# It refuses, naming what is wrong, when a shard's table is missing, when the
# shards' headers differ, when a case in the order has no row or more than one,
# and when a row names a case the order does not have.
set -euo pipefail

[ "$#" -eq 2 ] || { echo "usage: slate-oracle-cases-merge.sh DIR SHARDS" >&2; exit 64; }
dir="$1"
shards="$2"
case "$shards" in '' | *[!0-9]* | 0) echo "slate-oracle-cases-merge: SHARDS must be a positive number, not '$shards'" >&2; exit 64 ;; esac

order="$dir/case-order.txt"
[ -s "$order" ] || { echo "slate-oracle-cases-merge: $order is missing or empty" >&2; exit 1; }

header=""
rows="$(mktemp)"
trap 'rm -f "$rows"' EXIT
for ((k = 0; k < shards; k++)); do
    table="$dir/cases.shard-$k.tsv"
    [ -f "$table" ] || { echo "slate-oracle-cases-merge: shard $k left no $table" >&2; exit 1; }
    first="$(head -n 1 "$table")"
    if [ -z "$header" ]; then
        header="$first"
    elif [ "$first" != "$header" ]; then
        echo "slate-oracle-cases-merge: shard $k's header differs: '$first' against '$header'" >&2
        exit 1
    fi
    tail -n +2 "$table" | sed '/^$/d' >>"$rows"
done

python3 - "$order" "$rows" "$header" "$dir/cases.tsv" <<'PY'
import sys
order_path, rows_path, header, out_path = sys.argv[1:]
order = [line for line in open(order_path, encoding="utf-8").read().split("\n") if line]
by_case = {}
problems = []
for row in open(rows_path, encoding="utf-8").read().split("\n"):
    if not row:
        continue
    case = row.split("\t", 1)[0]
    if case in by_case:
        problems.append(f"{case} has more than one row")
    by_case[case] = row
for case in sorted(set(by_case) - set(order)):
    problems.append(f"{case} has a row but is not in case-order.txt")
missing = [case for case in order if case not in by_case]
problems += [f"{case} has no row: its shard did not grade it" for case in missing]
if len(set(order)) != len(order):
    problems.append("case-order.txt names a case twice")
if problems:
    for problem in problems:
        print(f"slate-oracle-cases-merge: {problem}", file=sys.stderr)
    sys.exit(1)
with open(out_path, "w", encoding="utf-8", newline="\n") as out:
    out.write(header + "\n")
    for case in order:
        out.write(by_case[case] + "\n")
print(f"slate-oracle-cases-merge: {len(order)} cases from the shards, in order, to {out_path}")
PY
