#!/usr/bin/env bash
# scripts/test-outcomes.py names every test a cargo log ran, with its outcome,
# and refuses a log that does not account for every test it says it ran.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TOOL="$ROOT/scripts/test-outcomes.py"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
pass=0
fail=0

ok() { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); printf 'FAIL %s\n' "$1"; }

esc=$'\x1b'
cat > "$work/a.log" <<EOF
${esc}[1m${esc}[92m     Running${esc}[0m unittests src/lib.rs (target/test-opt/deps/fs_ntfs-6f5551945c596528)

running 2 tests
test attr_io::tests::reads ... ok
test shared_name ... ok

test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

${esc}[1m${esc}[92m     Running${esc}[0m tests/ads.rs (target/test-opt/deps/ads-0123456789abcdef)

running 3 tests
test shared_name ... ok
test slow_one ... ignored, needs the VM
test broken ... FAILED

test result: FAILED. 1 passed; 1 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s

   Doc-tests fs_ntfs

running 1 test
test src/lib.rs - open (line 12) ... ok
EOF

want=$(printf '%s\n' \
    $'Doc-tests fs_ntfs::src/lib.rs - open (line 12)\tok' \
    $'tests/ads.rs::broken\tFAILED' \
    $'tests/ads.rs::shared_name\tok' \
    $'tests/ads.rs::slow_one\tignored' \
    $'unittests src/lib.rs::attr_io::tests::reads\tok' \
    $'unittests src/lib.rs::shared_name\tok')
if got=$(python3 -I "$TOOL" list "$work/a.log") && [ "$got" = "$want" ]; then ok; else bad "list names every test by target"; fi

python3 -I "$TOOL" list "$work/a.log" "$work/a.tsv"
if python3 -I "$TOOL" compare "$work/a.tsv" "$work/a.tsv" >/dev/null; then ok; else bad "a list matches itself"; fi

sed -e '/Running.*tests\/ads.rs/,/test result: FAILED/ {
    s@tests/ads.rs@tests/main.rs@
    s/^test /test ads::/
}' "$work/a.log" > "$work/combined.log"
if python3 -I "$TOOL" list "$work/combined.log" "$work/combined.tsv" &&
   python3 -I "$TOOL" compare "$work/a.tsv" "$work/combined.tsv" >/dev/null; then
    ok
else bad "combined test names match the original target names"; fi

sed 's/^test slow_one .*/test slow_one ... ok/' "$work/a.log" > "$work/changed.log"
python3 -I "$TOOL" list "$work/changed.log" "$work/changed.tsv"
if out=$(python3 -I "$TOOL" compare "$work/a.tsv" "$work/changed.tsv"); then
    bad "an outcome that changed is a difference"
elif grep -qxF $'changed\ttests/ads.rs::slow_one\tignored -> ok' <<< "$out"; then ok
else bad "the changed test is named"; fi

sed 's/^test broken .*/test renamed ... FAILED/' "$work/a.log" > "$work/renamed.log"
python3 -I "$TOOL" list "$work/renamed.log" "$work/renamed.tsv"
out=$(python3 -I "$TOOL" compare "$work/a.tsv" "$work/renamed.tsv")
if [ $? -ne 0 ] && grep -qxF $'added\ttests/ads.rs::renamed\tFAILED' <<< "$out" &&
   grep -qxF $'removed\ttests/ads.rs::broken\tFAILED' <<< "$out"; then ok
else bad "a renamed test is one removed and one added"; fi

grep -v '^test slow_one ' "$work/a.log" > "$work/short.log"
if python3 -I "$TOOL" list "$work/short.log" "$work/short.tsv" 2>/dev/null; then
    bad "a target with fewer outcomes than it ran is refused"
elif [ -e "$work/short.tsv" ]; then bad "a refused log writes no list"
else ok; fi

: > "$work/empty.log"
if python3 -I "$TOOL" list "$work/empty.log" >/dev/null 2>&1; then bad "a log with no tests is refused"; else ok; fi

# Compare must refuse corrupt evidence even when both manifests are identical.
printf 'tests/ads.rs::shared_name\tok\ntests/ads.rs::shared_name\tok\n' > "$work/duplicate.tsv"
printf 'tests/ads.rs::shared_name\tskipped\n' > "$work/invalid.tsv"
: > "$work/empty.tsv"
for invalid in duplicate invalid empty; do
    out=$(python3 -I "$TOOL" compare "$work/$invalid.tsv" "$work/$invalid.tsv" 2>&1)
    if [ "$?" -ne 0 ] && [[ "$out" == *"$work/$invalid.tsv"* ]]; then ok
    else bad "compare refuses $invalid evidence and names the file"; fi
done

printf 'test outcomes: %d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
