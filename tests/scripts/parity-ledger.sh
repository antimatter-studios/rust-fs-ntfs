#!/usr/bin/env bash
# The parity ledger (#1468, #1402 PLATFORM-09): docs/parity.md is current,
# every inventory row is in it, and every claim is held to its evidence. The
# check also runs on scratch copies with one thing wrong each, which it must
# refuse.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
fails=0
fail() { echo "FAIL parity-ledger.sh: $1" >&2; fails=$((fails + 1)); }

if python3 "$ROOT/scripts/parity-ledger.py" check; then :; else fail "the ledger's own check"; fi

# A scratch root: its own docs/ and features.d/, the real tests beside them.
copy() {
    rm -rf "$scratch/root"
    mkdir -p "$scratch/root"
    cp -r "$ROOT/docs" "$ROOT/features.d" "$scratch/root/"
    for d in tests scripts src test-disks fuzz .github; do
        [ -e "$ROOT/$d" ] && ln -s "$ROOT/$d" "$scratch/root/$d"
    done
}
# refused WHAT WHY PYTHON-EDIT: the check refuses the edited copy, saying WHY.
refused() {
    local what="$1" why="$2" edit="$3"
    copy
    python3 - "$scratch/root/docs/parity.toml" "$edit" <<'PY'
import sys
path, edit = sys.argv[1], sys.argv[2]
s = open(path).read()
exec(edit)
open(path, "w").write(s)
PY
    # Re-render, so only the claim is wrong, not the rendering.
    PARITY_ROOT="$scratch/root" python3 "$ROOT/scripts/parity-ledger.py" write >/dev/null 2>&1
    if PARITY_ROOT="$scratch/root" python3 "$ROOT/scripts/parity-ledger.py" check >/dev/null 2>"$scratch/err"; then
        fail "the check accepted: $what"
    elif ! grep -qF -- "$why" "$scratch/err"; then
        fail "the check refused $what, but not for it: $(cat "$scratch/err")"
    else
        echo "ok the check refuses: $what"
    fi
}

refused "an inventory row left out" "missing from the ledger" \
    's = s.replace("[[row]]\ncapability = \"BitLocker", "[[ignored]]\ncapability = \"BitLocker", 1)'
refused "Supported on evidence checked only by this crate's own tests" "checked only by this crate's own tests" \
    's = s.replace("capability = \"Sparse storage encoding and Windows allocation units\"\nstate = \"Partial\"", "capability = \"Sparse storage encoding and Windows allocation units\"\nstate = \"Supported\"", 1)'
refused "Supported on evidence that is not all Supported" "a cited row is not" \
    's = s.replace("capability = \"Model-based operation sequences, trace minimization and independent readback\"\nstate = \"Partial\"", "capability = \"Model-based operation sequences, trace minimization and independent readback\"\nstate = \"Supported\"", 1)'
refused "an Upcoming row with no owner" "Upcoming with no owner issue" \
    's = s.replace("state = \"Upcoming\"\nowner = \"#1463\"\n", "state = \"Upcoming\"\n", 1)'
refused "evidence that names no feature row" "matches 0 feature rows" \
    's = s.replace("\"Sparse writes (`write_sparse_file`)\"", "\"A feature nobody wrote\"", 1)'
refused "a writing row with no crash proof" "names no crash/recovery proof" \
    's = s.replace("crash = \"none yet: list edits are not journaled\"\n", "", 1)'

copy
echo "| tampered |" >>"$scratch/root/docs/parity.md"
if PARITY_ROOT="$scratch/root" python3 "$ROOT/scripts/parity-ledger.py" check >/dev/null 2>&1; then
    fail "the check accepted a hand-edited docs/parity.md"
else
    echo "ok the check refuses: a hand-edited docs/parity.md"
fi

if [ "$fails" -ne 0 ]; then
    echo "FAIL parity-ledger.sh: $fails problem(s)" >&2
    exit 1
fi
echo "parity-ledger.sh: all checks passed"
