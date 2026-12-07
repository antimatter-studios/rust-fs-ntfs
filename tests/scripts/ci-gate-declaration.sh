#!/usr/bin/env bash
# Which jobs may be skipped is declared in the workflow itself (#409).
#
# rust-fs-core's ci-gate accepts a conditional job that sits in ci-ok's needs,
# and an unconditional one that sits outside it, only when CI_GATE_NON_GATING
# names it. The checker reads that from ci.yml's top-level `env:` as CI
# inherits it, and a PROCESS value takes precedence -- so a declaration that
# only a developer's shell or chores.yml's command line supplied passes there
# and fails every pull request's CI. That is the defect this holds shut: the
# four jobs below were declared on the chore task alone, and every open pull
# request failed `chore check:ci-gate` while the task passed.
#
# So this runs scripts/check-ready-ci-gate.sh -- the check CI runs, through
# chores.yml's check:ci-gate -- with the variable unset, and then reads the
# declaration the workflow actually carries.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CI="$ROOT/.github/workflows/ci.yml"
CORE="$ROOT/../rust-fs-core/scripts/ci-gate.sh"
pass=0
fail=0

ok()  { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); printf 'FAIL %s\n' "$*"; }

# A missing sibling is a failure, never a skip: it is what `chore siblings`
# provides, and a gate that could not run must not read like one that passed.
if [ ! -f "$CORE" ]; then
    printf 'FAIL %s is missing: run `chore siblings`, which checks out the pinned rust-fs-core\n' "$CORE" >&2
    exit 1
fi

# The four jobs whose skip is intended, and no others. Each carries `if:` or
# `continue-on-error:`, which is what makes the checker accept the name:
#   asan-gate                    advisory by #409, so its gate must not gate;
#   validate-mkfs-windows-gate   the draft guard and `always()`, in ci-ok's needs;
#   validate-mkfs-windows        the same, so a skipped Windows run still gets a verdict;
#   ci-ok-gate                   ci-ok's own condition, and ci-ok's runner.
want="asan-gate ci-ok-gate validate-mkfs-windows validate-mkfs-windows-gate"
declared="$(sed -n 's/^  CI_GATE_NON_GATING: *//p' "$CI" | tr -d '"')"
# Sorted, so a name added to or removed from the declaration is named here
# rather than passing because it merely appears somewhere.
sorted="$(printf '%s\n' $declared | LC_ALL=C sort | tr '\n' ' ' | sed 's/ *$//')"
if [ "$sorted" = "$want" ]; then
    ok
else
    bad "ci.yml declares '${declared}', expected the four intended skips: $want"
fi

# A second declaration in the task would be the one that wins, and the one
# nobody reads when a pull request fails.
if grep -q 'CI_GATE_NON_GATING=' "$ROOT/chores.yml"; then
    bad "chores.yml overrides CI_GATE_NON_GATING, so the workflow's declaration is not the one that is read"
else
    ok
fi

# The check itself, with the variable removed even if the caller exported one.
if output="$(cd "$ROOT" && env -u CI_GATE_NON_GATING bash scripts/check-ready-ci-gate.sh 2>&1)"; then
    ok
else
    bad "scripts/check-ready-ci-gate.sh refuses the workflow's declaration:"$'\n'"$output"
fi

printf 'ci gate declaration: %d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
