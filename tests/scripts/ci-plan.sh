#!/usr/bin/env bash
# The run's depth by event, from scripts/ci-plan.sh: every pull request runs
# the full pipeline, including stacked layers. Only pushes to main are quick,
# because the merge queue already validated that tree.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CI="$ROOT/.github/workflows/ci.yml"
pass=0
fail=0

ok() { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); printf 'FAIL %s\n' "$1"; }

plan() {
    local name="$1" event="$2" ref="$3" want="$4" out got
    out="$(mktemp)"
    if EVENT="$event" REF="$ref" GITHUB_OUTPUT="$out" bash "$ROOT/scripts/ci-plan.sh" >/dev/null 2>&1; then
        got="$(cat "$out")"
    else
        got="exit $?"
    fi
    rm -f "$out"
    if [ "$got" = "code=$want" ]; then ok; else bad "$name: got '$got', expected code=$want"; fi
}

plan pull-request pull_request refs/pull/1/merge true
plan stacked-pull-request pull_request refs/pull/2/merge true
plan merge-queue merge_group refs/heads/gh-readonly-queue/main/pr-1-abc true
plan dispatch-branch workflow_dispatch refs/heads/ci/oracle-red true
plan dispatch-main workflow_dispatch refs/heads/main true
plan push-main push refs/heads/main false
plan push-tag push refs/tags/v1.0.0 true
plan push-other-branch push refs/heads/feature true
plan workflow-call workflow_call refs/tags/v1.0.0 true
plan unexpected-event schedule refs/heads/main true
plan missing-event '' '' true

# No GITHUB_OUTPUT: the planner must fail rather than decide nothing.
if EVENT=pull_request REF=refs/pull/1/merge GITHUB_OUTPUT='' bash "$ROOT/scripts/ci-plan.sh" >/dev/null 2>&1; then
    bad "missing GITHUB_OUTPUT accepted"
else
    ok
fi

# The workflow runs this planner, on every pull request base, and gives the
# merge queue and manual dispatches a run.
grep -q '^        run: bash scripts/ci-plan.sh$' "$CI" && ok || bad "ci.yml does not run scripts/ci-plan.sh"
grep -q '^  merge_group:' "$CI" && ok || bad "ci.yml has no merge_group trigger"
grep -q '^  workflow_dispatch:' "$CI" && ok || bad "ci.yml has no workflow_dispatch trigger"
pull_request="$(sed -n '/^  pull_request:/,/^  [a-z_]*:/p' "$CI")"
if grep -q 'branches:' <<<"$pull_request"; then
    bad "pull_request is limited to some branches; stacked layers get no run"
else
    ok
fi
for workflow in "$ROOT"/.github/workflows/*.yml; do
    if ! grep -q '^  pull_request:' "$workflow"; then
        continue
    fi
    pull_request="$(sed -n '/^  pull_request:/,/^  [a-z_]*:/p' "$workflow")"
    if grep -Eq '^    (paths|paths-ignore|branches|branches-ignore):' <<<"$pull_request"; then
        bad "$(basename "$workflow"): every pull request must run without path or branch filters"
    else
        ok
    fi
done
grep -Fq '      mkfs: ${{ steps.code.outputs.code }}' "$CI" && ok || bad "Windows validation does not follow the full-pipeline plan"
# ci-ok still reads the planner's decision.
grep -q 'CODE: \${{ needs.changes.outputs.code }}' "$CI" && ok || bad "ci-ok does not read the run's depth"
for job in validate-mkfs-windows ci-ok; do
    verdict="$(sed -n "/^  $job:/,/^  [a-z_]*:/p" "$CI")"
    grep -Fq 'EVENT: ${{ github.event_name }}' <<<"$verdict" && ok || bad "$job does not bind skipped-job exceptions to the event"
    grep -Fq 'REF: ${{ github.ref }}' <<<"$verdict" && ok || bad "$job does not bind skipped-job exceptions to main"
done

# THE JOB BLOCK IS MATCHED WITH A HERE-STRING, NOT A PIPE. `grep -q` exits
# at its first match and closes the pipe it reads; the writer then gets EPIPE,
# and `pipefail` reports that as the pipeline's status, so a match it found
# reads as a failure. Seen on a runner as `printf: write error: Broken pipe`
# above a `FAIL` for an assertion that had matched.
box_cache="$(sed -n '/^  box-cache:/,/^  kernel-gate:/p' "$CI")"
# Every job carries the draft guard in front of its condition: a push to a
# draft allocates nothing. Strip it before reading what the job is gated on.
draft_guard="github.event_name != 'pull_request' || !github.event.pull_request.draft"
box_cache_if="$(sed -n 's/^    if: //p' <<<"$box_cache" | head -1)"
box_cache_if="$(sed -e "s/^($draft_guard) && (//" -e 's/)$//' <<<"$box_cache_if")"
[ "$box_cache_if" = "github.event_name == 'push' && github.ref == 'refs/heads/main'" ] && ok || bad "box cache must run only on a push to main"
grep -q '^          chore siblings$' <<<"$box_cache" && ok || bad "box cache does not use the pinned siblings"
grep -q 'ci-setup-linux.sh --box-cache-key' <<<"$box_cache" && ok || bad "box cache key does not come from the pinned harness"
grep -q 'key: \${{ steps.vm-host.outputs.box-cache-key }}' <<<"$box_cache" && ok || bad "box cache key differs from the kernel job"
grep -q 'path: ~/.vagrant.d/boxes' <<<"$box_cache" && ok || bad "box cache path differs from the kernel job"
grep -q 'vagrant box add "$box" --box-version "$box_version" --provider libvirt --architecture amd64' <<<"$box_cache" && ok || bad "box cache does not fetch the pinned Linux box"
# Its only `needs:` is its own runner gate: the gate reads nothing from a suite.
box_cache_without_gate="$(grep -v '^    needs: box-cache-gate$' <<<"$box_cache")"
if grep -Eq 'needs:|vagrant up|chore (test|linux:up|vm:up)' <<<"$box_cache_without_gate"; then
    bad "box cache must not depend on a suite or boot a VM"
else
    ok
fi
# WHICH JOBS MAY BE SKIPPED IS DECLARED IN THE WORKFLOW, not on the chore
# task. ci-gate reads ci.yml's top-level env as CI inherits it, and a value on
# the task's command line is a process override that takes precedence -- so a
# declaration living only there passes locally and fails every pull request.
grep -Fq 'CI_GATE_NON_GATING: "asan-gate validate-mkfs-windows-gate validate-mkfs-windows ci-ok-gate"' "$CI" && ok || bad "ci.yml does not declare which jobs may be skipped"
if grep -q 'CI_GATE_NON_GATING=' "$ROOT/chores.yml"; then
    bad "chores.yml overrides the workflow's non-gating declaration"
else
    ok
fi
ci_ok="$(sed -n '/^  ci-ok:/,$p' "$CI")"
if grep -q 'needs:.*box-cache' <<<"$ci_ok"; then
    bad "box cache must not lengthen the merge queue path"
else
    ok
fi

oversized_job="$(printf 'first match\n%1048576s\n' '')"
legacy_output="$({
    export LC_ALL=C
    printf '%s\n' "$oversized_job" | grep -Fqx 'first match'
    printf '%s:%s\n' "${PIPESTATUS[@]}"
} 2>&1)"
legacy_status="${legacy_output##*$'\n'}"
if [ "$legacy_status" = 141:0 ] ||
   { [ "$legacy_status" = 1:0 ] && [[ "$legacy_output" == *'Broken pipe'* ]]; }; then
    ok
else
    bad "oversized quiet-grep negative control: expected a matched line and a broken writer, got $legacy_output"
fi
grep -Fqx 'first match' <<<"$oversized_job" && ok || bad "oversized job first match was not found"
if grep -Fqx 'absent match' <<<"$oversized_job"; then
    bad "oversized job matched an absent line"
else
    ok
fi

printf 'ci plan: %d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
