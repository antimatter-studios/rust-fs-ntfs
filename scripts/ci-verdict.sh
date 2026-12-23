#!/usr/bin/env bash
# Decide CI job results from Actions' `needs` object. Missing, cancelled,
# failed and unexpected skipped jobs are all red. ASan is advisory and is
# deliberately not among the aggregate's dependencies: it carries
# `continue-on-error: true` and is declared non-gating to ci-gate.
#
# CODE is the changes job's `code` output, decided by scripts/ci-plan.sh. It
# must be `true` (the full pipeline) or `false` (only a push to main);
# anything else, an absent decision included, is red. EVENT and REF bind the
# quick-run exception to that event, never a pull request or merge group.
# Only on a quick run is a skipped job expected rather than red, and only one
# of the full jobs named below: the Windows fixtures, the jobs that read
# them, and the kernel oracle. A quick job is never excused a skip. Each job
# has a `<job>-gate` that picks its runner, and the gate is judged like its job.
set -euo pipefail

case "${1:-}" in
    windows)
        filter='def windows($result):
                .["validate-mkfs-windows-run"].result == $result and
                .["validate-mkfs-windows-matrix"].result == $result;
            (.changes.result == "success") and
            ((.changes.outputs.mkfs == "true" and windows("success")) or
             ($event == "push" and $ref == "refs/heads/main" and
              .changes.outputs.mkfs == "false" and windows("skipped")))'
        ;;
    aggregate)
        # Two halves. EVERY job in `needs` must be green, so a job added to
        # ci-ok's `needs:` is judged before anyone edits this list; and each
        # job named here must be PRESENT, so `needs:` cannot quietly shrink.
        # The list once left out `semver`, and a failing semver job left
        # ci-ok green (#409). rust-fs-core's ci-gate holds `needs:` to every
        # job in ci.yml.
        filter='def full: ["windows-native-read-fixtures", "windows-4kn-fixture", "integration",
                "cli", "kernel", "python-volume-info-windows",
                "op-sequence-chkdsk", "test-linux-arm64",
                "cli-windows-x86_64", "cli-windows-arm64"];
            # A gate job only picks the runner of its job. It runs and skips
            # exactly when that job does, so it is judged as that job is: a gate
            # that failed or was skipped when the job had to run is the job failing.
            def ok($job): .result == "success" or
                ($code == "false" and .result == "skipped" and
                 (full | index($job | sub("-gate$"; ""))) != null);
            ($code == "true" or
                ($code == "false" and $event == "push" and
                 $ref == "refs/heads/main")) and
            (.changes.result == "success") and
            (to_entries | all(.value | type == "object") and
                all(.value as $v | .key as $k | $v | ok($k))) and
            (["test-linux-x64", "test-linux-arm64", "windows-native-read-fixtures", "integration",
              "changes", "validate-mkfs-windows", "cli", "cli-windows-x86_64",
              "cli-windows-arm64", "kernel",
              "semver"] | all(. as $k | $needs | has($k) and
                (.[$k] | ok($k))))'
        ;;
    *)
        echo 'usage: ci-verdict.sh windows|aggregate' >&2
        exit 2
        ;;
esac

if ! printf '%s' "${GATE_NEEDS_JSON:-}" | jq -e --arg code "${CODE:-}" --arg event "${EVENT:-}" --arg ref "${REF:-}" ". as \$needs | $filter" >/dev/null; then
    echo "CI $1 verdict failed: a required job failed, was cancelled, or was unexpectedly skipped" >&2
    if [ "$1" = windows ]; then
        printf '%s' "${GATE_NEEDS_JSON:-}" | jq -r '
            ["validate-mkfs-windows-run", "validate-mkfs-windows-matrix"][] as $job |
            "\($job): \(.[$job].result // "missing")"' >&2
    fi
    exit 1
fi
