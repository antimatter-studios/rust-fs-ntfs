#!/usr/bin/env bash
# Check the graph as it runs for a ready PR or a merge group. The shared
# checker predates the draft guard, which tests/ci_profile.rs checks in the
# actual workflow. Preserve every other condition for the shared checker.
set -euo pipefail

workflow=$(mktemp)
trap 'rm -f "$workflow"' EXIT
draft_guard="github.event_name != 'pull_request' || ((!github.event.pull_request.draft || contains(github.event.pull_request.labels.*.name, 'run-pipeline:true')) && (github.event.action != 'labeled' || github.event.label.name == 'run-pipeline:true'))"
awk -v guard="$draft_guard" '
    $0 == "    if: " guard { next }
    $0 == "    if: (" guard ") && always()" { $0 = "    if: always()" }
    index($0, "    if: (" guard ") && (") == 1 && substr($0, length($0)) == ")" {
        prefix = "    if: (" guard ") && ("
        $0 = "    if: " substr($0, length(prefix) + 1, length($0) - length(prefix) - 1)
    }
    { print }
' .github/workflows/ci.yml > "$workflow"
CI_GATE_WORKFLOW="$workflow" bash ../rust-fs-core/scripts/ci-gate.sh
