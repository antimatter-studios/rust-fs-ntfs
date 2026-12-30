#!/usr/bin/env bash
# Keep the raw Windows oracle record and scan transcript even when grading fails.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
workflow="$root/.github/workflows/ci.yml"

step() {
    awk -v name="$1" '
        $0 == "      - name: " name { found = 1; next }
        found && /^      - / { exit }
        found { print }
    ' "$workflow"
}

require_line() {
    if ! grep -Fxq -- "$2" <<< "$1"; then
        printf 'FAIL rescue scan evidence: missing %s\n' "$2" >&2
        exit 1
    fi
}

upload="$(step 'Retain the rescue scan Windows evidence')"
require_line "$upload" '        if: ${{ !cancelled() && steps.rescue-scan.outcome != '\''skipped'\'' }}'
require_line "$upload" '        uses: antimatter-studios/rust-fs-core/.github/actions/upload-artifact@latest'
require_line "$upload" '            tmp/rescue-scan/windows-scan.log'
require_line "$upload" '            test-disks/ntfs-cli-read.ntfsinfo.txt'
require_line "$upload" '          if-no-files-found: error'

scan="$(step 'Rescue scan totals agree with fsutil fsinfo ntfsinfo')"
require_line "$scan" '        id: rescue-scan'
require_line "$scan" '          cargo test --locked --features ffi --test main -- rescue_scan_windows:: 2>&1 | Tee-Object -FilePath tmp/rescue-scan/windows-scan.log'
require_line "$scan" '          exit $LASTEXITCODE'
if grep -q 'continue-on-error:' <<< "$scan"; then
    printf 'FAIL rescue scan evidence: grading must propagate failure\n' >&2
    exit 1
fi

printf 'PASS rescue scan Windows evidence and grading status\n'
