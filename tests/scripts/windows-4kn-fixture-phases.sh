#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
command -v pwsh >/dev/null || { echo 'FAIL: install PowerShell with chore setup:tools' >&2; exit 1; }
python3 "$root/tests/python/test_fixture_process.py"
python3 - "$root" <<'PY'
import pathlib
import sys

import yaml

root = pathlib.Path(sys.argv[1])
workflow = yaml.safe_load((root / '.github/workflows/ci.yml').read_text())
steps = workflow['jobs']['windows-native-read-fixtures']['steps']
build = next(step for step in steps if step.get('name') == 'Build the Windows 4096-byte sector fixture')
assert 0 < build.get('timeout-minutes', 0) <= 5, '4Kn fixture build needs its own deadline of at most five minutes'
assert 'scripts/run-fixture-process.py --timeout-seconds 180' in build['run'], '4Kn needs an independent process deadline, not just an in-process timer'
assert '--lifecycle test-disks/ntfs-4kn-read.lifecycle.log' in build['run'], '4Kn process timeout must name its last retained phase'
index = steps.index(build)
retain = steps[index + 1]
assert retain.get('if') == 'always()', '4Kn diagnostics must survive a failed or timed-out build'
assert retain.get('uses', '').startswith('actions/upload-artifact@'), '4Kn diagnostics must be uploaded immediately after the build'
assert 'test-disks/ntfs-4kn-read.lifecycle.log' in retain['with']['path'], '4Kn lifecycle log must be retained'
assert 'tmp/4kn-fixture-process/' in retain['with']['path'], '4Kn child output and termination verdict must be retained'
assert retain['with'].get('if-no-files-found') == 'error', 'missing 4Kn diagnostics must fail'
print('4Kn workflow: deadline and retained diagnostics verified')
PY
pwsh -NoProfile -File "$root/tests/scripts/windows-4kn-fixture-phases.ps1"
