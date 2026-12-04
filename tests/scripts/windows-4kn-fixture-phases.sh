#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
command -v pwsh >/dev/null || { echo 'FAIL: install PowerShell with chore setup:tools' >&2; exit 1; }
python3 "$root/tests/python/test_fixture_process.py"
python3 - "$root" <<'PY'
import pathlib
import re
import sys

import yaml

# The 4Kn build stalled the hosted runner itself (#1352): the step's own
# timeout-minutes, the process watchdog and every `if: always()` step after
# it never ran, and the job log and artifacts were lost with the job. What
# survived was the job's step list, which records the step in progress. So
# each storage operation is its own process and its own step, in a job of
# its own, and a stall costs that job and names its operation.
PHASES = ['create', 'attach', 'initialize', 'partition', 'format', 'populate', 'fsutil',
          'chkdsk', 'detach', 'attach-readonly', 'export', 'detach-readonly', 'record', 'cleanup']
BUILDER = 'test-disks/build-windows-4kn-fixture.ps1'
LIFECYCLE = 'test-disks/ntfs-4kn-read.lifecycle.log'

root = pathlib.Path(sys.argv[1])
jobs = yaml.safe_load((root / '.github/workflows/ci.yml').read_text())['jobs']
native = jobs['windows-native-read-fixtures']['steps']
assert not any(BUILDER in str(step.get('run', '')) for step in native), \
    'the 4Kn build runs in a job of its own, so a stalled runner cannot hold the native fixtures job'
assert not any('ntfs-4kn-read' in str(step.get('with', {}).get('path', '')) for step in native), \
    'the native fixtures job no longer produces the 4Kn files'
job = jobs.get('windows-4kn-fixture')
assert job, 'the 4Kn build needs a job of its own'
assert 0 < job.get('timeout-minutes', 0) <= 20, 'the 4Kn job needs a short job deadline'
assert 'windows-native-read-fixtures' in job.get('needs', []), '4Kn writes the file set ntfs-cli-read.sha256.tsv names'
assert 'windows-4kn-fixture' in jobs['ci-ok']['needs'], 'ci-ok must judge the 4Kn job'
verdict = (root / 'scripts/ci-verdict.sh').read_text()
full = re.search(r'def full: \[([^\]]*)\]', verdict)
assert full and '"windows-4kn-fixture"' in full.group(1), 'a quick run on main skips the 4Kn job like the other Windows fixture jobs'

script = (root / BUILDER).read_text()
declared = re.search(r'\[ValidateSet\(([^)]*)\)\]\s*\[string\]\$Phase', script)
assert declared and re.findall(r"'([^']+)'", declared.group(1)) == PHASES, \
    'the builder runs exactly one named phase per process'

steps = job['steps']
artifact = 'ntfs-windows-native-read-fixtures'
manifest = 'test-disks/ntfs-cli-read.sha256.tsv'
downloads = [(index, step) for index, step in enumerate(steps)
             if step.get('with', {}).get('name') == artifact]
assert len(downloads) == 2, 'the Windows native fixture download must have exactly one retry'
(first_download, download), (retry_download, retry) = downloads
assert retry_download == first_download + 1, 'retry before fixture setup'
assert download.get('continue-on-error') is True, 'an action error must also reach the retry'
assert not retry.get('continue-on-error'), 'a failing retry must stop the job'
assert retry['uses'] == download['uses'] and retry['with'] == download['with'], \
    'the retry must download the same artifact into the same directory'
for required in (f"steps.{download['id']}.outcome", f"steps.{download['id']}.outputs.download-path",
                 f"hashFiles('{manifest}')"):
    assert required in retry['if'], f'the retry must check {required}'
verify = steps[retry_download + 1]
assert 'if' not in verify and not verify.get('continue-on-error'), \
    'the download postcondition must stop the job before fixture setup'
assert manifest in verify['run'] and 'throw' in verify['run'], \
    'the download postcondition must fail clearly on a missing manifest'

phase_steps = [(index, step) for index, step in enumerate(steps) if BUILDER in str(step.get('run', ''))]
ran = [re.search(r'-Phase (\S+)', step['run']).group(1) for _, step in phase_steps]
assert ran == PHASES, f'every phase is one step, in order: {ran}'
for _, step in phase_steps:
    run = ' '.join(step['run'].split())
    phase = re.search(r'-Phase (\S+)', run).group(1)
    assert 0 < step.get('timeout-minutes', 0) <= 3, f'{phase} needs a step deadline of at most three minutes'
    process = re.search(r'scripts/run-fixture-process\.py --timeout-seconds (\d+)', run)
    assert process and int(process.group(1)) <= 120, f'{phase} needs an independent process deadline of at most 120 s'
    assert f'--lifecycle {LIFECYCLE}' in run, f'{phase} must name its last retained phase on timeout'
    assert f'--log-dir tmp/4kn-fixture-process/{phase} ' in run, f'{phase} keeps its own child output'
    assert (step.get('if') == 'always()') == (phase == 'cleanup'), f'only cleanup runs after a failed phase, not {phase}'
first, last = phase_steps[0][0], phase_steps[-1][0]
assert any('tests/python/test_fixture_process.py' in str(step.get('run', '')) for step in steps[:first]), \
    'the process watchdog is proven on this Windows runner before it guards the build'
retain = steps[last + 1]
assert retain.get('if') == 'always()', '4Kn diagnostics must survive a failed or timed-out build'
assert retain.get('uses', '').startswith('actions/upload-artifact@'), '4Kn diagnostics are uploaded right after cleanup'
for path in (LIFECYCLE, 'tmp/4kn-fixture-process/', 'tmp/4kn-fixture/'):
    assert path in retain['with']['path'], f'4Kn diagnostics must retain {path}'
assert retain['with'].get('if-no-files-found') == 'error', 'missing 4Kn diagnostics must fail'
assert any('--test fixture_4kn_windows' in str(step.get('run', '')) for step in steps[last + 1:]), \
    'the image is held to what Windows reported after it is built'

# The volume this crate writes is graded by Windows in the same job (#1396),
# under the same bounds: one phase per process and step.
GRADER = 'test-disks/grade-windows-4kn-write.ps1'
GRADE_PHASES = ['create', 'attach', 'partition', 'import', 'remount', 'chkdsk', 'enumerate', 'cleanup']
grader = (root / GRADER).read_text()
declared = re.search(r'\[ValidateSet\(([^)]*)\)\]\s*\[string\]\$Phase', grader)
assert declared and re.findall(r"'([^']+)'", declared.group(1)) == GRADE_PHASES, \
    'the grader runs exactly one named phase per process'
grading = [(index, step) for index, step in enumerate(steps) if GRADER in str(step.get('run', ''))]
control_steps = [(index, step) for index, step in grading if '-Control' in step['run'].split()]
grade_steps = [(index, step) for index, step in grading if '-Control' not in step['run'].split()]
ran = [re.search(r'-Phase (\S+)', step['run']).group(1) for _, step in grade_steps]
assert ran == GRADE_PHASES, f'every grading phase is one step, in order: {ran}'
ran = [re.search(r'-Phase (\S+)', step['run']).group(1) for _, step in control_steps]
assert ran == [phase for phase in GRADE_PHASES if phase != 'enumerate'], \
    f'the control runs every phase but the listing, in order: {ran}'
assert control_steps[-1][0] < grade_steps[0][0], 'the control is judged before the written volume'
assert re.search(r"'remount' \{.*?-Access ReadOnly", grader, re.S), \
    'the volume Windows judges is attached read-only'
for _, step in grade_steps + control_steps:
    run = ' '.join(step['run'].split())
    phase = re.search(r'-Phase (\S+)', run).group(1)
    assert 0 < step.get('timeout-minutes', 0) <= 3, f'{phase} needs a step deadline of at most three minutes'
    process = re.search(r'scripts/run-fixture-process\.py --timeout-seconds (\d+)', run)
    assert process and int(process.group(1)) <= 120, f'{phase} needs an independent process deadline of at most 120 s'
    name = 'ntfs-4kn-control' if '-Control' in run.split() else 'ntfs-4kn-write'
    assert f'--lifecycle test-disks/{name}.lifecycle.log' in run, f'{phase} must name its last retained phase on timeout'
    assert (step.get('if') == 'always()') == (phase == 'cleanup'), f'only cleanup runs after a failed phase, not {phase}'
writes = [index for index, step in enumerate(steps)
          if str(step.get('run', '')).strip() == 'cargo test --locked --test write_4kn_windows']
assert writes and writes[0] < grade_steps[0][0], 'the volume is written before Windows grades it'
print('4Kn workflow: one bounded step per phase, in a job of its own, diagnostics retained')
PY
pwsh -NoProfile -File "$root/tests/scripts/windows-4kn-fixture-phases.ps1"
