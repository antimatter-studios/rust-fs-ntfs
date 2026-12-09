#!/usr/bin/env bash
# Every job that checks this repository out reports what it held: its
# cgroup's memory, and the disk it read, wrote and left in the workspace
# (#642, #700).
#
# `scripts/job-memory.sh start` right after the checkout (the step that
# provides the script) leaves a sampler behind, and `scripts/job-memory.sh
# report 4096` as the last step, under `if: always()`, stops it and prints the
# memory and disk lines, so a failed job still says what it held.
#
# A job's cost is not predicted by its name: `fixtures` writes a 3 GiB image
# and runs no test. So every job that checks this repository out carries the
# pair. A job that calls another workflow (`uses:`) has no steps of its own,
# and a job that checks out only another repository (`repository:`) has no
# script to run; neither is required to report. A runner with no cgroup v2
# (Windows, macOS) prints "unknown" and passes.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
cd "$REPO"

python3 - <<'PY'
import glob, pathlib, sys, yaml
bad = []
checked = 0
for path in sorted(glob.glob('.github/workflows/*.yml')):
    doc = yaml.safe_load(pathlib.Path(path).read_text())
    if not isinstance(doc, dict):
        continue
    for name, job in (doc.get('jobs') or {}).items():
        if 'uses' in job:
            continue
        steps = job.get('steps') or []
        own = [s for s in steps
               if 'actions/checkout@' in str(s.get('uses', ''))
               and 'repository' not in (s.get('with') or {})]
        if not own:
            continue
        checked += 1
        runs = [str(s.get('run', '')) for s in steps]
        starts = [i for i, r in enumerate(runs) if 'job-memory.sh start' in r]
        reports = [i for i, r in enumerate(runs) if 'job-memory.sh report' in r]
        where = f'{path} job {name}'
        if len(starts) != 1:
            bad.append(f'{where}: {len(starts)} "scripts/job-memory.sh start" steps, not one')
        if len(reports) != 1:
            bad.append(f'{where}: {len(reports)} "scripts/job-memory.sh report" steps, not one')
            continue
        if reports[0] != len(steps) - 1:
            bad.append(f'{where}: the report is not the last step')
        if starts and starts[0] > reports[0]:
            bad.append(f'{where}: reports before it starts the sampler')
        cond = str(steps[reports[0]].get('if') or '').replace('${{', '').replace('}}', '').strip()
        if cond not in ('always()', '!cancelled()'):
            bad.append(f'{where}: the report runs only on success')
        if 'report-peak-memory' in ' '.join(runs):
            bad.append(f'{where}: still calls the removed report-peak-memory.sh')
if checked < 8:
    bad.append(f'only {checked} jobs check this repository out; the scan finds nothing to check')
print('\n'.join(bad) if bad else f'ok {checked} jobs that check this repository out report their resources')
sys.exit(bool(bad))
PY
