#!/usr/bin/env bash
# The Slate oracle's Windows jobs check what they download (run 47374281974):
# actions/download-artifact logged "Starting download" and nothing after on
# two shards' runners, which then failed on a missing image and on an image
# with the wrong bytes. Each Windows download is now checked against the
# SHA-256s its producer recorded, retried once, and checked again, and
# test-disks/verify-slate-download.ps1 names the file that is missing.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
command -v pwsh >/dev/null || { echo 'FAIL: install PowerShell with chore setup:tools' >&2; exit 1; }

python3 - "$root" <<'PY'
import pathlib
import sys

import yaml

VERIFY = './test-disks/verify-slate-download.ps1'
PIN = 'actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333'
root = pathlib.Path(sys.argv[1])
jobs = yaml.safe_load((root / '.github/workflows/slate-oracle.yml').read_text())['jobs']


def pair(job_name, artifact):
    steps = jobs[job_name]['steps']
    downloads = [(index, step) for index, step in enumerate(steps)
                 if str(step.get('with', {}).get('name', '')).startswith(artifact)]
    assert len(downloads) == 2, f'{job_name}: the download must have exactly one retry'
    (first_at, first), (retry_at, retry) = downloads
    assert first['uses'] == retry['uses'] and first['with'] == retry['with'], \
        f'{job_name}: the retry must download the same artifact into the same directory'
    assert first['uses'] == PIN, f'{job_name}: download-artifact v8.0.2, pinned by commit'
    assert first.get('continue-on-error') is True and not retry.get('continue-on-error'), \
        f'{job_name}: only the first attempt may fail without stopping the job'
    assert all(0 < step.get('timeout-minutes', 0) <= 3 for step in (first, retry)), \
        f'{job_name}: a stalled download needs a step deadline'
    return steps, first_at, first, retry_at, retry


# windows-cases downloads the writer ZIP undecompressed (#1534) and restores it
# sparsely, so the retry follows the download directly and the verifier runs on
# the restored files, in the restore step, before anything else reads them.
steps, first_at, first, retry_at, retry = pair('windows-cases', 'slate-writer-cases-')
assert first['with'].get('skip-decompress') is True, 'windows-cases: the writer ZIP is restored sparsely'
assert retry_at == first_at + 1, 'windows-cases: the retry follows the download'
for required in (f"steps.{first['id']}.outcome", f"steps.{first['id']}.outputs.download-path"):
    assert required in retry['if'], f'windows-cases: the retry must check {required}'
restore = steps[retry_at + 1]
assert 'if' not in restore and not restore.get('continue-on-error'), 'windows-cases: the restore stops the job'
env = restore['env']['WRITER_ARCHIVE_DIR']
for required in (f"steps.{first['id']}.outputs.download-path", f"steps.{retry['id']}.outputs.download-path"):
    assert required in env, f'windows-cases: the restore reads {required}'
run = restore['run']
assert 'restore-slate-writer.ps1' in run and 'no download-path' in run, run
tail = ' '.join(run.split()[run.split().index(VERIFY):])
assert tail.startswith(f'{VERIFY} -Kind writer-cases -Dir tmp/writer-input '), \
    'windows-cases: the restored files are checked against their recorded SHA-256s'
assert run.index('restore-slate-writer.ps1') < run.index(VERIFY), 'windows-cases: verify what was restored'
readers = [index for index, step in enumerate(steps) if 'build-slate-oracle-cases.ps1' in str(step.get('run', ''))]
assert readers and readers[0] > retry_at + 1, 'windows-cases: nothing reads the download before it is verified'

# slate-writes-windows downloads plain files: check, retry once, check again.
steps, first_at, first, retry_at, retry = pair('slate-writes-windows', 'slate-oracle-writes-')
check, verify = steps[first_at + 1], steps[retry_at + 1]
assert retry_at == first_at + 2, 'slate-writes-windows: the check sits between the download and its retry'
assert first['with']['path'] == 'tmp/slate-writes-input/writes', 'slate-writes-windows: the artifact is writes/'
for step, after in ((check, first), (verify, retry)):
    run = ' '.join(step['run'].split())
    assert run.startswith(f'{VERIFY} -Kind slate-writes -Dir tmp/slate-writes-input '), \
        f'slate-writes-windows: {step["name"]} must run the verifier on the downloaded directory'
    assert f"steps.{after['id']}.outputs.download-path" in step['env']['DOWNLOAD_PATH'], \
        f'slate-writes-windows: {step["name"]} must refuse a download that never reported completion'
assert check.get('continue-on-error') is True, 'slate-writes-windows: a failed first check must reach the retry'
for required in (f"steps.{first['id']}.outcome", f"steps.{check['id']}.outcome"):
    assert required in retry['if'], f'slate-writes-windows: the retry must check {required}'
assert not verify.get('continue-on-error') and verify['if'] == f"steps.{retry['id']}.outcome != 'skipped'", \
    'slate-writes-windows: a retried download must pass the verifier or stop the job'
readers = [index for index, step in enumerate(steps) if 'build-slate-oracle-cases.ps1' in str(step.get('run', ''))]
assert readers and readers[0] > retry_at + 1, 'slate-writes-windows: nothing reads the download before it is verified'
print('slate-oracle downloads: checked, retried once, and checked again before use')
PY

# --- the verifier itself ---------------------------------------------------
mkdir -p "$root/tmp"
sandbox="$(mktemp -d "$root/tmp/slate-oracle-downloads.XXXXXX")"
trap 'rm -rf "$sandbox"' EXIT
fails=0
sha() { sha256sum "$1" | cut -d' ' -f1; }
verify() { pwsh -NoProfile -File "$root/test-disks/verify-slate-download.ps1" "$@" 2>&1; }
expect() {  # expect NAME WANT(pass|text that must appear in the refusal) ARGS...
    local name="$1" want="$2" out rc
    shift 2
    out="$(verify "$@")" && rc=0 || rc=$?
    if [ "$want" = pass ]; then
        [ "$rc" -eq 0 ] && echo "ok $name" || { echo "not ok $name: $out" >&2; fails=$((fails + 1)); }
    elif [ "$rc" -ne 0 ] && grep -qF -- "$want" <<<"$out"; then
        echo "ok $name"
    else
        echo "not ok $name (exit $rc, wanted '$want'): $out" >&2; fails=$((fails + 1))
    fi
}

writer="$sandbox/writer"
mkdir -p "$writer/slate-writer/images" "$writer/slate-writer/lab-source"
printf 'populate' >"$writer/slate-writer/images/cli-a.img"
printf 'write-at' >"$writer/slate-writer/images/cli-b.img"
printf 'lab' >"$writer/slate-writer/lab-source/slate-write-lab-source.img"
printf 'case\tscenario\timage\tsha256\ncli-a\tcli-a\tcli-a.img\t%s\ncli-b\tcli-b\tcli-b.img\t%s\n' \
    "$(sha "$writer/slate-writer/images/cli-a.img")" "$(sha "$writer/slate-writer/images/cli-b.img")" \
    >"$writer/slate-writer/captures.tsv"
printf '{"schema":1,"lab_source_sha256":"%s"}\n' "$(sha "$writer/slate-writer/lab-source/slate-write-lab-source.img")" \
    >"$writer/slate-writer/lab-source/slate-write-lab-source.img.json"
expect 'writer-cases: a whole download passes' pass -Kind writer-cases -Dir "$writer" -DownloadPath "$writer"
expect 'writer-cases: no download-path is refused' 'exited before reporting completion' -Kind writer-cases -Dir "$writer"
mv "$writer/slate-writer/images/cli-b.img" "$sandbox/cli-b.img"
expect 'writer-cases: a missing image is named' 'missing' -Kind writer-cases -Dir "$writer" -DownloadPath x
grep -q 'cli-b.img' <<<"$(verify -Kind writer-cases -Dir "$writer" -DownloadPath x)" \
    && echo 'ok writer-cases: the refusal names the missing image' \
    || { echo 'not ok writer-cases: the refusal does not name cli-b.img' >&2; fails=$((fails + 1)); }
printf 'write-a' >"$writer/slate-writer/images/cli-b.img"
expect 'writer-cases: a changed image is refused' 'wrong bytes' -Kind writer-cases -Dir "$writer" -DownloadPath x
mv "$sandbox/cli-b.img" "$writer/slate-writer/images/cli-b.img"
rm "$writer/slate-writer/lab-source/slate-write-lab-source.img"
expect 'writer-cases: a missing lab source is named' 'slate-write-lab-source.img' -Kind writer-cases -Dir "$writer" -DownloadPath x
: >"$writer/slate-writer/captures.tsv"
expect 'writer-cases: an empty manifest is refused' 'empty' -Kind writer-cases -Dir "$writer" -DownloadPath x
rm "$writer/slate-writer/captures.tsv"
expect 'writer-cases: a missing manifest is named' 'captures.tsv' -Kind writer-cases -Dir "$writer" -DownloadPath x

writes="$sandbox/writes"
mkdir -p "$writes/writes/images"
printf 'copy' >"$writes/writes/images/w1.img"
printf 'case\tsource\tresult\twritten_sha256\nw1\tlab\twritten\t%s\nw2\tlab\trefused\t-\n' \
    "$(sha "$writes/writes/images/w1.img")" >"$writes/writes/slate-writes.tsv"
expect 'slate-writes: a whole download passes, unwritten rows need no copy' pass -Kind slate-writes -Dir "$writes" -DownloadPath x
printf 'other' >"$writes/writes/images/w1.img"
expect 'slate-writes: a changed copy is refused' 'wrong bytes' -Kind slate-writes -Dir "$writes" -DownloadPath x
rm "$writes/writes/images/w1.img"
expect 'slate-writes: a missing copy is named' 'w1.img' -Kind slate-writes -Dir "$writes" -DownloadPath x

[ "$fails" -eq 0 ] || { echo "slate-oracle-downloads: $fails verifier check(s) failed" >&2; exit 1; }
echo 'slate-oracle downloads: the verifier refuses a missing, empty or changed file by name'
