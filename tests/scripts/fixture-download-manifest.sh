#!/usr/bin/env bash
# A partial download of ntfs-windows-native-read-fixtures fails right after
# the download, naming the artifact. Run 47351656101's download step ended
# with success and test-disks only partly written, and the next step blamed
# the producer for a missing file (actions/download-artifact#454).
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
tool="$root/scripts/fixture-manifest.py"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

# The producer lists files and directories; the manifest names each file.
cd "$work"
mkdir -p "test-disks/a b.tsv.bytes/inner"
printf 'image' >test-disks/one.img
printf 'record' >test-disks/one.tsv
printf 'stream' >"test-disks/a b.tsv.bytes/inner/0"
printf 'not uploaded' >test-disks/other.img
manifest=test-disks/artifact.sha256.tsv
export FIXTURES=$'test-disks/one.img\ntest-disks/one.tsv\n\ntest-disks/a b.tsv.bytes/\n'
export GITHUB_OUTPUT="$work/output"
python3 "$tool" write "$manifest" --paths-from-env FIXTURES --github-output paths >/dev/null
[ "$(cut -f2 "$manifest")" = $'a b.tsv.bytes/inner/0\none.img\none.tsv' ] \
    || fail "the manifest names every uploaded file, relative to it: $(cat "$manifest")"
grep -q "$(sha256sum test-disks/one.img | cut -d' ' -f1)	one.img" "$manifest" || fail 'the manifest holds each SHA-256'
python3 - "$GITHUB_OUTPUT" <<'PY' || fail 'the upload path is the listed paths and the manifest'
import re, sys
text = open(sys.argv[1]).read()
match = re.fullmatch(r"paths<<(\S+)\n(.*)\n\1\n", text, re.S)
assert match, text
assert match.group(2).splitlines() == [
    'test-disks/one.img', 'test-disks/one.tsv', 'test-disks/a b.tsv.bytes/', 'test-disks/artifact.sha256.tsv'], match.group(2)
PY
FIXTURES='test-disks/never-made.img' python3 "$tool" write "$manifest" --paths-from-env FIXTURES 2>/dev/null \
    && fail 'a path the producer did not make is refused'

check() { python3 "$tool" check "$manifest" --artifact ntfs-windows-native-read-fixtures; }
check >/dev/null || fail 'a complete download passes'

# Each way a download can come up short fails, and names the artifact.
expect_incomplete() {
    local what="$1" detail="$2" out
    if out="$(check 2>&1)"; then fail "$what passed the check"; fi
    grep -q 'artifact download incomplete: ntfs-windows-native-read-fixtures' <<<"$out" || fail "$what: $out"
    grep -q "$detail" <<<"$out" || fail "$what does not say '$detail': $out"
}
mv test-disks/one.img "$work/held"
expect_incomplete 'a missing image' 'missing: one.img'
mv "$work/held" test-disks/one.img
mv "test-disks/a b.tsv.bytes" "$work/held"
expect_incomplete 'a missing directory' 'missing: a b.tsv.bytes/inner/0'
mv "$work/held" "test-disks/a b.tsv.bytes"
printf 'imag' >test-disks/one.img
expect_incomplete 'a truncated image' 'wrong SHA-256: one.img'
printf 'image' >test-disks/one.img
cp "$manifest" "$work/held"
: >"$manifest"
expect_incomplete 'an empty manifest' 'empty or malformed'
rm "$manifest"
expect_incomplete 'a missing manifest' 'its manifest .* is missing'
cp "$work/held" "$manifest"
check >/dev/null || fail 'the restored download passes'

# ci.yml: the producer uploads exactly what it listed, manifest included, and
# every consumer checks the manifest in the step right after its download.
python3 - "$root" <<'PY'
import pathlib
import sys

import yaml

ARTIFACT = 'ntfs-windows-native-read-fixtures'
MANIFEST = 'test-disks/ntfs-windows-native-read-fixtures.sha256.tsv'
jobs = yaml.safe_load((pathlib.Path(sys.argv[1]) / '.github/workflows/ci.yml').read_text())['jobs']
uploads, downloads = [], []
for name, job in jobs.items():
    steps = job.get('steps', [])
    for index, step in enumerate(steps):
        if step.get('with', {}).get('name') != ARTIFACT:
            continue
        uses = step.get('uses', '')
        kind = uses.split('@')[0]
        assert kind == 'antimatter-studios/rust-fs-core/.github/actions/upload-artifact' or kind == 'actions/download-artifact', \
            f'{name}: artifact step uses {uses!r}, not one of the shared upload or direct download actions'
        (uploads if kind == 'antimatter-studios/rust-fs-core/.github/actions/upload-artifact' else downloads).append((name, steps, index))
assert len(uploads) == 1, f'one producer uploads {ARTIFACT}: {uploads}'
name, steps, index = uploads[0]
listing = next((s for s in steps[:index] if 'fixture-manifest.py write' in s.get('run', '')), None)
assert listing, f'{name} writes the manifest before its upload'
assert f'write {MANIFEST}' in listing['run'] and '--github-output paths' in listing['run'], listing['run']
assert steps[index]['with']['path'] == '${{ steps.%s.outputs.paths }}' % listing['id'], \
    'the upload takes its paths from the manifest step, so the two lists cannot drift'
paths = listing['env'][listing['run'].split('--paths-from-env ')[1].split()[0]].split()
assert paths and all(p.startswith('test-disks/') for p in paths), 'every file lands in test-disks, beside the manifest'
assert downloads, f'something downloads {ARTIFACT}'
for name, steps, index in downloads:
    assert steps[index]['with'].get('path') == 'test-disks', f'{name} downloads into test-disks'
    after = steps[index + 1] if index + 1 < len(steps) else {}
    run = after.get('run', '')
    assert 'fixture-manifest.py check' in run and MANIFEST in run and f'--artifact {ARTIFACT}' in run, \
        f'{name}: the step after the download checks the manifest, not {after.get("name")!r}'
    assert 'if' not in after and not after.get('continue-on-error'), f'{name}: the check always stops the job'
PY
echo 'fixture-download-manifest: ok'
