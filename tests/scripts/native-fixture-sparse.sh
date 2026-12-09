#!/usr/bin/env bash
# The Linux fixture consumer must restore both the image and its evidence.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
mkdir -p "$repo/tmp"
scratch="$(mktemp -d "$repo/tmp/native-fixture-sparse.XXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT
python3 - "$repo" "$scratch" <<'PY'
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import yaml

repo, scratch = map(Path, sys.argv[1:])
unpack = [sys.executable, repo / "scripts/unpack-native-fixtures.py"]
archive = scratch / "fixtures.zip"
target = scratch / "restored"
target.mkdir()
workflow = yaml.safe_load((repo / ".github/workflows/ci.yml").read_text())
# The upload's path is the manifest step's output list, so read the list the
# workflow itself publishes, not the expression naming it.
manifest = next(
    step
    for step in workflow["jobs"]["windows-native-read-fixtures"]["steps"]
    if step.get("id") == "native-fixture-manifest"
)
roots = {
    line.strip().removeprefix("test-disks/").rstrip("/"): line.strip().endswith("/")
    for line in manifest["env"]["NATIVE_READ_FIXTURES"].splitlines()
}
stream_bytes = "05109006ab31427989849cd69d82edf1.bin"
entries = {}
for path, directory in roots.items():
    if directory:
        entries[f"{path}/{stream_bytes}"] = b""
    elif path.endswith(".streams.tsv"):
        entries[path] = f"/example\tempty\t0\t0\t{stream_bytes}\n".encode()
    else:
        entries[path] = b"fixture evidence"
image_name = "ntfs-cli-read.img"
control_name = "ntfs-attrlist.img"
size = 8 * 1024 * 1024
with (scratch / "disk.img").open("wb") as source:
    source.seek(513)
    source.write(b"partition")
    source.seek(size // 2)
    source.write(b"data")
    source.truncate(size + 17)


def make_zip(omit=None, unsafe=False):
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as fixture:
        for path, data in entries.items():
            if path == omit:
                continue
            if path == image_name:
                fixture.write(scratch / "disk.img", path)
            else:
                fixture.writestr(path, data)
        if unsafe:
            fixture.writestr("../escaped", b"unexpected")


unrelated = target / "ntfs-basic.img"
unrelated.write_bytes(b"locally built fixture")
make_zip(omit=control_name)
(target / control_name).write_bytes(b"old wrong-image control")
result = subprocess.run([*unpack, archive, target], capture_output=True, check=False)
assert result.returncode != 0, "accepted a partial archive over a stale wrong-image control"
assert control_name.encode() in result.stderr
assert sorted(path.name for path in target.iterdir()) == [unrelated.name]

make_zip()
subprocess.run([*unpack, archive, target], check=True, stdout=subprocess.DEVNULL)
image = target / image_name
with image.open("rb") as restored:
    assert os.fstat(restored.fileno()).st_size == size + 17
    restored.seek(513)
    assert restored.read(9) == b"partition"
    restored.seek(size // 2)
    assert restored.read(4) == b"data"
    assert restored.read(32) == bytes(32)
    restored.seek(-17, os.SEEK_END)
    assert restored.read() == bytes(17)
assert image.stat().st_blocks * 512 < size // 4
assert (target / "ntfs-cli-read.directory.json").read_bytes() == b"fixture evidence"
assert (target / f"ntfs-stat.streams.tsv.bytes/{stream_bytes}").read_bytes() == b""
stale = target / "ntfs-stat.streams.tsv.bytes" / "old.bin"
stale.write_bytes(b"obsolete")
subprocess.run([*unpack, archive, target], check=True, stdout=subprocess.DEVNULL)
assert not stale.exists()
assert unrelated.read_bytes() == b"locally built fixture"

for missing in ("ntfs-cli-read.directory.json", f"ntfs-stat.streams.tsv.bytes/{stream_bytes}"):
    make_zip()
    subprocess.run([*unpack, archive, target], check=True, stdout=subprocess.DEVNULL)
    make_zip(omit=missing)
    result = subprocess.run([*unpack, archive, target], capture_output=True, check=False)
    assert result.returncode != 0 and missing.encode() in result.stderr
    assert sorted(path.name for path in target.iterdir()) == [unrelated.name]

make_zip(unsafe=True)
result = subprocess.run([*unpack, archive, target], capture_output=True, check=False)
assert result.returncode != 0 and b"unsafe or duplicate fixture path" in result.stderr
assert not (scratch / "escaped").exists()
assert sorted(path.name for path in target.iterdir()) == [unrelated.name]
PY
echo "native-fixture-sparse: sparse contents, complete evidence, stale cleanup and archive path guard passed"
