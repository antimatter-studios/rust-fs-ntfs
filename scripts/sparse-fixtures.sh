#!/usr/bin/env bash
# sparse-fixtures.sh DIR
#
# Give the zero-filled ranges of every DIR/*.img back to the file system,
# without changing one byte any reader sees.
#
# actions/download-artifact writes every file dense. The Windows-authored
# fixtures are 256 MiB volumes that are almost all zeros: 13 of them took
# 3.3 GB of a runner's work volume, and 82 MB after `fallocate --dig-holes`
# (measured in a CI runner pod at 9b3f554). Digging holes only deallocates
# blocks that already read as zeros, so the contents stay as they were.
#
# This proves that instead of assuming it. It writes the SHA-256 of every
# image before and after to tmp/logs/sparse-fixtures.before.sha256 and
# .after.sha256, prints both lists, and fails, naming each image, if any
# digest changed. It prints the image count and the allocated size before
# and after.
#
# It fails, never skips, when DIR holds no image or fallocate is missing.
set -euo pipefail

dir="${1:?usage: sparse-fixtures.sh DIR}"
logs=tmp/logs
mkdir -p "$logs"

command -v fallocate >/dev/null || {
    echo "sparse-fixtures: fallocate (util-linux) is missing" >&2
    exit 1
}

shopt -s nullglob
images=("$dir"/*.img)
if [ "${#images[@]}" -eq 0 ]; then
    echo "sparse-fixtures: no images in $dir" >&2
    exit 1
fi

before="$logs/sparse-fixtures.before.sha256"
after="$logs/sparse-fixtures.after.sha256"

allocated() { du -k --total "${images[@]}" | tail -n 1 | cut -f1; }

sha256sum "${images[@]}" > "$before"
kib_before=$(allocated)
for image in "${images[@]}"; do
    fallocate --dig-holes "$image"
done
sha256sum "${images[@]}" > "$after"
kib_after=$(allocated)

echo "SHA-256 before digging holes:"; cat "$before"
echo "SHA-256 after digging holes:"; cat "$after"
if ! cmp -s "$before" "$after"; then
    echo "sparse-fixtures: an image's contents changed:" >&2
    diff "$before" "$after" >&2 || true
    exit 1
fi

echo "sparse-fixtures: ${#images[@]} images in $dir, SHA-256 identical before and after," \
     "allocated $((kib_before / 1024)) MiB before, $((kib_after / 1024)) MiB after"
