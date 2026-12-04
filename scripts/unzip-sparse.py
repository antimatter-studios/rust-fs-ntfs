#!/usr/bin/env python3
"""unzip-sparse.py ZIP DIR

Extract ZIP into DIR, leaving every all-zero 1 MiB block of each file as a
hole instead of writing it.

The Windows-authored fixtures are 256 MiB volumes that are almost all zeros.
actions/download-artifact extracts them dense: 3.3 GB written to the runner's
disk for each job that downloads them, which scripts/sparse-fixtures.sh then
gives back. Downloading the zip unextracted (`skip-decompress: true`) and
extracting it here writes the zip (tens of MB) and the non-zero blocks only.

Every byte a reader sees is the same as a dense extraction: a hole reads as
zeros, the file is truncated to the member's full size, and zipfile checks each
member's CRC-32 as it is read, so a damaged zip fails here and names the member.
It refuses a member whose path is absolute or climbs out of DIR.
"""
import os
import sys
import zipfile

BLOCK = 1 << 20
ZERO = bytes(BLOCK)


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: unzip-sparse.py ZIP DIR", file=sys.stderr)
        return 2
    archive, dest = sys.argv[1], os.path.realpath(sys.argv[2])
    os.makedirs(dest, exist_ok=True)
    files = written = size = 0
    with zipfile.ZipFile(archive) as zf:
        for info in zf.infolist():
            target = os.path.realpath(os.path.join(dest, info.filename))
            if os.path.isabs(info.filename) or not (target == dest or target.startswith(dest + os.sep)):
                print(f"unzip-sparse: refusing {info.filename!r}: outside {dest}", file=sys.stderr)
                return 1
            if info.is_dir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as out:
                while True:
                    block = src.read(BLOCK)
                    if not block:
                        break
                    if block == ZERO[: len(block)]:
                        out.seek(len(block), os.SEEK_CUR)
                    else:
                        out.write(block)
                        written += len(block)
                out.truncate(info.file_size)
            files += 1
            size += info.file_size
    print(
        f"unzip-sparse: {files} files from {archive} into {dest}, "
        f"{size // BLOCK} MiB of contents, {written // BLOCK} MiB written"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
