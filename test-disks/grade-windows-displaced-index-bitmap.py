#!/usr/bin/env python3
"""Compare a Windows-authored directory with ntfs-3g on the same captured bytes.

Run capture-windows-displaced-index-bitmap.ps1 in the Windows harness, then
pass its collected guest directory here on Linux with ntfs-3g and FUSE.
"""

import argparse
import hashlib
import re
import subprocess
import tempfile
from pathlib import Path


def run(*arguments):
    return subprocess.run(arguments, check=True, stdout=subprocess.PIPE).stdout


def file_sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def grade(capture):
    vhd = capture / "windows-directory.vhd"
    digest = (capture / "windows-directory.sha256").read_text().strip()
    if file_sha256(vhd) != digest:
        raise ValueError("fixed VHD differs from the Windows-graded capture")

    geometry = dict(
        row.split("=", 1)
        for row in (capture / "partition.txt").read_text().splitlines()
    )
    expected_rows = (capture / "windows-directory.tsv").read_text().splitlines()
    expected = {}
    for row in expected_rows:
        name, length, sha256 = row.split("\t")
        expected[name] = (int(length), sha256)
    if len(expected_rows) != 55_000 or len(expected) != len(expected_rows):
        raise ValueError("Windows manifest must have 55,000 unique file names")

    with tempfile.TemporaryDirectory(
        prefix="displaced-bitmap-", dir=capture
    ) as scratch:
        image = Path(scratch) / "volume.img"
        mount = Path(scratch) / "mount"
        mount.mkdir()
        # A fixed VHD holds the unmodified disk bytes before its footer.
        run(
            "dd",
            f"if={vhd}",
            f"of={image}",
            "bs=4M",
            "iflag=skip_bytes,count_bytes",
            f"skip={geometry['offset']}",
            f"count={geometry['size']}",
            "conv=sparse",
            "status=none",
        )
        if image.stat().st_size != int(geometry["size"]):
            raise ValueError("partition extraction ended early")

        info = run("ntfsinfo", "-F", "/wide", image).decode()
        (capture / "ntfs-3g-attributes.txt").write_text(info)
        attribute = re.search(
            r"Dumping attribute \$BITMAP \(0xb0\)[^\n]*\n(.*?)(?=\n(?:Dumping attribute|End of inode)|\Z)",
            info,
            re.DOTALL,
        )
        if (
            attribute is None
            or not re.search(r"^\s*Resident:\s+No\s*$", attribute[1], re.MULTILINE)
            or not re.search(
                r"^\s*Attribute name:\s+'\$I30'\s*$", attribute[1], re.MULTILINE
            )
        ):
            raise ValueError("ntfsinfo did not find a nonresident $Bitmap:$I30")
        bitmap = run("ntfscat", "-a", "0xb0", "-n", "$I30", image, "/wide")
        (capture / "ntfs-3g-index-bitmap.bin").write_bytes(bitmap)
        blocks = [
            8 * offset + bit
            for offset, byte in enumerate(bitmap)
            for bit in range(8)
            if byte & (1 << bit)
        ]
        if len(blocks) <= 64:
            raise ValueError(f"bitmap marks only {len(blocks)} live index blocks")
        index_header = re.search(r"Index Block Size:\s+(\d+)", info)
        if index_header is None or int(index_header[1]) != 4096:
            raise ValueError("the Windows fixture must have 4 KiB INDX blocks")
        block_size = 4096
        allocation = run("ntfscat", "-a", "0xa0", "-n", "$I30", image, "/wide")
        if len(allocation) % block_size:
            raise ValueError("$INDEX_ALLOCATION ends inside an INDX block")
        for block in blocks:
            start = block * block_size
            if allocation[start : start + 4] != b"INDX":
                raise ValueError(f"bitmap marks block {block} without an INDX header")

        run("ntfs-3g", "-o", "ro,norecover", image, mount)
        try:
            actual = {
                entry.name: (entry.stat().st_size, file_sha256(entry))
                for entry in (mount / "wide").iterdir()
            }
        finally:
            run("fusermount", "-u", mount)
        if actual != expected:
            for name in sorted(actual.keys() | expected.keys()):
                if actual.get(name) != expected.get(name):
                    raise ValueError(
                        f"{name}: Windows {expected.get(name)}, ntfs-3g {actual.get(name)}"
                    )
        print(f"VHD SHA-256 {digest}")
        print(f"NTFS partition SHA-256 {file_sha256(image)}")
        print(
            f"Nonresident $Bitmap:$I30: {len(bitmap)} bytes, {len(blocks)} live INDX blocks "
            f"in {len(allocation) // block_size} allocation slots"
        )
        print(
            f"ntfs-3g matched Windows on {len(actual)} names, lengths and SHA-256 hashes"
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    grade(parser.parse_args().capture.resolve())
