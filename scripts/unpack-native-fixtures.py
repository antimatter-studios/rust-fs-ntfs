#!/usr/bin/env python3
"""Extract a native fixture ZIP without writing zero blocks in raw disk images."""

import hashlib
import shutil
import stat
import sys
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

BLOCK = 4096
CHUNK = 1024 * 1024


# The script-tier test checks this list against the producer's upload step.
FIXTURE_FILES = set(
    """
usn-v2-capture.bin
usn-v2-capture.tsv
usn-journal-data.tsv
usn-read-probe.tsv
ntfs-attrlist.img
ntfs-salvage-streams.img
ntfs-salvage-streams.tsv
ntfs-attrlist.streams.tsv
ntfs-attrlist-names.img
ntfs-attrlist-names.names.tsv
ntfs-compressed.img
ntfs-compressed.sha256.tsv
ntfs-symlink.img
ntfs-symlink.targets.tsv
ntfs-cli-read.img
ntfs-cli-read.ntfsinfo.txt
ntfs-cli-read.directory.json
ntfs-cli-read.sha256.tsv
win32-name-verdicts.tsv
ntfs-ea.img
ntfs-ea.names.tsv
ntfs-ea.query.tsv
ntfs-format-64k.img
ntfs-usnjrnl.img
ntfs-usnjrnl.query.txt
ntfs-usnjrnl.records.csv
ntfs-inventory.img
ntfs-inventory.fileids.txt
ntfs-stat.img
ntfs-stat.windows.tsv
ntfs-stat.streams.tsv
ntfs-ls-recursive.img
ntfs-ls-recursive.windows.tsv
ntfs-i30-slack.img
ntfs-i30-slack.manifest.json
""".split()
)
STREAM_REPORTS = ("ntfs-attrlist.streams.tsv", "ntfs-stat.streams.tsv")
STREAM_DIRS = {f"{report}.bytes" for report in STREAM_REPORTS}
FIXTURE_ROOTS = sorted(FIXTURE_FILES | STREAM_DIRS)


def unpack_image(source, target, size):
    digest = hashlib.sha256()
    with target.open("xb") as out:
        while chunk := source.read(CHUNK):
            digest.update(chunk)
            for offset in range(0, len(chunk), BLOCK):
                block = chunk[offset : offset + BLOCK]
                if block.count(0) == len(block):
                    out.seek(len(block), 1)
                else:
                    out.write(block)
        out.truncate(size)
    expected = digest.hexdigest()
    with target.open("rb") as image:
        actual = hashlib.file_digest(image, "sha256").hexdigest()
    if actual != expected:
        raise ValueError(f"{target.name}: SHA-256 differs from the ZIP entry")
    return actual


def validate_fixtures(stage, extracted):
    missing = FIXTURE_FILES - extracted
    if missing:
        raise ValueError(f"missing native fixtures: {', '.join(sorted(missing))}")
    for name in sorted(FIXTURE_FILES):
        if (stage / name).stat().st_size == 0:
            raise ValueError(f"empty native fixture: {name}")

    expected = FIXTURE_FILES.copy()
    for report in STREAM_REPORTS:
        with (stage / report).open(encoding="utf-8-sig") as rows:
            for number, row in enumerate(rows, 1):
                fields = row.rstrip("\n").split("\t")
                if len(fields) != 5:
                    raise ValueError(f"{report}:{number}: expected five stream fields")
                byte_file = PurePosixPath(fields[4])
                if (
                    byte_file.name != fields[4]
                    or byte_file.suffix != ".bin"
                    or "\\" in fields[4]
                ):
                    raise ValueError(f"{report}:{number}: invalid stream byte filename")
                name = f"{report}.bytes/{byte_file}"
                if name in expected:
                    raise ValueError(
                        f"{report}:{number}: duplicate stream byte file: {name}"
                    )
                if name not in extracted:
                    raise ValueError(
                        f"{report}:{number}: missing stream byte file: {name}"
                    )
                if (stage / name).stat().st_size != int(fields[2]):
                    raise ValueError(
                        f"{report}:{number}: stream byte file size differs: {name}"
                    )
                expected.add(name)

    # The artifact carries its own manifest, which the upload lists with the
    # fixtures (fixture-manifest.py --github-output). It is not a fixture.
    extras = extracted - expected - {"ntfs-windows-native-read-fixtures.sha256.tsv"}
    if extras:
        raise ValueError(f"unexpected native fixtures: {', '.join(sorted(extras))}")


def stage_archive(archive, stage):
    extracted = set()
    seen = set()
    images = []
    with zipfile.ZipFile(archive) as fixtures:
        for entry in fixtures.infolist():
            name = PurePosixPath(entry.filename)
            if (
                name.is_absolute()
                or not name.parts
                or ".." in name.parts
                or "\\" in entry.filename
                or stat.S_ISLNK(entry.external_attr >> 16)
                or name in seen
            ):
                raise ValueError(
                    f"unsafe or duplicate fixture path: {entry.filename!r}"
                )
            seen.add(name)
            if entry.is_dir():
                continue
            target = stage / name
            target.parent.mkdir(parents=True, exist_ok=True)
            with fixtures.open(entry) as source:
                if target.suffix == ".img":
                    digest = unpack_image(source, target, entry.file_size)
                    images.append((name, digest, target.stat()))
                else:
                    with target.open("xb") as out:
                        shutil.copyfileobj(source, out, CHUNK)
            extracted.add(name.as_posix())
    validate_fixtures(stage, extracted)
    return images


def retire_previous_fixtures(destination, previous):
    # Only retire paths owned by this artifact. Other fixtures share test-disks.
    existing = []
    for name in FIXTURE_ROOTS:
        output = destination / name
        if output.is_symlink():
            raise ValueError(f"symlink in fixture destination: {output}")
        if output.exists():
            valid_type = output.is_dir() if name in STREAM_DIRS else output.is_file()
            if not valid_type:
                raise ValueError(f"unexpected fixture destination type: {output}")
            existing.append(name)
    for name in existing:
        (destination / name).replace(previous / name)


def unpack(archive, destination):
    destination = destination.resolve(strict=True)
    with tempfile.TemporaryDirectory(
        prefix=".native-fixtures-", dir=destination
    ) as temporary:
        stage = Path(temporary) / "staged"
        stage.mkdir()
        previous = Path(temporary) / "previous"
        previous.mkdir()
        # Clear the active paths before validating the new ZIP so a failed
        # restore cannot leave the previous run's files available to readers.
        retire_previous_fixtures(destination, previous)
        images = stage_archive(archive, stage)

        published = []
        try:
            for name in FIXTURE_ROOTS:
                (stage / name).replace(destination / name)
                published.append(name)
        except OSError:
            for name in reversed(published):
                (destination / name).replace(stage / name)
            raise

        for name, digest, info in images:
            print(
                f"{digest}  {name} ({info.st_size} logical, {info.st_blocks * 512} allocated bytes)"
            )


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: unpack-native-fixtures.py FIXTURES.zip DESTINATION")
    unpack(Path(sys.argv[1]), Path(sys.argv[2]))
