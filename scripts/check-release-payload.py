#!/usr/bin/env python3
"""Verify the repository files declared for the CLI release tarball."""

import hashlib
import sys
import tomllib
from pathlib import Path


REQUIRED_LICENSES = ("LICENSE-APACHE", "LICENSE-MIT", "NOTICE", "THIRD-PARTY-LICENSES.md")
CAVEATS = "packaging/CAVEATS"
# The two static licence files distributed by this repository. Digest the
# reviewed text with LF endings so Windows checkouts can use CRLF. A change
# to the text needs licence review before updating its digest.
REVIEWED_LICENSE_DIGESTS = {
    "LICENSE-APACHE": "1970c7b04567ce933b18562e8ddd2893bd491e5ddb8a1d97f36d2c2164ac2417",
    "LICENSE-MIT": "50fc10dda46e5f04fbdc22d821f7fb0eedc90dcec611718c5cb155603ee6fb9d",
}


def main(manifest):
    with open(manifest, "rb") as source:
        package = tomllib.load(source)["package"]["metadata"]["package-cli"]
    licenses = package.get("licenses")
    if not isinstance(licenses, list) or not all(isinstance(name, str) for name in licenses):
        print("[package.metadata.package-cli] licenses must list file names", file=sys.stderr)
        return 1
    failed = False
    for name in REQUIRED_LICENSES:
        if name in licenses:
            print(f"ok the release tarball ships {name}")
        else:
            print(
                f"the release tarball does not ship {name} ([package.metadata.package-cli] licenses)",
                file=sys.stderr,
            )
            failed = True
    for name in licenses:
        if name not in REQUIRED_LICENSES:
            print(f"the release tarball declares an unreviewed licence file {name!r}", file=sys.stderr)
            failed = True
    caveats = package.get("caveats", CAVEATS)
    if caveats != CAVEATS:
        print(f"the release tarball declares an unreviewed caveats source {caveats!r}", file=sys.stderr)
        failed = True
    if failed:
        return 1

    for name, expected in REVIEWED_LICENSE_DIGESTS.items():
        try:
            contents = (Path(manifest).parent / name).read_bytes()
        except OSError as error:
            print(f"{name}: cannot read the reviewed licence: {error}", file=sys.stderr)
            failed = True
            continue
        actual = hashlib.sha256(contents.replace(b"\r\n", b"\n")).hexdigest()
        if actual != expected:
            print(f"{name}: does not match the reviewed licence text", file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
