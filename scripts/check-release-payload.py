#!/usr/bin/env python3
"""Verify the repository files declared for the CLI release tarball."""

import sys
import tomllib


REQUIRED_LICENSES = ("LICENSE-APACHE", "LICENSE-MIT", "NOTICE", "THIRD-PARTY-LICENSES.md")
CAVEATS = "packaging/CAVEATS"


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
    return int(failed)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
