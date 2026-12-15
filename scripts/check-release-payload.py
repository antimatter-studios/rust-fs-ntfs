#!/usr/bin/env python3
"""Verify the repository files declared for the CLI release tarball."""

import sys
import tomllib


REQUIRED_LICENSES = ("LICENSE-APACHE", "LICENSE-MIT", "NOTICE", "THIRD-PARTY-LICENSES.md")


def main(manifest):
    with open(manifest, "rb") as source:
        package = tomllib.load(source)["package"]["metadata"]["package-cli"]
    licenses = package["licenses"]
    failed = False
    for name in REQUIRED_LICENSES:
        if name in licenses:
            print(f"ok the release tarball ships {name}")
        else:
            print(f"the release tarball does not ship {name} ([package.metadata.package-cli] licenses)",
                  file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
