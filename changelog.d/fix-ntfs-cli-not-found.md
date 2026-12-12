### Fixed

- `fs.ntfs write` reports a path whose parent is not there with the CLI contract's `not_found` kind, as every other verb already did, and keeps exit 1 and its message (#526).
