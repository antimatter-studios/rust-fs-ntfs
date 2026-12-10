### Fixed

- **A namespace verb's missing path keeps the `not_found` kind.**
  `fs.ntfs rm`, `rmdir`, `mv` and `ln` on a path that is not there still
  exit 4, and their JSON error now carries `"kind": "not_found"` as every
  reading verb's does, so a script can match a missing path the same way on
  every verb.
