### Added

- `fs.ntfs write --atomic` exits 3 without reading stdin or changing the image. The driver cannot replace a file in one step because it does not log its own changes in `$LogFile`. Plain `write` still overwrites in place.
