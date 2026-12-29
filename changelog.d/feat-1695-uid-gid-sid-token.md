### Added

- **A configured UID/GID-to-SID mapping derives the stat mode's owner and group classes, and a supplied token enforces the DACL per caller.** `posix_mode::AccessConfig` carries an optional `SidMapping` and `Token`, `facade::Filesystem::stat_with` and `read_file_with` apply them, and `read::read_stat_with` is the underlying stat entry point. A token must be granted `FILE_READ_ATTRIBUTES` for stat or `FILE_READ_DATA` for a read, and a missing, malformed or unsupported descriptor refuses access. With no configuration the default remains the descriptor-SID mode from #1691 and no caller enforcement.

### Changed

- **`facade::Error` keeps the underlying `error::Kind`** (#1695). Its message stays in the public tuple's first field, and `Error::kind()` reports whether a failure is a refusal, a missing path, or another kind.
