### Added

- **A configured named-stream write enforces the explicit `$LXMOD` mode together with the native DACL.** With both a `SidMapping` and a `Token` in `posix_mode::AccessConfig`, `facade::Filesystem::write_named_stream_with` requires the caller's mapped owner, group or other class to hold the write bit in `$LXMOD` as well as the native DACL's `FILE_WRITE_DATA` right, refusing a refused class and leaving the stream unchanged. Without both fields the default `write_named_stream` path is unchanged.
