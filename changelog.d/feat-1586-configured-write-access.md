### Added

- **A configured write or truncate enforces the explicit `$LXMOD` mode together with the native DACL.** With both a `SidMapping` and a `Token` in `posix_mode::AccessConfig`, `facade::Filesystem::write_file_contents_with` and `truncate_with` require the caller's mapped owner, group or other class to hold the write bit in `$LXMOD` as well as the native DACL's `FILE_WRITE_DATA` right, refusing a refused class or an explicit mode whose `$LXUID`/`$LXGID` cannot map and leaving the file unchanged. Without both fields the default `write_file_contents` and `truncate` paths are unchanged.
