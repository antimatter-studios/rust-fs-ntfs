### Added

- **A configured delete enforces the explicit `$LXMOD` mode together with the native DACL.** With both a `SidMapping` and a `Token` in `posix_mode::AccessConfig`, `facade::Filesystem::unlink_with`, `remove_with` and `rmdir_with` require the caller's token to satisfy the entry's native DACL for `DELETE` and the caller's mapped owner, group or other class to hold write and execute on the parent directory's explicit `$LXMOD`, refusing a refused class and leaving the entry in place. Without both fields the default `unlink`, `remove` and `rmdir` paths are unchanged.
