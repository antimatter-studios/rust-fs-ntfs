### Fixed

- **A configured caller read enforces the explicit `$LXMOD` mode together with the native DACL.** With both a `SidMapping` and a `Token` in `posix_mode::AccessConfig`, `facade::Filesystem::read_file_with` requires the caller's mapped owner, group or other class to hold the read bit in `$LXMOD` before the DACL decision allows the read, refusing a class whose mode bits are absent and a file whose `$LXUID` or `$LXGID` cannot map. Without both fields the default path is unchanged.
