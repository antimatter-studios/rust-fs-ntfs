### Fixed

- **`chore staticlib` stages the library cargo built when `CARGO_TARGET_DIR` is set.** It copied from `target/` regardless, so with the variable set it shipped a stale `libfs_ntfs.a` left there earlier, or failed when none was. It now copies from `$CARGO_TARGET_DIR`, and from `target/` when the variable is unset.
