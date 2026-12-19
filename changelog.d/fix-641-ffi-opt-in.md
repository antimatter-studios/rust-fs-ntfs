### Changed

- **The C ABI is behind an `ffi` feature, off by default** (#641).
  `src/capi.rs` and rust-fs-core's `ffi` module beneath it compile only
  with `features = ["ffi"]`, so a Rust crate depending on this one no
  longer links a second copy of core's `fs_core_*` symbols. A consumer of
  the C ABI (the static library and `include/fs_ntfs.h`) must now ask for
  `ffi`; `chore staticlib` does. The crate adopts rust-fs-core 0.7.1, and
  `scripts/check-ffi-symbols.sh` checks the built archive against the
  headers.
- **The lockfiles adopt serde 1.0.230**, replacing the yanked 1.0.229.
- **The fuzz manifest, fuzz lockfile and third-party notices follow rust-fs-core 0.7.1 and serde 1.0.230**, so every fuzz target builds and `THIRD-PARTY-LICENSES.md` is current.
