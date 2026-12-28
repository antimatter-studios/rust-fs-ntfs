## Reading

| `stat` POSIX mode from the stored security descriptor and WSL's `$LXMOD` | Supported: owner, group and Everyone classes are evaluated through the Windows `AccessCheck` semantics, `FILE_ATTRIBUTE_READONLY` clears write bits, and a missing, malformed or unsupported descriptor fails closed to no permission bits | Unreleased (#1691) | #1586 | `src/posix_mode.rs`, `tests/posix_mode.rs` |
