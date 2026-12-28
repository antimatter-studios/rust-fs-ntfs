## Interfaces

| `posix_mode::AccessConfig`: configurable POSIX UID/GID-to-SID mapping and per-caller token enforcement for stat and read_file | Supported: a supplied mapping derives the owner and group classes from `$LXUID`/`$LXGID`, a supplied token enforces the DACL allow/deny decision for that caller and fails closed without a descriptor, and the unconfigured default keeps the descriptor-SID mapping | Unreleased (#1696) | #1695 | `src/posix_mode.rs`, `src/facade.rs`, `src/read.rs`, `tests/caller_access.rs` |
