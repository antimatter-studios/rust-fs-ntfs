## Interfaces

| `fs.ntfs export PATH DEST [--replace]` (`--features cli`) | Supported for regular files, LZNT1-compressed ones one compression unit at a time; bounded chunks, SHA-256, stdout and atomic publication; reparse points and encrypted streams refused | Unreleased (#834) | #832, #835 | `tests/cli-oracle/test-export-windows.sh` |
| `fs.ntfs export --recursive` | Supported: a directory tree through the shared bounded tree transfer, each file published when complete and reported; `--max-depth` bounds it, reparse points are never followed, encrypted files are refused by name | Unreleased (#1460) | #833, #1402 PLATFORM-01 | `tests/cli_tree_transfers.rs` (ntfs-3g's ntfscat checks the bytes) |

## Writing

| Security references on file and directory creation | Validates and reuses nonzero parent catalog IDs; native ACL inheritance remains unsupported | Unreleased (#834) | #586, #590 | `mkfs_roundtrip.rs`, Slate writer oracle |
