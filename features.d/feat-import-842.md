## Interfaces

| `fs.ntfs import SRC PATH [--verify]` (`--features cli`) | Supported for one regular file or stdin; bounded chunks, SHA-256, staged publication by same-directory rename; `--replace` exits 3 | Unreleased | #842, #1079 | `tests/cli-oracle/test-import-ntfs3g.sh`; Windows: `cli-import-win-verify-chkdsk` (chkdsk, in-place and copy-out SHA-256) |
| `fs.ntfs import --recursive` | Supported: a local tree, directories merged, each file staged and renamed; a refused item (a Windows-reserved name, a differently spelled existing name) leaves its siblings and nothing of its own; `--verify` with it is refused | Unreleased (#1460) | #843, #1402 PLATFORM-01 | `tests/cli_tree_transfers.rs` (ntfs-3g's ntfsls and ntfscat read the tree) |
