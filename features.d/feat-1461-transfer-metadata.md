## Interfaces

| `fs.ntfs import --preserve` | Supported for `times` (modification and access, set before the rename); `links`, `sparse` and `xattrs` refused by name with exit 3 | Unreleased (#1461) | #1402 PLATFORM-02, #670, #671 | `tests/cli_transfer_metadata.rs` (ntfs-3g's ntfsinfo reads the times) |
| `fs.ntfs export --preserve` | Refused: every value exits 3 and nothing is published | Unreleased (#1461) | #1402 PLATFORM-02 | `tests/cli_transfer_metadata.rs` |
| `fs.ntfs import` / `export` with the image as the local path | Refused before anything is staged, by name or by another link, with or without `--replace` | Unreleased (#1461) | #1402 PLATFORM-02, #1319 AC09 | `tests/cli_transfer_metadata.rs` |
