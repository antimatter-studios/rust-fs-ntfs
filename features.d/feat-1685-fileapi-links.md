## Interfaces

| Links through the layers `FileAPI`: `NtfsVolume` reports symlinks and mount points as `NodeKind::Symlink`, reads their target through `read_link`, keeps ordinary files and directories in their kind, and reports every other reparse tag as `NodeKind::Special` | Supported | Unreleased (#1590) | #1685 | `tests/layers_file_links.rs` |
