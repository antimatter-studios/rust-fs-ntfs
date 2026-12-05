## Checking and recovery

rename: `fsck.ntfs` / `fsck::check_io`: indexes
| `fsck.ntfs` / `fsck::check_io`: full index structure and ordering | Not supported | | | |
| `fsck.ntfs` / `fsck::check_io`: directory `$I30` entries, including split allocations, against the `$FILE_NAME` attributes in base and extension records | Supported when no log replay is pending | Unreleased (#1508) | #1506 | `check_io_file_name_index.rs`, `check_io_names_in_folders.rs`, `attribute_list_link.rs`, `check_io_cluster_accounting.rs`, `independent_reader_index_vcn.rs` |
