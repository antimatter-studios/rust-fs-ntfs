## Writing

remove: A directory needing more than 64 index blocks (a non-resident `$Bitmap:$I30`)

| Directories past `$INDEX_ROOT`: entries added and removed, index blocks split, the index gaining levels | Supported while the resident bitmap fits the directory's MFT record, or within the existing allocation of a nonresident bitmap mapped by a single attribute extent | Unreleased (#1415); nonresident Unreleased (#1600); deep collapse Unreleased (#1604) | #1585 | `large_directory.rs`, `index_bitmap_growth.rs`, `indx_insert_bounds.rs`, `indx_insert_interior.rs`, `index_bitmap_nonresident.rs`, `directory_growth_independent_reader.rs`; Windows directory growth and collapse oracle and matrix `win-format-win-write-many-mac-insert-index-allocation-win-chkdsk` |
| Directory index growth that needs a larger resident bitmap than fits in the MFT record, or more bytes than a nonresident bitmap has allocated | Refused | Unreleased (#1415); nonresident Unreleased (#1600) | #1585 | |
