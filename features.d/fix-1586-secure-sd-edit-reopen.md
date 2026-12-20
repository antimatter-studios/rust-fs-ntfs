## Writing

| Editing a file's security descriptor on a volume: previewed against its stored descriptor, refused stale after a re-read, written through `$Secure` and indexed by the file's security id, with the edited descriptor, unchanged file data and AccessCheck decision kept across a close/reopen | Experimental: library `descriptor_edit::plan_io` and `write_io`; Windows accepts the reopened edited descriptor and its AccessCheck agrees, and Windows chkdsk of the edited volume is pending | Unreleased (#1661) | #1586 | `tests/descriptor_edit_volume.rs` |
