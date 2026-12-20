### Added

- **An edited security descriptor is written through `$Secure` and kept across a close/reopen** (#1586, #1661). `descriptor_edit::plan_io` reads a file's stored descriptor as Windows reads it, and `write_io` refuses a stale preview, adds the edited descriptor with `sds::add_io`, and points the file's security id at it. `rust-ntfs security-edit` plans and writes an edit from the command line. A refused, unsupported or stale edit leaves the volume unchanged; Windows grades the edited volume Clean with `chkdsk`.

- **Mounted file operations ask Windows for their own rights** (#1586). `access_check::required_access` and `access_check::access_check_operation` map traverse, read, write, create, delete, rename, ACL edit and owner edit to their native rights and decide them through the explicit token; host root conveys nothing.
