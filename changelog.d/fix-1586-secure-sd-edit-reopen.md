### Added

- **An edited security descriptor is written through `$Secure` and kept across a close/reopen** (#1586, #1661). `descriptor_edit::plan_io` reads a file's stored descriptor as Windows reads it, and `write_io` refuses a stale preview, adds the edited descriptor with `sds::add_io`, and points the file's security id at it. `rust-ntfs security-edit` plans and writes an edit from the command line. A refused, unsupported or stale edit leaves the volume unchanged; Windows grades the edited volume Clean with `chkdsk`.

- **Mounted file operations ask Windows for their own rights** (#1586). `access_check::required_access` and `access_check::access_check_operation` map traverse, read, write, create, delete, rename, ACL edit and owner edit to their native rights and decide them through the explicit token; host root conveys nothing.

- **Mandatory integrity labels are evaluated in access checks** (#1586). `access_check` applies a descriptor's mandatory label policy and the token's `MandatoryPolicy` together to a lower-integrity token (write-up, read-up, execute-up), treats unlabelled and inherit-only objects as medium with no-write-up, and names the refusing label in `explain`; resource attributes and scoped policies are still refused as unsupported.

- **A created object inherits its parent's ACEs** (#1586). `access_check::created_descriptor` builds a new file's or directory's descriptor from its parent's inheritable ACEs: object and container flags propagate by kind, effective inherited ACEs map generic rights and replace CREATOR OWNER and CREATOR GROUP, and a creator descriptor's protected DACL or SACL keeps the parent's ACEs out.

- **A mounted child inherits its parent's inheritable ACEs** (#1586). `write::create_file_io` and `write::mkdir_io` derive a new file's or directory's descriptor with `access_check::created_descriptor` when the parent has inheritable DACL or SACL ACEs, add it through `sds::add_io` and point the new record's security id at it; a parent with nothing inheritable keeps its validated security id.
