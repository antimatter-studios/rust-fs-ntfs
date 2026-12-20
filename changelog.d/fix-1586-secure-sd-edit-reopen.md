### Added

- **Quota enforcement refuses creation past a hard limit and resolves owner SIDs** (#1586). On a volume tracking and enforcing quotas, `write::create_file_io` and `write::mkdir_io` use the created file's descriptor owner SID, mapping it through `$O` and adding a new `$O`/`$Q` entry for an unknown SID, and refuse with `NoSpace` before writing when the new record's charge would exceed the owner's `$Q` hard limit; tracking without enforcement still charges past it.

- **Writes and truncation preflight the quota hard limit** (#1586). With quota enforcement on, `write::write_at_io`, `write::truncate_io` and `write::write_file_contents_io` work out the charge the new unnamed stream size would incur before touching data, and refuse with `NoSpace` leaving the file and `$Q` unchanged when it would take the owner past the hard limit.
  A file whose unnamed stream is held through an `$ATTRIBUTE_LIST` is projected from that stream's first extent, wherever its extension record keeps it, so growth past the hard limit is refused unchanged there too.

- **Quota usage records and clears when its owner passes the warning limit** (#1586). `write::quota_move_io` writes the current NT time into the owner's `$Q` exceeded time when usage goes past its warning limit, keeps that first time while usage stays over it, and clears it to zero when usage falls back to or below the warning limit.

- **An edited security descriptor is written through `$Secure` and kept across a close/reopen** (#1586, #1661). `descriptor_edit::plan_io` reads a file's stored descriptor as Windows reads it, and `write_io` refuses a stale preview, adds the edited descriptor with `sds::add_io`, and points the file's security id at it. `rust-ntfs security-edit` plans and writes an edit from the command line. A refused, unsupported or stale edit leaves the volume unchanged; Windows grades the edited volume Clean with `chkdsk`.

- **Mounted file operations ask Windows for their own rights** (#1586). `access_check::required_access` and `access_check::access_check_operation` map traverse, read, write, create, delete, rename, ACL edit and owner edit to their native rights and decide them through the explicit token; host root conveys nothing.

- **Mandatory integrity labels are evaluated in access checks** (#1586). `access_check` applies a descriptor's mandatory label policy (write-up, read-up, execute-up) and the token's `MandatoryPolicy` to a lower-integrity token: `TOKEN_MANDATORY_POLICY_NO_WRITE_UP` refuses write-up, while `OFF` and `NEW_PROCESS_MIN` disable the mandatory check; unlabelled and inherit-only objects are medium with no-write-up, and `explain` names the refusing label; an unknown token mandatory policy or object label policy bit is refused, as are resource attributes and scoped policies.

- **A created object inherits its parent's ACEs** (#1586). `access_check::created_descriptor` builds a new file's or directory's descriptor from its parent's inheritable ACEs: object and container flags propagate by kind, effective inherited ACEs map generic rights and replace CREATOR OWNER and CREATOR GROUP, and a creator descriptor's protected DACL or SACL keeps the parent's ACEs out.

- **A mounted child inherits its parent's inheritable ACEs** (#1586). `write::create_file_io` and `write::mkdir_io` derive a new file's or directory's descriptor with `access_check::created_descriptor` when the parent has inheritable DACL or SACL ACEs, add it through `sds::add_io` and point the new record's security id at it; a parent with nothing inheritable keeps its validated security id.
