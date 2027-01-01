### Breaking

The next release is **0.15.0**, not 0.14.1: `access_check` has new public API that
breaks code written against 0.14.0, and `chore check:semver` refuses the change
otherwise.

- **`access_check::Token` has a new public field, `mandatory_policy`** (#1586).
  An exhaustive struct literal no longer compiles. It carries the token's
  `TOKEN_MANDATORY_POLICY_*`, which `access_check` evaluates with the object's
  integrity label.
- **`access_check::Source` has a new variant, `MandatoryLabel`** (#1586), and
  `Unmatched` now has discriminant 7 instead of 6. Exhaustive matches and
  numeric casts of the enum no longer compile as before.
- **`access_check::AccessError` has two new variants,
  `UnsupportedTokenPolicy` and `UnsupportedLabelPolicy`** (#1586). Exhaustive
  matches no longer compile. An unknown token mandatory policy or object label
  policy bit is now refused rather than guessed.

### Added

- **Changing a file's owner moves its quota charge** (#1586). `descriptor_edit::write_io` moves an existing file's charge in `$Extend\$Quota:$Q` from its old owner to the new owner SID, adding the new owner's `$O` mapping and `$Q` entry when the SID is new to the volume, refusing an old owner whose `$Q` entry is missing or charged less than the file without writing, and refusing an enforced hard-limit overshoot before writing the descriptor or `$Secure`.
- **Quota enforcement refuses creation past a hard limit and resolves owner SIDs** (#1586). On a volume tracking and enforcing quotas, `write::create_file_io` and `write::mkdir_io` use the created file's descriptor owner SID, mapping it through `$O` and adding a new `$O`/`$Q` entry for an unknown SID, and refuse with `NoSpace` before writing when the new record's charge would exceed the owner's `$Q` hard limit; tracking without enforcement still charges past it.

- **Writes and truncation preflight the quota hard limit** (#1586). With quota enforcement on, `write::write_at_io`, `write::truncate_io` and `write::write_file_contents_io` work out the charge the new unnamed stream size would incur before touching data, and refuse with `NoSpace` leaving the file and `$Q` unchanged when it would take the owner past the hard limit.
  A file whose unnamed stream is held through an `$ATTRIBUTE_LIST` is projected from that stream's first extent, wherever its extension record keeps it, so growth past the hard limit is refused unchanged there too.
- **Named-stream writes preflight the quota hard limit** (#1586). With quota enforcement on, `write::write_named_stream_io` and `write::write_named_stream_resident_io` work out the charge the named `$DATA` stream's new size would incur before touching the stream or its record, wherever the record or its `$ATTRIBUTE_LIST` keeps it, and refuse with `NoSpace` leaving the file and `$Q` unchanged when it would take the owner past the hard limit.
- **Promoting a resident file preflights its quota charge** (#1586). `write::promote_resident_data_to_nonresident_io` works out the charge the promoted non-resident stream's allocation would add before allocating or writing any cluster, and refuses with `NoSpace` leaving the file and `$Q` unchanged when it would take the owner past its enforced hard limit or the owner cannot be charged.

- **Quota usage records and clears when its owner passes the warning limit** (#1586). `write::quota_move_io` writes the current NT time into the owner's `$Q` exceeded time when usage goes past its warning limit, keeps that first time while usage stays over it, and clears it to zero when usage falls back to or below the warning limit.
- **Quota usage marks and clears the limit-reached flag at the warning limit** (#1586). `write::quota_move_io` sets `QUOTA_FLAG_LIMIT_REACHED` (0x2) in the owner's `$Q` flags when usage goes past the warning limit and clears it when usage falls back to or below the limit.
- **Deleting a named stream preflights its quota refund** (#1586). `write::delete_named_stream_io` works out the file's charge without the stream and refuses with the accounting error before removing the stream when its owner's `$Q` entry is missing or charged less than the file, so a refused delete leaves the file, its stream and `$Q` unchanged.
- **An unsupported owner `$Q` record version is refused** (#1586). `write::quota_move_io` and `write::plan_quota_owner_change_io` check the version of an owner's `$Q` record like the control entry's, refusing any version other than 2 naming it without writing.

- **An edited security descriptor is written through `$Secure` and kept across a close/reopen** (#1586, #1661). `descriptor_edit::plan_io` reads a file's stored descriptor as Windows reads it, and `write_io` refuses a stale preview, adds the edited descriptor with `sds::add_io`, and points the file's security id at it. `rust-ntfs security-edit` plans and writes an edit from the command line. A refused, unsupported or stale edit leaves the volume unchanged; Windows grades the edited volume Clean with `chkdsk`.

- **Mounted file operations ask Windows for their own rights** (#1586). `access_check::required_access` and `access_check::access_check_operation` map traverse, read, write, create, delete, rename, ACL edit and owner edit to their native rights and decide them through the explicit token; host root conveys nothing.

- **Mandatory integrity labels are evaluated in access checks** (#1586). `access_check` applies a descriptor's mandatory label policy (write-up, read-up, execute-up) and the token's `MandatoryPolicy` to a lower-integrity token: `TOKEN_MANDATORY_POLICY_NO_WRITE_UP` refuses write-up, while `OFF` and `NEW_PROCESS_MIN` disable the mandatory check; unlabelled and inherit-only objects are medium with no-write-up, and `explain` names the refusing label; an unknown token mandatory policy or object label policy bit is refused, as are resource attributes and scoped policies.

- **A created object inherits its parent's ACEs** (#1586). `access_check::created_descriptor` builds a new file's or directory's descriptor from its parent's inheritable ACEs: object and container flags propagate by kind, effective inherited ACEs map generic rights and replace CREATOR OWNER and CREATOR GROUP, and a creator descriptor's protected DACL or SACL keeps the parent's ACEs out.

- **A mounted child inherits its parent's inheritable ACEs** (#1586). `write::create_file_io` and `write::mkdir_io` derive a new file's or directory's descriptor with `access_check::created_descriptor` when the parent has inheritable DACL or SACL ACEs, add it through `sds::add_io` and point the new record's security id at it; a parent with nothing inheritable keeps its validated security id.

- **A new owner's quota entry records when it was created** (#1586). `write::quota_charge_for_create_io` and `write::plan_quota_owner_change_io` stamp a new owner's `$Q` entry with the current NT time in its change time, as Windows does when its create or owner change adds the `$O`/`$Q` mapping.

- **Quota accounting follows a spilled `$Q` index** (#1586). `view_index` reads and replaces entries of an index whose `$INDEX_ROOT`, `$INDEX_ALLOCATION` and `$Bitmap` an `$ATTRIBUTE_LIST` keeps in an extension record, so `write::unlink_io` refunds its owner through a Windows-made spilled `$Q` index and the volume checks clean.
- **A full leaf of a spilled view index splits with its root in an extension record** (#1586). `write::plan_index_split_io` reads the index attributes where `$ATTRIBUTE_LIST` keeps them, writes a split's root separator back into the extension record holding `$INDEX_ROOT`, and updates that record's allocation and bitmap, so a full `$Q`, `$O`, `$SII` or `$SDH` leaf splits; an owner change on a Windows-made spilled `$Q` volume fills its last leaf, splits it, and checks clean.
- **Deletion refuses a drifted per-file quota charge** (#1586). `write::unlink_io` and `write::rmdir_io` compare a record's recorded `$STANDARD_INFORMATION` charge with what its streams cost before refunding `$Q`; a charge that drifted, even inside an unchanged owner total, refuses deletion and leaves the volume unchanged.
- **An owner change refuses a drifted per-file quota charge** (#1586). `write::plan_quota_owner_change_io` compares a file's recorded `$STANDARD_INFORMATION` charge with what its streams cost before moving its `$Q` charge to a new owner; a charge that drifted, even inside an unchanged owner total, refuses the owner change and leaves the volume unchanged.
- **The checker reports a listed file's drifted quota charge** (#1586). `fsck::check_io` compares a file whose `$ATTRIBUTE_LIST` keeps its streams or extensions elsewhere against what those streams cost, as recharging it does, and reports the record and both amounts even when the owner total moved with it.
- **The checker reports a sparse file's drifted quota charge** (#1586). `fsck::check_io` compares a sparse file's recorded charge against its allocation as Windows charges it, instead of skipping sparse streams, and reports the record and both amounts even when the owner total moved with it.
- **A sparse write preflights its quota charge** (#1586). `write::write_sparse_file_io` works out the file's charge with the sparse stream's full VCN span before allocating a sparse unit or changing the record, so an enforced hard limit or unchargeable owner refuses with `NoSpace` leaving the volume unchanged.

- **A configured named-stream delete enforces the explicit `$LXMOD` mode together with the native DACL** (#1586). With both a `SidMapping` and a `Token` in `posix_mode::AccessConfig`, `facade::Filesystem::delete_named_stream_with` requires the caller's token to satisfy the file's native DACL for `DELETE` and the caller's mapped owner, group or other class to hold the write bit on the file's explicit `$LXMOD`, refusing a refused class and leaving the stream untouched. Without both fields the default `delete_named_stream` path is unchanged.
- **Configured extended-attribute edits enforce the explicit `$LXMOD` mode together with the native DACL** (#1586). With both a `SidMapping` and a `Token` in `posix_mode::AccessConfig`, `facade::Filesystem::write_ea_with` and `remove_ea_with` require the caller's token to satisfy the file's native DACL for `FILE_WRITE_EA` and the caller's mapped owner, group or other class to hold the write bit on the file's explicit `$LXMOD`, refusing a refused class and leaving the EAs untouched. Without both fields the default `write_ea` and `remove_ea` paths are unchanged.
- **Configured security descriptor edits enforce the explicit `$LXMOD` mode together with the native DACL** (#1586). With both a `SidMapping` and a `Token` in `posix_mode::AccessConfig`, `facade::Filesystem::edit_security_descriptor_with` requires the caller's token to be authorized by the file's native descriptor for `WRITE_DAC` or `WRITE_OWNER` and the caller's mapped owner, group or other class to hold the write bit on the file's explicit `$LXMOD`, refusing a class without it and leaving the descriptor unchanged. Without both fields the default `edit_security_descriptor` path is unchanged.
