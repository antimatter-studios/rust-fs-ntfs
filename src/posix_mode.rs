//! POSIX `stat` mode derived from what the volume actually stores.
//!
//! NTFS has no POSIX mode word. A Linux reader therefore has to synthesize
//! one from the metadata that is present:
//!
//! 1. WSL's `$LXMOD` extended attribute, when the file carries a valid 4-byte
//!    value, is the exact mode the file's Linux owner set (`unix_metadata`).
//!    When the attribute is present but malformed or names another kind, the
//!    label cannot be trusted: the mode fails closed to its type bits alone
//!    and enforcement refuses rather than treating it as absent and falling
//!    back to the descriptor's synthesized permissions.
//! 2. Otherwise the mode's permission bits come from the file's Windows
//!    security descriptor: its own `$SECURITY_DESCRIPTOR` attribute, else the
//!    `$Secure:$SDS` entry its `$STANDARD_INFORMATION.security_id` names,
//!    resolved through `$Secure:$SII` and verified by `sds::descriptor_for_sii`.
//!
//! The descriptor's DACL is evaluated with [`crate::access_check::access_check`],
//! which follows Windows' ordered allow/deny `AccessCheck` semantics, for
//! three identity classes:
//!
//! - owner: the descriptor's owner SID, with Everyone as an enabled group;
//! - group: the descriptor's group SID, with Everyone as an enabled group;
//! - other: Everyone (`S-1-1-0`).
//!
//! There is no user-mapping configuration in the stat API, so the owner,
//! group and other classes are those descriptor identities, not host UIDs.
//! The three POSIX permission bits map to the object's own specific rights:
//!
//! - read: `FILE_READ_DATA` / `FILE_LIST_DIRECTORY` (0x1);
//! - write: `FILE_WRITE_DATA` / `FILE_ADD_FILE` (0x2) or
//!   `FILE_APPEND_DATA` / `FILE_ADD_SUBDIRECTORY` (0x4);
//! - execute/search: `FILE_EXECUTE` / `FILE_TRAVERSE` (0x20).
//!
//! A missing, malformed or unsupported descriptor (an unevaluated policy, or
//! no owner/group) grants no permission bits: the mode fails closed to 000
//! rather than claiming 0644/0755. `FILE_ATTRIBUTE_READONLY` then clears the
//! write bits, as Windows' readonly attribute denies writes.
//!
//! Ownership is not invented here: the stat-shaped APIs (`fs_ntfs_stat` and
//! the facade) carry mode bits only, while WSL's `$LXUID`/`$LXGID` remain
//! available through `write::read_unix_metadata` / `Facade::unix_metadata`.

use crate::access_check::{access_check, Decision, Privileges, Token, SE_GROUP_ENABLED};
use crate::attr_io::AttrType;
use crate::block_io::BlockIo;
use crate::error::Error;
use crate::read;
use crate::security_descriptor::SecurityDescriptor;
use crate::unix_metadata::SidMapping;

/// `S-1-1-0`, Everyone: the identity every Windows token carries.
const EVERYONE_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];

const S_IFREG: u16 = 0o100_000;
const S_IFDIR: u16 = 0o040_000;

/// `FILE_WRITE_DATA`: the right a caller needs to write or truncate a file's `$DATA`.
pub const FILE_WRITE_DATA: u32 = 0x2;
/// `FILE_WRITE_EA`: the right a caller needs to write or remove a file's extended attributes.
pub const FILE_WRITE_EA: u32 = 0x10;
/// `FILE_ADD_FILE`: the directory right to create a file.
pub const FILE_ADD_FILE: u32 = 0x2;
/// `FILE_ADD_SUBDIRECTORY`: the directory right to create a directory.
pub const FILE_ADD_SUBDIRECTORY: u32 = 0x4;
const FILE_APPEND_DATA: u32 = 0x4;
/// `FILE_READ_DATA`: the right a caller needs to read a file's `$DATA`.
pub const FILE_READ_DATA: u32 = 0x1;
/// `FILE_READ_ATTRIBUTES`: the right a caller needs to stat a file.
pub const FILE_READ_ATTRIBUTES: u32 = 0x80;
const FILE_EXECUTE: u32 = 0x20;

const MODE_READ: u16 = 0o444;
const MODE_WRITE: u16 = 0o222;
/// The read bit within one permission class (`r`).
pub const CLASS_READ: u16 = 0o4;
/// The write bit within one permission class (`w`).
pub const CLASS_WRITE: u16 = 0o2;
/// The execute/search bit within one permission class (`x`).
pub const CLASS_EXECUTE: u16 = 0o1;

/// `$SECURE` is MFT record 9 on every NTFS 3.x volume.
const SECURE_RECORD: u64 = 9;

/// Optional identity configuration for an operation (#1695).
///
/// With neither field set the operation keeps the secure default from #1691:
/// the descriptor's owner, group and Everyone SIDs are the POSIX classes and
/// no per-caller access decision is enforced. Supplying `mapping` derives the
/// owner and group classes from the file's `$LXUID` and `$LXGID` through that
/// mapping; supplying `token` enforces the stored DACL for that authenticated
/// token. When both are supplied, a read also requires the caller's class to
/// hold the explicit `$LXMOD` read bit, so POSIX permissions and native rights
/// are enforced together.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccessConfig {
    pub mapping: Option<SidMapping>,
    pub token: Option<Token>,
}

impl AccessConfig {
    /// Configure the explicit UID/GID-to-SID mapping.
    pub fn with_mapping(mut self, mapping: SidMapping) -> Self {
        self.mapping = Some(mapping);
        self
    }

    /// Configure the authenticated caller token.
    pub fn with_token(mut self, token: Token) -> Self {
        self.token = Some(token);
        self
    }
}

/// The POSIX mode for a record whose `$STANDARD_INFORMATION` attributes are
/// `file_attributes` and its directory flag is `is_dir`, with an optional
/// explicit UID/GID-to-SID mapping.
///
/// When `mapping` is supplied the file's `$LXUID` and `$LXGID` must both map
/// to SIDs or no permission bits are reported (fail closed); without it the
/// descriptor's owner and group SIDs remain the classes.
pub(crate) fn mode_for_record_io_configured<T: BlockIo + ?Sized>(
    io: &mut T,
    record_number: u64,
    record: &[u8],
    is_dir: bool,
    file_attributes: u32,
    mapping: Option<&SidMapping>,
) -> u16 {
    match explicit_mode_io(io, record_number, is_dir) {
        ExplicitMode::Valid(mode) => return mode,
        ExplicitMode::Invalid => {
            return match special_kind_io(io, record_number) {
                Some(kind) => kind.type_bits() as u16,
                None if is_dir => S_IFDIR,
                None => S_IFREG,
            };
        }
        ExplicitMode::Absent => {}
    }
    let mut perms = 0u16;
    if let Some(descriptor) = descriptor_io(io, record_number, record) {
        if let Ok(sd) = SecurityDescriptor::parse(&descriptor) {
            let mapped = match mapping {
                Some(mapping) => mapped_owner_group(io, record_number, mapping),
                None => None,
            };
            let mapped = match (mapping.is_some(), mapped) {
                (true, None) => Some(None),
                (false, _) => None,
                (true, Some(pair)) => Some(Some(pair)),
            };
            if let Ok(bits) = descriptor_permissions(&sd, mapped) {
                perms = bits;
            }
        }
    }
    if file_attributes & crate::write::file_attr::READONLY != 0 {
        perms &= !MODE_WRITE;
    }
    let kind = match special_kind_io(io, record_number) {
        Some(kind) => kind.type_bits() as u16,
        None if is_dir => S_IFDIR,
        None => S_IFREG,
    };
    kind | (perms & (MODE_READ | MODE_WRITE | 0o111))
}

/// The WSL special-file kind named by the record's reparse tag, if any.
fn special_kind_io<T: BlockIo + ?Sized>(
    io: &mut T,
    record_number: u64,
) -> Option<crate::unix_metadata::SpecialKind> {
    crate::write::read_reparse_tag_record_io(io, record_number)
        .ok()
        .flatten()
        .and_then(crate::unix_metadata::SpecialKind::from_reparse_tag)
}

/// What a file's explicit `$LXMOD` says: absent, a usable mode, or present
/// but not evaluable (a malformed value, or a type naming another kind).
enum ExplicitMode {
    Absent,
    Valid(u16),
    Invalid,
}

/// Read the file's explicit `$LXMOD`.
fn explicit_mode_io<T: BlockIo + ?Sized>(
    io: &mut T,
    record_number: u64,
    is_dir: bool,
) -> ExplicitMode {
    let raw = match read::read_attribute_value_if_present(
        io,
        record_number,
        AttrType::ExtendedAttribute,
        None,
    ) {
        Ok(Some(raw)) => raw,
        Ok(None) | Err(_) => return ExplicitMode::Absent,
    };
    let eas = match crate::ea_io::decode(&raw) {
        Ok(eas) => eas,
        Err(_) => return ExplicitMode::Absent,
    };
    let Some(lxmod) = eas
        .iter()
        .find(|ea| ea.name.eq_ignore_ascii_case(crate::unix_metadata::LXMOD))
    else {
        return ExplicitMode::Absent;
    };
    let bytes: [u8; 4] = match lxmod.value.as_slice().try_into() {
        Ok(bytes) => bytes,
        Err(_) => return ExplicitMode::Invalid,
    };
    let mode = u32::from_le_bytes(bytes);
    let checked = match special_kind_io(io, record_number) {
        Some(kind) => crate::unix_metadata::checked_special_mode(mode, kind).ok(),
        None => crate::unix_metadata::checked_mode(mode, is_dir).ok(),
    };
    match checked.and_then(|checked| u16::try_from(checked).ok()) {
        Some(checked) => ExplicitMode::Valid(checked),
        None => ExplicitMode::Invalid,
    }
}

/// The file's security descriptor: its own attribute, else the `$SDS` entry
/// its security id names through `$SII`.
pub(crate) fn descriptor_io<T: BlockIo + ?Sized>(
    io: &mut T,
    record_number: u64,
    record: &[u8],
) -> Option<Vec<u8>> {
    if let Ok(Some(own)) =
        read::read_attribute_value_if_present(io, record_number, AttrType::SecurityDescriptor, None)
    {
        return Some(own);
    }
    let id = security_id_from_record(record)?;
    if id == 0 {
        return None;
    }
    let sds =
        read::read_attribute_value_if_present(io, SECURE_RECORD, AttrType::Data, Some("$SDS"))
            .ok()
            .flatten()?;
    let value = crate::write::sii_entry_io(io, id).ok().flatten()?;
    let sii = crate::sds::SiiEntry::parse(&value)?;
    if sii.security_id != id {
        return None;
    }
    crate::sds::descriptor_for_sii(&sds, &sii)
        .ok()
        .map(<[u8]>::to_vec)
}

/// The `security_id` field of a 72-byte `$STANDARD_INFORMATION` value.
fn security_id_from_record(record: &[u8]) -> Option<u32> {
    let si = crate::attr_io::find_attribute(record, AttrType::StandardInformation, None)?;
    if !si.is_resident {
        return None;
    }
    let value_len = si.resident_value_length? as usize;
    if value_len < 0x38 {
        return None;
    }
    let value = si.attr_offset + si.resident_value_offset? as usize;
    let bytes = record.get(value + 0x34..value + 0x38)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

/// The mapped owner and group SIDs from the file's `$LXUID` and `$LXGID`.
fn mapped_owner_group<T: BlockIo + ?Sized>(
    io: &mut T,
    record_number: u64,
    mapping: &SidMapping,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let raw =
        read::read_attribute_value_if_present(io, record_number, AttrType::ExtendedAttribute, None)
            .ok()
            .flatten()?;
    let eas = crate::ea_io::decode(&raw).ok()?;
    let meta = crate::unix_metadata::from_eas(&eas).ok()?;
    let user = mapping.user_sid(meta.uid?)?.to_vec();
    let group = mapping.group_sid(meta.gid?)?.to_vec();
    Some((user, group))
}

/// Enforce the DACL decision for `token` against the record's stored
/// descriptor. A missing, malformed or unsupported descriptor refuses access.
pub fn check_access_io<T: BlockIo + ?Sized>(
    io: &mut T,
    record_number: u64,
    record: &[u8],
    token: &Token,
    desired: u32,
) -> Result<Decision, Error> {
    refuse_unsupported_policy_io(io, record_number)?;
    let bytes = descriptor_io(io, record_number, record)
        .ok_or_else(|| Error::refused("access denied: the file has no security descriptor"))?;
    let sd = SecurityDescriptor::parse(&bytes).map_err(|e| {
        Error::refused(format!(
            "access denied: the security descriptor does not parse: {e}"
        ))
    })?;
    let decision = access_check(
        &sd,
        token,
        desired,
        &crate::access_check::GenericMapping::FILE,
    )
    .map_err(|e| Error::refused(format!("access denied: {e}")))?;
    if !decision.allowed {
        return Err(Error::refused(format!(
            "access denied: desired rights {desired:#x} not granted by the DACL"
        )));
    }
    Ok(decision)
}

/// [`check_access_io`] for a record number, reading its MFT record first.
pub fn check_access_record_io<T: BlockIo + ?Sized>(
    io: &mut T,
    record_number: u64,
    token: &Token,
    desired: u32,
) -> Result<Decision, Error> {
    let (_, record) = crate::mft_io::read_mft_record_io(io, record_number)?;
    check_access_io(io, record_number, &record, token, desired)
}

/// Refuse a file that carries an optional Linux policy attribute this crate
/// does not evaluate (`system.posix_acl_access`, `system.posix_acl_default`,
/// `security.capability`, `security.selinux`). Deciding from `$LXMOD` and the
/// native DACL alone while ignoring one would report that policy as effective.
/// A missing `$EA`, or one that does not decode, also refuses because the
/// policy cannot be shown absent.
pub(crate) fn refuse_unsupported_policy_io<T: BlockIo + ?Sized>(
    io: &mut T,
    record_number: u64,
) -> Result<(), Error> {
    let raw = match read::read_attribute_value_if_present(
        io,
        record_number,
        AttrType::ExtendedAttribute,
        None,
    ) {
        Ok(Some(raw)) => raw,
        Ok(None) => return Ok(()),
        Err(error) => {
            return Err(Error::refused(format!(
                "access denied: cannot read the file's extended attributes: {error}"
            )));
        }
    };
    let eas = crate::ea_io::decode(&raw).map_err(|error| {
        Error::refused(format!(
            "access denied: the file's extended attributes do not parse: {error}"
        ))
    })?;
    if let Some(name) = crate::unix_metadata::unsupported_policy_ea(&eas) {
        return Err(Error::refused(format!(
            "access denied: the file carries Linux policy attribute {name}, which this crate does not enforce"
        )));
    }
    for name in [
        crate::unix_metadata::LXUID,
        crate::unix_metadata::LXGID,
        crate::unix_metadata::LXMOD,
        crate::unix_metadata::LXDEV,
    ] {
        if let Some(ea) = eas.iter().find(|ea| ea.name.eq_ignore_ascii_case(name)) {
            if ea.value.len() != 4 {
                return Err(Error::refused(format!(
                    "access denied: the file's {} holds {} bytes; a WSL attribute holds 4",
                    String::from_utf8_lossy(name),
                    ea.value.len()
                )));
            }
        }
    }
    let (_, record) = crate::mft_io::read_mft_record_io(io, record_number)?;
    let is_dir = crate::mft_io::record_flags(&record) & crate::mft_io::MFT_FLAG_DIRECTORY != 0;
    if matches!(
        explicit_mode_io(io, record_number, is_dir),
        ExplicitMode::Invalid
    ) {
        return Err(Error::refused(
            "access denied: the file's $LXMOD is malformed or names another kind",
        ));
    }
    Ok(())
}

/// Enforce the file's explicit POSIX mode (`$LXMOD`) for `token` under
/// `mapping`, requiring the caller's class to hold `desired` permission bits.
///
/// Only an explicit `$LXMOD` is a POSIX policy: without one, the mode is a
/// synthesized display value and the native DACL alone decides. The caller is
/// the owner when its user SID equals the SID `mapping` gives the file's
/// `$LXUID`, a group member when an enabled token group equals the SID for
/// `$LXGID`, and otherwise other. A file with an explicit mode whose
/// `$LXUID` or `$LXGID` does not map is refused rather than allowed. A file
/// carrying an optional Linux policy attribute this crate does not evaluate is
/// refused before either rule applies.
pub fn check_unix_permission_io<T: BlockIo + ?Sized>(
    io: &mut T,
    record_number: u64,
    is_dir: bool,
    mapping: &SidMapping,
    token: &Token,
    desired: u16,
) -> Result<(), Error> {
    refuse_unsupported_policy_io(io, record_number)?;
    let mode = match explicit_mode_io(io, record_number, is_dir) {
        ExplicitMode::Absent => return Ok(()),
        ExplicitMode::Valid(mode) => mode,
        ExplicitMode::Invalid => {
            return Err(Error::refused(
                "access denied: the file's $LXMOD is malformed or names another kind",
            ));
        }
    };
    let Some((owner, group)) = mapped_owner_group(io, record_number, mapping) else {
        return Err(Error::refused(
            "access denied: the file's $LXUID and $LXGID do not map to SIDs",
        ));
    };
    let class_bits = if token.user == owner {
        (mode >> 6) & 7
    } else if token
        .groups
        .iter()
        .any(|(sid, flags)| *sid == group && flags & SE_GROUP_ENABLED != 0)
    {
        (mode >> 3) & 7
    } else {
        mode & 7
    };
    if class_bits & desired != desired {
        return Err(Error::refused(format!(
            "access denied: the file's $LXMOD mode {:04o} does not grant the required permission bits {desired:o}",
            mode & 0o7777
        )));
    }
    Ok(())
}

/// Enforce the sticky bit (`0o1000`) of a directory's explicit `$LXMOD` on
/// removing or renaming `entry` from it. A sticky directory permits the
/// change only for the directory's mapped owner or the entry's mapped owner,
/// as Linux restricts sticky directories. A directory without an explicit
/// `$LXMOD` or without the sticky bit imposes no extra rule. A sticky
/// directory whose owner cannot be mapped, or an entry whose owner cannot be
/// mapped, refuses rather than allowing an unowned entry to be removed.
pub fn check_sticky_entry_io<T: BlockIo + ?Sized>(
    io: &mut T,
    parent_record: u64,
    entry_record: u64,
    mapping: &SidMapping,
    token: &Token,
) -> Result<(), Error> {
    refuse_unsupported_policy_io(io, parent_record)?;
    let mode = match explicit_mode_io(io, parent_record, true) {
        ExplicitMode::Absent => return Ok(()),
        ExplicitMode::Valid(mode) => mode,
        ExplicitMode::Invalid => {
            return Err(Error::refused(
                "access denied: the directory's $LXMOD is malformed or names another kind",
            ));
        }
    };
    if mode & 0o1000 == 0 {
        return Ok(());
    }
    let Some((parent_owner, _)) = mapped_owner_group(io, parent_record, mapping) else {
        return Err(Error::refused(
            "access denied: the sticky directory's $LXUID and $LXGID do not map to SIDs",
        ));
    };
    if token.user == parent_owner {
        return Ok(());
    }
    let raw =
        read::read_attribute_value_if_present(io, entry_record, AttrType::ExtendedAttribute, None)
            .ok()
            .flatten();
    let entry_owner = raw
        .and_then(|raw| crate::ea_io::decode(&raw).ok())
        .and_then(|eas| crate::unix_metadata::from_eas(&eas).ok())
        .and_then(|meta| meta.uid)
        .and_then(|uid| mapping.user_sid(uid).map(<[u8]>::to_vec));
    if entry_owner.as_deref() == Some(token.user.as_slice()) {
        return Ok(());
    }
    Err(Error::refused(
        "access denied: the sticky directory's owner and the entry's owner are both other than the caller",
    ))
}

/// [`check_unix_permission_io`] for a record number, reading its MFT record
/// first.
pub fn check_unix_permission_record_io<T: BlockIo + ?Sized>(
    io: &mut T,
    record_number: u64,
    mapping: &SidMapping,
    token: &Token,
    desired: u16,
) -> Result<(), Error> {
    let (_, record) = crate::mft_io::read_mft_record_io(io, record_number)?;
    let is_dir = crate::mft_io::record_flags(&record) & crate::mft_io::MFT_FLAG_DIRECTORY != 0;
    check_unix_permission_io(io, record_number, is_dir, mapping, token, desired)
}

/// Permission bits for the descriptor's owner, group and Everyone classes.
///
/// `mapped` replaces the descriptor owner and group SIDs with the mapped
/// POSIX IDs; `Some(None)` means a mapping was configured but the file's
/// `$LXUID`/`$LXGID` did not resolve, so the permissions fail closed to 000.
fn descriptor_permissions(
    sd: &SecurityDescriptor<'_>,
    mapped: Option<Option<(Vec<u8>, Vec<u8>)>>,
) -> Result<u16, crate::access_check::AccessError> {
    let (owner, group) = match mapped {
        Some(Some(pair)) => pair,
        Some(None) => return Ok(0),
        None => (
            sd.owner
                .ok_or(crate::access_check::AccessError::MissingOwnerOrGroup)?
                .as_bytes()
                .to_vec(),
            sd.group
                .ok_or(crate::access_check::AccessError::MissingOwnerOrGroup)?
                .as_bytes()
                .to_vec(),
        ),
    };
    let everyone = EVERYONE_SID.to_vec();
    let owner_token = Token {
        user: owner,
        groups: vec![(everyone.clone(), SE_GROUP_ENABLED)],
        mandatory_policy: crate::access_check::TOKEN_MANDATORY_POLICY_OFF,
        privileges: Privileges::default(),
    };
    let group_token = Token {
        user: group,
        groups: vec![(everyone.clone(), SE_GROUP_ENABLED)],
        mandatory_policy: crate::access_check::TOKEN_MANDATORY_POLICY_OFF,
        privileges: Privileges::default(),
    };
    let other_token = Token {
        user: everyone.clone(),
        groups: Vec::new(),
        mandatory_policy: crate::access_check::TOKEN_MANDATORY_POLICY_OFF,
        privileges: Privileges::default(),
    };
    let mut perms = 0u16;
    for (token, shift) in [
        (owner_token, 6u16),
        (group_token, 3u16),
        (other_token, 0u16),
    ] {
        let mut bits = 0u16;
        if access_check(
            sd,
            &token,
            FILE_READ_DATA,
            &crate::access_check::GenericMapping::FILE,
        )?
        .allowed
        {
            bits |= 0o4;
        }
        let write = access_check(
            sd,
            &token,
            FILE_WRITE_DATA,
            &crate::access_check::GenericMapping::FILE,
        )?
        .allowed
            || access_check(
                sd,
                &token,
                FILE_APPEND_DATA,
                &crate::access_check::GenericMapping::FILE,
            )?
            .allowed;
        if write {
            bits |= 0o2;
        }
        if access_check(
            sd,
            &token,
            FILE_EXECUTE,
            &crate::access_check::GenericMapping::FILE,
        )?
        .allowed
        {
            bits |= 0o1;
        }
        perms |= bits << shift;
    }
    Ok(perms)
}

/// `mode` as the four octal permission digits the CLI reports for `kind`.
pub fn cli_mode(mode: u16, kind: &str) -> String {
    if matches!(kind, "symlink" | "junction") {
        return format!("{:04o}", 0o777);
    }
    format!("{:04o}", mode & 0o7777)
}
