//! Linux ownership and mode, kept where WSL keeps them: the `$LXUID`,
//! `$LXGID` and `$LXMOD` extended attributes (#599).
//!
//! Microsoft's [WSL file permissions] page names the attributes and what
//! each holds: the owner's user ID, the owner's group ID, and the file mode
//! with its type and permission octals. It does not give their bytes. Each
//! value is four bytes, a little-endian `u32`, and the kernel oracle in
//! `tests/kernel_ntfs3.rs` grades that: Linux's ntfs3 reports the owner,
//! group and mode this module wrote, and this module reads the ones ntfs3
//! wrote for `chown` and `chmod`.
//!
//! The attributes sit beside the file's native security descriptor and
//! never replace it: Windows keeps enforcing its own access control list,
//! and a Linux reader takes ownership and mode from here. The explicit
//! [`SidMapping`] maps identities to SIDs and back; enforcing a permission is
//! left to the caller holding the resulting token.
//!
//! A device, FIFO or socket needs its WSL reparse tag beside `$LXMOD`, and a
//! device its `$LXDEV`, so such a mode is refused rather than written as a
//! regular file that claims to be one (#1196).
//!
//! [WSL file permissions]: https://learn.microsoft.com/en-us/windows/wsl/file-permissions

use crate::access_check::Token;
use crate::ea_io::Ea;
use crate::error::Error;

/// The owner's user ID.
pub const LXUID: &[u8] = b"$LXUID";
/// The owner's group ID.
pub const LXGID: &[u8] = b"$LXGID";
/// The file mode: type and permission bits, as `st_mode`.
pub const LXMOD: &[u8] = b"$LXMOD";
/// A device's number as Linux's 32-bit `dev_t`: a little-endian `u32` holding
/// major in its high 12 bits and minor in its low 20 bits.
pub const LXDEV: &[u8] = b"$LXDEV";

/// Linux's optional POSIX access ACL extended attribute.
pub const POSIX_ACL_ACCESS: &[u8] = b"system.posix_acl_access";
/// Linux's optional POSIX default ACL extended attribute.
pub const POSIX_ACL_DEFAULT: &[u8] = b"system.posix_acl_default";
/// Linux's optional file-capability extended attribute.
pub const SECURITY_CAPABILITY: &[u8] = b"security.capability";
/// Linux's optional SELinux label extended attribute.
pub const SECURITY_SELINUX: &[u8] = b"security.selinux";
/// The private Linux inode-flags extended attribute earlier ntfs3 revisions
/// used, a little-endian 32-bit bitmask (bit 0 immutable, bit 1 append-only).
pub const LXFLAGS: &[u8] = b"$LXFLAGS";
/// The private Linux inode-flags extended attribute ntfs3 settles on, a
/// little-endian 32-bit bitmask.
pub const LINUXFLAGS: &[u8] = b"$LINUXFLAGS";

/// The optional Linux policy extended attributes this crate stores but does
/// not evaluate. A configured access decision refuses a file carrying one
/// instead of reporting the `$LXMOD` and native DACL decision as effective.
pub const UNSUPPORTED_POLICY_EAS: [&[u8]; 6] = [
    POSIX_ACL_ACCESS,
    POSIX_ACL_DEFAULT,
    SECURITY_CAPABILITY,
    SECURITY_SELINUX,
    LXFLAGS,
    LINUXFLAGS,
];

/// Linux's `posix_acl_xattr_header` version.
pub const POSIX_ACL_VERSION: u32 = 2;
/// The undefined id Linux stores on an ACL entry that names no user or group.
pub const POSIX_ACL_UNDEFINED_ID: u32 = 0xFFFF_FFFF;
/// A POSIX ACL entry tag: the file owner.
pub const ACL_USER_OBJ: u16 = 0x01;
/// A POSIX ACL entry tag: one named user.
pub const ACL_USER: u16 = 0x02;
/// A POSIX ACL entry tag: the owning group.
pub const ACL_GROUP_OBJ: u16 = 0x04;
/// A POSIX ACL entry tag: one named group.
pub const ACL_GROUP: u16 = 0x08;
/// A POSIX ACL entry tag: the mask.
pub const ACL_MASK: u16 = 0x10;
/// A POSIX ACL entry tag: everyone else.
pub const ACL_OTHER: u16 = 0x20;

/// One entry of Linux's `system.posix_acl_access` or
/// `system.posix_acl_default` extended attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PosixAclEntry {
    pub tag: u16,
    pub perm: u16,
    pub id: u32,
}

/// Decode a Linux POSIX ACL xattr value, reading every entry or refusing the
/// whole value. A truncated value, another version, a perm outside the three
/// permission bits, a tag out of canonical order, an id where Linux requires
/// the undefined id (or the reverse), or a missing required entry refuses.
pub fn decode_posix_acl(bytes: &[u8]) -> Result<Vec<PosixAclEntry>, Error> {
    if bytes.len() < 4 {
        return Err(Error::invalid(format!(
            "POSIX ACL holds {} bytes; its version header needs 4",
            bytes.len()
        )));
    }
    let version = u32::from_le_bytes(bytes[..4].try_into().expect("4 bytes"));
    if version != POSIX_ACL_VERSION {
        return Err(Error::invalid(format!(
            "POSIX ACL version {version} is not {POSIX_ACL_VERSION}"
        )));
    }
    if !(bytes.len() - 4).is_multiple_of(8) {
        return Err(Error::invalid(format!(
            "POSIX ACL payload holds {} bytes after its header; entries hold 8",
            bytes.len() - 4
        )));
    }
    let mut entries = Vec::with_capacity((bytes.len() - 4) / 8);
    for (index, chunk) in bytes[4..].chunks_exact(8).enumerate() {
        entries.push(PosixAclEntry {
            tag: u16::from_le_bytes(chunk[..2].try_into().expect("2 bytes")),
            perm: u16::from_le_bytes(chunk[2..4].try_into().expect("2 bytes")),
            id: u32::from_le_bytes(chunk[4..8].try_into().expect("4 bytes")),
        });
        let _ = index;
    }
    validate_posix_acl(&entries)?;
    Ok(entries)
}

/// Linux's `posix_acl_valid` rules: every entry's tag and permissions are
/// well formed, the tags appear in canonical concatenation order with named
/// entries sorted by ascending id, required entries appear once, and a named
/// entry requires the mask.
fn validate_posix_acl(entries: &[PosixAclEntry]) -> Result<(), Error> {
    let mut seen = [false; 6];
    let mut seen_named = false;
    let mut previous_tag = 0u16;
    let mut previous_id = 0u32;
    for (index, entry) in entries.iter().enumerate() {
        let slot = match entry.tag {
            ACL_USER_OBJ => 0,
            ACL_USER => 1,
            ACL_GROUP_OBJ => 2,
            ACL_GROUP => 3,
            ACL_MASK => 4,
            ACL_OTHER => 5,
            other => {
                return Err(Error::invalid(format!(
                    "POSIX ACL entry {index} has unknown tag {other:#x}"
                )))
            }
        };
        if seen[slot] && !matches!(entry.tag, ACL_USER | ACL_GROUP) {
            return Err(Error::invalid(format!(
                "POSIX ACL entry {index} repeats tag {:#x}",
                entry.tag
            )));
        }
        if entry.tag < previous_tag {
            return Err(Error::invalid(format!(
                "POSIX ACL entry {index} has tag {:#x} after {previous_tag:#x}",
                entry.tag
            )));
        }
        if entry.tag == previous_tag {
            if !matches!(entry.tag, ACL_USER | ACL_GROUP) {
                return Err(Error::invalid(format!(
                    "POSIX ACL entry {index} repeats tag {:#x}",
                    entry.tag
                )));
            }
            if entry.id <= previous_id {
                return Err(Error::invalid(format!(
                    "POSIX ACL entry {index} id {} is not above {previous_id}",
                    entry.id
                )));
            }
        }
        if entry.perm & !7 != 0 {
            return Err(Error::invalid(format!(
                "POSIX ACL entry {index} has permission bits {:#x} beyond 7",
                entry.perm
            )));
        }
        let undefined_ok = matches!(
            entry.tag,
            ACL_USER_OBJ | ACL_GROUP_OBJ | ACL_MASK | ACL_OTHER
        );
        if undefined_ok && entry.id != POSIX_ACL_UNDEFINED_ID {
            return Err(Error::invalid(format!(
                "POSIX ACL entry {index} tag {:#x} must hold the undefined id, not {}",
                entry.tag, entry.id
            )));
        }
        if !undefined_ok && entry.id == POSIX_ACL_UNDEFINED_ID {
            return Err(Error::invalid(format!(
                "POSIX ACL entry {index} tag {:#x} names no user or group",
                entry.tag
            )));
        }
        if matches!(entry.tag, ACL_USER | ACL_GROUP) {
            seen_named = true;
        }
        seen[slot] = true;
        previous_tag = entry.tag;
        previous_id = entry.id;
    }
    for (slot, name) in [(0usize, "owner"), (2usize, "group"), (5usize, "other")] {
        if !seen[slot] {
            return Err(Error::invalid(format!("POSIX ACL has no {name} entry")));
        }
    }
    if seen_named && !seen[4] {
        return Err(Error::invalid(
            "POSIX ACL names a user or group without its mask entry",
        ));
    }
    Ok(())
}

/// Encode POSIX ACL entries into Linux's xattr value after validating them
/// with the same rules [`decode_posix_acl`] applies to stored bytes.
pub fn encode_posix_acl(entries: &[PosixAclEntry]) -> Result<Vec<u8>, Error> {
    validate_posix_acl(entries)?;
    let mut out = Vec::with_capacity(4 + entries.len() * 8);
    out.extend_from_slice(&POSIX_ACL_VERSION.to_le_bytes());
    for entry in entries {
        out.extend_from_slice(&entry.tag.to_le_bytes());
        out.extend_from_slice(&entry.perm.to_le_bytes());
        out.extend_from_slice(&entry.id.to_le_bytes());
    }
    Ok(out)
}

/// The access ACL a new file or directory receives from its parent's
/// default ACL under POSIX.1e create rules: the creation mode's owner,
/// group and other permission bits mask the corresponding classes, a mask
/// entry receives the mode's group bits (so named entries keep their
/// default permissions behind it), and without a mask the owning group is
/// masked instead.
pub fn inherit_posix_acl(
    default: &[PosixAclEntry],
    mode: u32,
) -> Result<Vec<PosixAclEntry>, Error> {
    validate_posix_acl(default)?;
    let has_mask = default.iter().any(|entry| entry.tag == ACL_MASK);
    let mode = mode & 0o777;
    let owner = ((mode >> 6) & 7) as u16;
    let group = ((mode >> 3) & 7) as u16;
    let other = (mode & 7) as u16;
    let mut inherited = default.to_vec();
    for entry in &mut inherited {
        match entry.tag {
            ACL_USER_OBJ => entry.perm &= owner,
            ACL_MASK => entry.perm &= group,
            ACL_OTHER => entry.perm &= other,
            ACL_GROUP_OBJ if !has_mask => entry.perm &= group,
            _ => {}
        }
    }
    Ok(inherited)
}

/// The first unevaluated Linux policy attribute among `eas`, named as the
/// error or feature row names it.
pub fn unsupported_policy_ea(eas: &[Ea]) -> Option<&'static str> {
    for known in UNSUPPORTED_POLICY_EAS {
        if eas.iter().any(|ea| ea.name.eq_ignore_ascii_case(known)) {
            return std::str::from_utf8(known).ok();
        }
    }
    None
}

/// The type bits of a mode.
pub const S_IFMT: u32 = 0o170_000;
/// A regular file's type bits.
pub const S_IFREG: u32 = 0o100_000;
/// A directory's type bits.
pub const S_IFDIR: u32 = 0o040_000;
/// The permission bits, with set-user-ID, set-group-ID and sticky.
pub const PERMISSION_BITS: u32 = 0o7777;
/// A FIFO's type bits.
pub const S_IFIFO: u32 = 0o010_000;
/// A character device's type bits.
pub const S_IFCHR: u32 = 0o020_000;
/// A block device's type bits.
pub const S_IFBLK: u32 = 0o060_000;
/// A socket's type bits.
pub const S_IFSOCK: u32 = 0o140_000;

/// The WSL special-file kinds a file's `$REPARSE_POINT` tag names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecialKind {
    Fifo,
    Socket,
    CharacterDevice,
    BlockDevice,
}

impl SpecialKind {
    /// The WSL reparse tag that marks this special-file kind.
    pub fn reparse_tag(self) -> u32 {
        match self {
            Self::Fifo => crate::record_build::reparse_tag::LX_FIFO,
            Self::Socket => crate::record_build::reparse_tag::AF_UNIX,
            Self::CharacterDevice => crate::record_build::reparse_tag::LX_CHR,
            Self::BlockDevice => crate::record_build::reparse_tag::LX_BLK,
        }
    }

    /// The `$LXMOD` type bits for this kind.
    pub fn type_bits(self) -> u32 {
        match self {
            Self::Fifo => S_IFIFO,
            Self::Socket => S_IFSOCK,
            Self::CharacterDevice => S_IFCHR,
            Self::BlockDevice => S_IFBLK,
        }
    }

    /// Whether this kind carries a `$LXDEV` device number.
    pub fn has_device(self) -> bool {
        matches!(self, Self::CharacterDevice | Self::BlockDevice)
    }

    /// The special-file kind a WSL reparse tag names, or `None` for any other
    /// reparse point (a symbolic link or a non-WSL tag).
    pub fn from_reparse_tag(tag: u32) -> Option<Self> {
        match tag {
            crate::record_build::reparse_tag::LX_FIFO => Some(Self::Fifo),
            crate::record_build::reparse_tag::AF_UNIX => Some(Self::Socket),
            crate::record_build::reparse_tag::LX_CHR => Some(Self::CharacterDevice),
            crate::record_build::reparse_tag::LX_BLK => Some(Self::BlockDevice),
            _ => None,
        }
    }

    /// The kind's name as an error or a reader names it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Fifo => "FIFO",
            Self::Socket => "socket",
            Self::CharacterDevice => "character device",
            Self::BlockDevice => "block device",
        }
    }
}

/// The explicit mode for a special file of `kind`: permission bits alone take
/// the kind's type bits, and explicit type bits must name that kind.
pub fn checked_special_mode(mode: u32, kind: SpecialKind) -> Result<u32, Error> {
    if mode & !(S_IFMT | PERMISSION_BITS) != 0 {
        return Err(Error::invalid(format!(
            "mode {mode:#o} sets bits outside the file type and permissions"
        )));
    }
    match mode & S_IFMT {
        0 => Ok(mode | kind.type_bits()),
        t if t == kind.type_bits() => Ok(mode),
        t => Err(Error::invalid(format!(
            "mode {mode:#o} names type {t:#o}, but the special file is a {}",
            kind.name()
        ))),
    }
}

/// The bits `$LXDEV` reserves for a minor number, as Linux's `dev_t` does.
pub const LXDEV_MINOR_BITS: u32 = 20;
/// The largest major number `$LXDEV` can hold.
pub const LXDEV_MAX_MAJOR: u32 = (1 << (32 - LXDEV_MINOR_BITS)) - 1;
/// The largest minor number `$LXDEV` can hold.
pub const LXDEV_MAX_MINOR: u32 = (1 << LXDEV_MINOR_BITS) - 1;

/// `$LXDEV`'s 4 bytes for `major` and `minor`, Linux's device-number layout
/// (`MKDEV`): a little-endian `u32` with the major in the high 12 bits and
/// the minor in the low 20, as ntfs3 writes and reads it.
pub fn encode_lxdev(major: u32, minor: u32) -> Result<[u8; 4], Error> {
    if major > LXDEV_MAX_MAJOR {
        return Err(Error::invalid(format!(
            "device major {major} exceeds the {LXDEV_MAX_MAJOR} $LXDEV can hold"
        )));
    }
    if minor > LXDEV_MAX_MINOR {
        return Err(Error::invalid(format!(
            "device minor {minor} exceeds the {LXDEV_MAX_MINOR} $LXDEV can hold"
        )));
    }
    Ok((major.checked_shl(LXDEV_MINOR_BITS).unwrap_or(0) | minor).to_le_bytes())
}

/// Decode `$LXDEV`'s 4 bytes as `(major, minor)`; a wrong length is refused.
pub fn decode_lxdev(bytes: &[u8]) -> Result<(u32, u32), Error> {
    let bytes: [u8; 4] = bytes.try_into().map_err(|_| {
        Error::invalid(format!(
            "$LXDEV holds {} bytes; a device number holds 4 (major in the high 12 bits, minor in the low 20)",
            bytes.len()
        ))
    })?;
    let value = u32::from_le_bytes(bytes);
    Ok((value >> LXDEV_MINOR_BITS, value & LXDEV_MAX_MINOR))
}

/// A file's Linux ownership and mode. `None` is an attribute the file does
/// not carry: a reader then falls back to its own default for that field.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnixMetadata {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub mode: Option<u32>,
}

impl UnixMetadata {
    /// True when no field is set.
    pub fn is_empty(&self) -> bool {
        self.uid.is_none() && self.gid.is_none() && self.mode.is_none()
    }
}

/// A file's supported Linux inode flags in the private inode-flags store.
///
/// The stored value is a little-endian 32-bit bitmask: bit 0 immutable and
/// bit 1 append-only. Any other bit is refused rather than silently kept.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InodeFlags {
    pub immutable: bool,
    pub append_only: bool,
}

/// The private inode-flags bit for immutable (bit 0 of the stored bitmask).
pub const INODE_FLAG_IMMUTABLE: u32 = 1 << 0;
/// The private inode-flags bit for append-only (bit 1 of the stored bitmask).
pub const INODE_FLAG_APPEND_ONLY: u32 = 1 << 1;
/// The inode-flags bits this crate stores.
pub const INODE_FLAG_SUPPORTED: u32 = INODE_FLAG_IMMUTABLE | INODE_FLAG_APPEND_ONLY;

impl InodeFlags {
    /// Decode the supported bits, refusing bits this crate does not store.
    pub fn from_bits(bits: u32) -> Result<Self, Error> {
        let unknown = bits & !INODE_FLAG_SUPPORTED;
        if unknown != 0 {
            return Err(Error::refused(format!(
                "inode flags {unknown:#x} are not supported; only immutable and append-only are stored"
            )));
        }
        Ok(Self {
            immutable: bits & INODE_FLAG_IMMUTABLE != 0,
            append_only: bits & INODE_FLAG_APPEND_ONLY != 0,
        })
    }

    /// The little-endian bitmask stored in `$LINUXFLAGS`.
    pub fn bits(self) -> u32 {
        (if self.immutable {
            INODE_FLAG_IMMUTABLE
        } else {
            0
        }) | (if self.append_only {
            INODE_FLAG_APPEND_ONLY
        } else {
            0
        })
    }
}

fn decode_inode_flags_named(name: &[u8], bytes: &[u8]) -> Result<InodeFlags, Error> {
    let bytes: [u8; 4] = bytes.try_into().map_err(|_| {
        Error::invalid(format!(
            "{} holds {} bytes; an inode-flags attribute holds 4",
            String::from_utf8_lossy(name),
            bytes.len()
        ))
    })?;
    InodeFlags::from_bits(u32::from_le_bytes(bytes))
}

/// Decode an inode-flags attribute value into supported flags.
pub fn decode_inode_flags(bytes: &[u8]) -> Result<InodeFlags, Error> {
    decode_inode_flags_named(LINUXFLAGS, bytes)
}

/// Encode supported inode flags into the attribute value.
pub fn encode_inode_flags(flags: InodeFlags) -> [u8; 4] {
    flags.bits().to_le_bytes()
}

/// The supported inode flags carried by a file's EAs, or `None` when it
/// carries neither `$LXFLAGS` nor `$LINUXFLAGS`. Two stores that disagree
/// are refused rather than silently choosing one.
pub fn inode_flags_from_eas(eas: &[Ea]) -> Result<Option<InodeFlags>, Error> {
    let mut found: Option<(&[u8], InodeFlags)> = None;
    for ea in eas {
        if !ea.name.eq_ignore_ascii_case(LXFLAGS) && !ea.name.eq_ignore_ascii_case(LINUXFLAGS) {
            continue;
        }
        let decoded = decode_inode_flags_named(&ea.name, &ea.value)?;
        if let Some((previous_name, previous)) = found {
            if previous != decoded {
                return Err(Error::invalid(format!(
                    "{} and {} disagree on inode flags",
                    String::from_utf8_lossy(previous_name),
                    String::from_utf8_lossy(&ea.name)
                )));
            }
        } else {
            found = Some((&ea.name, decoded));
        }
    }
    Ok(found.map(|(_, flags)| flags))
}

/// The revision bits of Linux's `vfs_cap_data` `magic_etc` field.
const VFS_CAP_REVISION_MASK: u32 = 0xFF00_0000;
/// Linux's revision 2 `vfs_cap_data`: a 4-byte magic and two 8-byte data
/// sets, 20 bytes.
const VFS_CAP_REVISION_2: u32 = 0x0200_0000;
/// Linux's revision 3 `vfs_ns_cap_data`: revision 2 with a 4-byte root id,
/// 24 bytes.
const VFS_CAP_REVISION_3: u32 = 0x0300_0000;
/// The only defined flag in `magic_etc`: the capability is effective.
const VFS_CAP_FLAGS_EFFECTIVE: u32 = 0x0000_0001;

/// Validate a Linux `security.capability` value: revision 2 (20 bytes) or
/// revision 3 (24 bytes), with no flag other than the effective bit set.
pub fn validate_security_capability(bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() < 4 {
        return Err(Error::invalid(format!(
            "security.capability holds {} bytes; its magic needs 4",
            bytes.len()
        )));
    }
    let magic = u32::from_le_bytes(bytes[..4].try_into().expect("4 bytes"));
    let revision = magic & VFS_CAP_REVISION_MASK;
    let expected = match revision {
        VFS_CAP_REVISION_2 => 20,
        VFS_CAP_REVISION_3 => 24,
        other => {
            return Err(Error::invalid(format!(
                "security.capability revision {other:#010x} is not revision 2 or 3"
            )))
        }
    };
    if bytes.len() != expected {
        return Err(Error::invalid(format!(
            "security.capability revision {} holds {} bytes; it holds {expected}",
            revision >> 24,
            bytes.len()
        )));
    }
    let flags = magic & !VFS_CAP_REVISION_MASK;
    if flags & !VFS_CAP_FLAGS_EFFECTIVE != 0 {
        return Err(Error::invalid(format!(
            "security.capability flags {flags:#x} name bits other than the effective flag"
        )));
    }
    Ok(())
}

/// Validate a Linux `security.selinux` label: a non-empty string with an
/// optional single trailing NUL and no embedded NUL.
pub fn validate_security_selinux(bytes: &[u8]) -> Result<(), Error> {
    let body = bytes.strip_suffix(b"\0").unwrap_or(bytes);
    if body.is_empty() {
        return Err(Error::invalid("security.selinux label is empty"));
    }
    if body.contains(&0) {
        return Err(Error::invalid(
            "security.selinux label holds an embedded NUL",
        ));
    }
    Ok(())
}

/// A file's Linux `security.capability` value from its EAs, or `None` when
/// it carries none. A malformed stored value is refused by name.
pub fn security_capability_from_eas(eas: &[Ea]) -> Result<Option<Vec<u8>>, Error> {
    match eas
        .iter()
        .find(|ea| ea.name.eq_ignore_ascii_case(SECURITY_CAPABILITY))
    {
        Some(ea) => {
            validate_security_capability(&ea.value)?;
            Ok(Some(ea.value.clone()))
        }
        None => Ok(None),
    }
}

/// A file's Linux `security.selinux` label from its EAs, or `None` when it
/// carries none. A malformed stored label is refused by name.
pub fn security_selinux_from_eas(eas: &[Ea]) -> Result<Option<Vec<u8>>, Error> {
    match eas
        .iter()
        .find(|ea| ea.name.eq_ignore_ascii_case(SECURITY_SELINUX))
    {
        Some(ea) => {
            validate_security_selinux(&ea.value)?;
            Ok(Some(ea.value.clone()))
        }
        None => Ok(None),
    }
}

/// The ownership and mode a file's EAs carry.
///
/// A value of the wrong length is refused, naming the attribute: read as a
/// truncated or padded number it would hand a reader an owner nobody set.
pub fn from_eas(eas: &[Ea]) -> Result<UnixMetadata, Error> {
    let mut out = UnixMetadata::default();
    for ea in eas {
        let field = if ea.name.eq_ignore_ascii_case(LXUID) {
            &mut out.uid
        } else if ea.name.eq_ignore_ascii_case(LXGID) {
            &mut out.gid
        } else if ea.name.eq_ignore_ascii_case(LXMOD) {
            &mut out.mode
        } else {
            continue;
        };
        let bytes: [u8; 4] = ea.value.as_slice().try_into().map_err(|_| {
            Error::invalid(format!(
                "{} holds {} bytes; a WSL ownership or mode attribute holds 4",
                String::from_utf8_lossy(&ea.name),
                ea.value.len()
            ))
        })?;
        *field = Some(u32::from_le_bytes(bytes));
    }
    Ok(out)
}

/// The explicit mode after an ownership change, as Linux applies it on
/// `chown`/`chgrp`: set-user-ID is always cleared, and set-group-ID is
/// cleared only when group execute is set (otherwise set-group-ID is
/// mandatory locking, which Linux keeps).
pub(crate) fn strip_set_id(mode: u32) -> u32 {
    let clear = if mode & 0o0010 != 0 {
        0o4000 | 0o2000
    } else {
        0o4000
    };
    mode & !clear
}

/// The mode to store for a file of the given kind.
///
/// Permission bits alone take the file's type. Type bits must name the
/// file's own kind; any other type is refused, as is a bit outside the type
/// and permission fields.
pub fn checked_mode(mode: u32, is_dir: bool) -> Result<u32, Error> {
    if mode & !(S_IFMT | PERMISSION_BITS) != 0 {
        return Err(Error::invalid(format!(
            "mode {mode:#o} sets bits outside the file type and permissions"
        )));
    }
    let kind = if is_dir { S_IFDIR } else { S_IFREG };
    match mode & S_IFMT {
        0 => Ok(mode | kind),
        t if t == kind => Ok(mode),
        t if t == S_IFREG || t == S_IFDIR => Err(Error::invalid(format!(
            "mode {mode:#o} names a {}, but the file is a {}",
            if t == S_IFDIR {
                "directory"
            } else {
                "regular file"
            },
            if is_dir { "directory" } else { "regular file" }
        ))),
        _ => Err(Error::refused(format!(
            "mode {mode:#o} names a device, FIFO, socket or symbolic link, which needs a \
             WSL reparse point this crate does not write yet (#1196)"
        ))),
    }
}

/// Write the fields `meta` sets into `eas`, replacing any value already
/// there. A field that is `None` leaves its attribute as it is.
pub fn apply(meta: &UnixMetadata, eas: &mut Vec<Ea>) {
    for (name, value) in [(LXUID, meta.uid), (LXGID, meta.gid), (LXMOD, meta.mode)] {
        if let Some(value) = value {
            crate::ea_io::upsert(
                eas,
                Ea {
                    flags: 0,
                    name: name.to_vec(),
                    value: value.to_le_bytes().to_vec(),
                },
            );
        }
    }
}

/// `S-1-1-0`, Everyone: the one group every Windows access token holds.
const EVERYONE_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];

/// The most supplementary GIDs [`token_for`] accepts in its supplied list.
///
/// More than this is refused instead of truncated: dropping a group could
/// stop a deny ACE for that group from applying.
pub const MAX_SUPPLEMENTARY_GROUPS: usize = 1024;

/// An explicit mapping from Linux user and group IDs to Windows SIDs, and back.
///
/// A token is never guessed from an unmapped ID: every owner and group ID the
/// token must carry has to be named here, and one that is not is refused
/// rather than dropped or replaced by World. The reverse lookups return
/// `None` for a SID the mapping does not name. When an ID or a SID appears
/// more than once, the first entry added is the one each direction uses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SidMapping {
    users: Vec<(u32, Vec<u8>)>,
    groups: Vec<(u32, Vec<u8>)>,
}

impl SidMapping {
    /// An empty mapping.
    pub fn new() -> Self {
        Self::default()
    }

    /// Map `uid` to `sid`, in its binary form.
    pub fn with_user(mut self, uid: u32, sid: Vec<u8>) -> Self {
        self.users.push((uid, sid));
        self
    }

    /// Map `gid` to `sid`, in its binary form.
    pub fn with_group(mut self, gid: u32, sid: Vec<u8>) -> Self {
        self.groups.push((gid, sid));
        self
    }

    /// The Unix UID the mapping gives `sid`, or `None` when `sid` is unnamed.
    pub fn user_id(&self, sid: &[u8]) -> Option<u32> {
        self.users
            .iter()
            .find(|(_, mapped)| mapped.as_slice() == sid)
            .map(|(uid, _)| *uid)
    }

    /// The Unix GID the mapping gives `sid`, or `None` when `sid` is unnamed.
    pub fn group_id(&self, sid: &[u8]) -> Option<u32> {
        self.groups
            .iter()
            .find(|(_, mapped)| mapped.as_slice() == sid)
            .map(|(gid, _)| *gid)
    }

    pub(crate) fn user_sid(&self, uid: u32) -> Option<&[u8]> {
        self.users
            .iter()
            .find(|(mapped, _)| *mapped == uid)
            .map(|(_, sid)| sid.as_slice())
    }

    pub(crate) fn group_sid(&self, gid: u32) -> Option<&[u8]> {
        self.groups
            .iter()
            .find(|(mapped, _)| *mapped == gid)
            .map(|(_, sid)| sid.as_slice())
    }
}

/// The explicit access token for a file whose Linux metadata is `meta`.
///
/// The file's `$LXUID` becomes the token's user, and its `$LXGID` plus every
/// ID in `supplementary_gids` become its enabled group SIDs. Any ID with no
/// entry in `mapping` is refused, and more than
/// [`MAX_SUPPLEMENTARY_GROUPS`] supplied supplementary IDs are refused instead
/// of truncated, so neither produces a token that bypasses the policy a deny
/// ACE states.
pub fn token_for(
    meta: &UnixMetadata,
    mapping: &SidMapping,
    supplementary_gids: &[u32],
) -> Result<Token, Error> {
    use crate::access_check::SE_GROUP_ENABLED;

    if supplementary_gids.len() > MAX_SUPPLEMENTARY_GROUPS {
        return Err(Error::refused(format!(
            "{} supplementary GIDs exceed the supported maximum of {MAX_SUPPLEMENTARY_GROUPS}",
            supplementary_gids.len()
        )));
    }
    let uid = meta.uid.ok_or_else(|| {
        Error::refused("the file has no $LXUID, so no explicit token user can be mapped")
    })?;
    let user = mapping
        .user_sid(uid)
        .ok_or_else(|| Error::refused(format!("UID {uid} has no SID in the explicit mapping")))?
        .to_vec();

    let gid = meta.gid.ok_or_else(|| {
        Error::refused("the file has no $LXGID, so no explicit token group can be mapped")
    })?;
    let mut groups = Vec::with_capacity(2 + supplementary_gids.len());
    let mut seen_gids = Vec::with_capacity(1 + supplementary_gids.len());
    for gid in std::iter::once(gid).chain(supplementary_gids.iter().copied()) {
        if seen_gids.contains(&gid) {
            continue;
        }
        let sid = mapping
            .group_sid(gid)
            .ok_or_else(|| Error::refused(format!("GID {gid} has no SID in the explicit mapping")))?
            .to_vec();
        seen_gids.push(gid);
        groups.push((sid, SE_GROUP_ENABLED));
    }
    if !groups.iter().any(|(sid, _)| sid == &EVERYONE_SID) {
        groups.push((EVERYONE_SID.to_vec(), SE_GROUP_ENABLED));
    }

    Ok(Token {
        user,
        groups,
        mandatory_policy: crate::access_check::TOKEN_MANDATORY_POLICY_OFF,
        privileges: crate::access_check::Privileges::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ea(name: &[u8], value: &[u8]) -> Ea {
        Ea {
            flags: 0,
            name: name.to_vec(),
            value: value.to_vec(),
        }
    }

    #[test]
    fn reads_each_attribute_as_a_little_endian_u32() {
        let eas = [
            ea(b"USER.OTHER", b"x"),
            ea(LXUID, &1234u32.to_le_bytes()),
            ea(LXGID, &5678u32.to_le_bytes()),
            ea(LXMOD, &0o100_640u32.to_le_bytes()),
        ];
        assert_eq!(
            from_eas(&eas).unwrap(),
            UnixMetadata {
                uid: Some(1234),
                gid: Some(5678),
                mode: Some(0o100_640),
            }
        );
    }

    #[test]
    fn a_file_without_the_attributes_has_none() {
        let meta = from_eas(&[ea(b"USER.OTHER", b"x")]).unwrap();
        assert!(meta.is_empty());
    }

    #[test]
    fn a_value_of_the_wrong_length_is_refused_by_name() {
        for value in [&[7u8, 0][..], &[0u8; 8][..], &[][..]] {
            let err = from_eas(&[ea(LXUID, value)]).unwrap_err();
            assert!(err.message().contains("$LXUID"), "{}", err.message());
        }
    }

    #[test]
    fn apply_replaces_set_fields_and_keeps_the_rest() {
        let mut eas = vec![
            ea(LXUID, &1u32.to_le_bytes()),
            ea(LXGID, &2u32.to_le_bytes()),
            ea(b"USER.OTHER", b"x"),
        ];
        apply(
            &UnixMetadata {
                uid: Some(1000),
                gid: None,
                mode: Some(0o100_600),
            },
            &mut eas,
        );
        let meta = from_eas(&eas).unwrap();
        assert_eq!(meta.uid, Some(1000));
        assert_eq!(meta.gid, Some(2));
        assert_eq!(meta.mode, Some(0o100_600));
        assert!(eas.iter().any(|e| e.name == b"USER.OTHER"));
        assert!(eas.iter().all(|e| e.flags == 0));
    }

    #[test]
    fn permission_bits_take_the_file_type() {
        assert_eq!(checked_mode(0o640, false).unwrap(), 0o100_640);
        assert_eq!(checked_mode(0o2750, true).unwrap(), 0o042_750);
        assert_eq!(checked_mode(0o100_644, false).unwrap(), 0o100_644);
    }

    #[test]
    fn a_mode_of_another_kind_is_refused() {
        assert_eq!(
            checked_mode(0o040_755, false).unwrap_err().kind(),
            crate::error::Kind::Invalid
        );
        assert_eq!(
            checked_mode(0o100_644, true).unwrap_err().kind(),
            crate::error::Kind::Invalid
        );
        for special in [0o020_644, 0o060_644, 0o010_644, 0o140_644, 0o120_777] {
            assert_eq!(
                checked_mode(special, false).unwrap_err().kind(),
                crate::error::Kind::Refused,
                "{special:#o}"
            );
        }
        assert!(checked_mode(0o1_000_644, false).is_err());
    }

    fn sid(sub: &[u32], authority: u8) -> Vec<u8> {
        let mut b = vec![1, sub.len() as u8, 0, 0, 0, 0, 0, authority];
        for s in sub {
            b.extend_from_slice(&s.to_le_bytes());
        }
        b
    }

    fn ace(ace_type: u8, mask: u32, sid: &[u8]) -> Vec<u8> {
        let size = 8 + sid.len();
        let mut a = vec![ace_type, 0];
        a.extend_from_slice(&(size as u16).to_le_bytes());
        a.extend_from_slice(&mask.to_le_bytes());
        a.extend_from_slice(sid);
        a
    }

    /// A self-relative descriptor: owner `owner`, group `group`, and one DACL.
    fn descriptor(owner: &[u8], group: &[u8], aces: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0u8; 20];
        b[0] = 1;
        let owner_at = b.len() as u32;
        b.extend_from_slice(owner);
        let group_at = b.len() as u32;
        b.extend_from_slice(group);
        let dacl_at = b.len() as u32;
        let size: usize = 8 + aces.iter().map(Vec::len).sum::<usize>();
        b.extend_from_slice(&[2, 0]);
        b.extend_from_slice(&(size as u16).to_le_bytes());
        b.extend_from_slice(&(aces.len() as u16).to_le_bytes());
        b.extend_from_slice(&[0, 0]);
        for a in aces {
            b.extend_from_slice(a);
        }
        b[2..4].copy_from_slice(&(0x8000u16 | 0x4).to_le_bytes());
        b[4..8].copy_from_slice(&owner_at.to_le_bytes());
        b[8..12].copy_from_slice(&group_at.to_le_bytes());
        b[16..20].copy_from_slice(&dacl_at.to_le_bytes());
        b
    }

    #[test]
    fn an_explicit_id_mapping_builds_a_token_that_respects_deny_aces_on_supplementary_groups() {
        use crate::access_check::{access_check, Decision, GenericMapping};
        use crate::security_descriptor::SecurityDescriptor;

        let owner_sid = sid(&[21, 1, 2, 3, 1001], 5);
        let primary_sid = sid(&[21, 1, 2, 3, 513], 5);
        let supplementary_sid = sid(&[21, 1, 2, 3, 520], 5);
        let world = sid(&[0], 1);
        let mapping = SidMapping::new()
            .with_user(1000, owner_sid.clone())
            .with_group(100, primary_sid.clone())
            .with_group(200, supplementary_sid.clone());
        let meta = UnixMetadata {
            uid: Some(1000),
            gid: Some(100),
            mode: None,
        };
        let token = token_for(&meta, &mapping, &[200]).expect("every ID is mapped");
        assert_eq!(token.user, owner_sid);
        assert!(token.groups.iter().any(|(s, _)| *s == primary_sid));
        assert!(token.groups.iter().any(|(s, _)| *s == supplementary_sid));

        let sd = descriptor(
            &owner_sid,
            &primary_sid,
            &[ace(1, 0x2, &supplementary_sid), ace(0, 0x1f01ff, &world)],
        );
        let sd = SecurityDescriptor::parse(&sd).expect("descriptor parses");
        let decision = access_check(&sd, &token, 0x2, &GenericMapping::FILE).unwrap();
        assert_eq!(
            decision,
            Decision {
                granted: 0,
                allowed: false,
            },
            "the supplementary group's deny ACE must apply"
        );
        assert!(
            access_check(&sd, &token, 0x1, &GenericMapping::FILE)
                .unwrap()
                .allowed
        );
    }

    #[test]
    fn explicit_id_mapping_looks_up_both_directions_and_refuses_excessive_groups() {
        let owner_sid = sid(&[21, 1, 2, 3, 1001], 5);
        let primary_sid = sid(&[21, 1, 2, 3, 513], 5);
        let mapping = SidMapping::new()
            .with_user(1000, owner_sid.clone())
            .with_group(100, primary_sid.clone());
        assert_eq!(mapping.user_sid(1000), Some(owner_sid.as_slice()));
        assert_eq!(mapping.group_sid(100), Some(primary_sid.as_slice()));
        assert_eq!(mapping.user_id(&owner_sid), Some(1000));
        assert_eq!(mapping.group_id(&primary_sid), Some(100));
        assert_eq!(mapping.user_id(&primary_sid), None);
        assert_eq!(mapping.group_id(&owner_sid), None);
        assert_eq!(mapping.user_id(&sid(&[21, 1, 2, 3, 3001], 5)), None);
        assert_eq!(mapping.group_id(&sid(&[21, 1, 2, 3, 3002], 5)), None);

        let meta = UnixMetadata {
            uid: Some(1000),
            gid: Some(100),
            mode: None,
        };
        let mut at_limit = vec![100; MAX_SUPPLEMENTARY_GROUPS];
        at_limit.truncate(MAX_SUPPLEMENTARY_GROUPS);
        // The bound applies to the caller's supplied list, duplicates included.
        let token = token_for(&meta, &mapping, &at_limit).expect("the supported maximum builds");
        assert!(token.groups.iter().any(|(s, _)| *s == primary_sid));
        let mut excessive = at_limit;
        excessive.push(100);
        let err = token_for(&meta, &mapping, &excessive)
            .expect_err("more supplementary GIDs than supported are refused");
        assert_eq!(err.kind(), crate::error::Kind::Refused);
        assert!(
            err.to_string().contains("supplementary"),
            "the refusal names the excessive supplementary groups: {err}"
        );
    }

    #[test]
    fn unmapped_ids_are_refused_instead_of_bypassing_policy() {
        let mapping = SidMapping::new().with_user(1000, vec![1, 1, 0, 0, 0, 0, 0, 5]);
        assert!(token_for(
            &UnixMetadata {
                uid: Some(1000),
                gid: Some(100),
                mode: None,
            },
            &mapping,
            &[],
        )
        .is_err());
        assert!(token_for(
            &UnixMetadata {
                uid: Some(1001),
                gid: Some(100),
                mode: None,
            },
            &SidMapping::new()
                .with_user(1000, vec![1, 1, 0, 0, 0, 0, 0, 5])
                .with_group(100, vec![1, 1, 0, 0, 0, 0, 0, 5]),
            &[],
        )
        .is_err());
    }

    fn acl_entry(tag: u16, perm: u16, id: u32) -> PosixAclEntry {
        PosixAclEntry { tag, perm, id }
    }

    fn acl_bytes(entries: &[(u16, u16, u32)]) -> Vec<u8> {
        let mut out = POSIX_ACL_VERSION.to_le_bytes().to_vec();
        for (tag, perm, id) in entries {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&perm.to_le_bytes());
            out.extend_from_slice(&id.to_le_bytes());
        }
        out
    }

    #[test]
    fn posix_acl_entries_round_trip_entry_for_entry() {
        let entries = vec![
            acl_entry(ACL_USER_OBJ, 6, POSIX_ACL_UNDEFINED_ID),
            acl_entry(ACL_USER, 4, 1000),
            acl_entry(ACL_GROUP_OBJ, 4, POSIX_ACL_UNDEFINED_ID),
            acl_entry(ACL_GROUP, 2, 100),
            acl_entry(ACL_MASK, 6, POSIX_ACL_UNDEFINED_ID),
            acl_entry(ACL_OTHER, 0, POSIX_ACL_UNDEFINED_ID),
        ];
        let bytes = encode_posix_acl(&entries).expect("encode");
        assert_eq!(decode_posix_acl(&bytes).expect("decode"), entries);
        assert_eq!(
            bytes,
            acl_bytes(&[
                (ACL_USER_OBJ, 6, POSIX_ACL_UNDEFINED_ID),
                (ACL_USER, 4, 1000),
                (ACL_GROUP_OBJ, 4, POSIX_ACL_UNDEFINED_ID),
                (ACL_GROUP, 2, 100),
                (ACL_MASK, 6, POSIX_ACL_UNDEFINED_ID),
                (ACL_OTHER, 0, POSIX_ACL_UNDEFINED_ID),
            ])
        );
    }

    #[test]
    fn a_malformed_posix_acl_is_refused_whole() {
        let minimal = [
            (ACL_USER_OBJ, 6, POSIX_ACL_UNDEFINED_ID),
            (ACL_GROUP_OBJ, 4, POSIX_ACL_UNDEFINED_ID),
            (ACL_OTHER, 4, POSIX_ACL_UNDEFINED_ID),
        ];
        let mut bad_version = acl_bytes(&minimal);
        bad_version[..4].copy_from_slice(&1u32.to_le_bytes());
        let mut truncated = acl_bytes(&minimal);
        truncated.pop();
        let bad_perm = acl_bytes(&[
            (ACL_USER_OBJ, 9, POSIX_ACL_UNDEFINED_ID),
            (ACL_GROUP_OBJ, 4, POSIX_ACL_UNDEFINED_ID),
            (ACL_OTHER, 4, POSIX_ACL_UNDEFINED_ID),
        ]);
        let out_of_order = acl_bytes(&[
            (ACL_OTHER, 4, POSIX_ACL_UNDEFINED_ID),
            (ACL_USER_OBJ, 6, POSIX_ACL_UNDEFINED_ID),
            (ACL_GROUP_OBJ, 4, POSIX_ACL_UNDEFINED_ID),
        ]);
        let named_without_mask = acl_bytes(&[
            (ACL_USER_OBJ, 6, POSIX_ACL_UNDEFINED_ID),
            (ACL_USER, 4, 1000),
            (ACL_GROUP_OBJ, 4, POSIX_ACL_UNDEFINED_ID),
            (ACL_OTHER, 4, POSIX_ACL_UNDEFINED_ID),
        ]);
        let obj_with_id = acl_bytes(&[
            (ACL_USER_OBJ, 6, 5),
            (ACL_GROUP_OBJ, 4, POSIX_ACL_UNDEFINED_ID),
            (ACL_OTHER, 4, POSIX_ACL_UNDEFINED_ID),
        ]);
        let missing_other = acl_bytes(&[
            (ACL_USER_OBJ, 6, POSIX_ACL_UNDEFINED_ID),
            (ACL_GROUP_OBJ, 4, POSIX_ACL_UNDEFINED_ID),
        ]);
        for (name, bytes) in [
            ("version", bad_version),
            ("truncated", truncated),
            ("perm", bad_perm),
            ("order", out_of_order),
            ("mask", named_without_mask),
            ("id", obj_with_id),
            ("other", missing_other),
        ] {
            assert!(
                decode_posix_acl(&bytes).is_err(),
                "malformed ACL ({name}) must refuse"
            );
        }
    }

    #[test]
    fn a_created_child_inherits_its_parents_default_acl_masked_by_its_mode() {
        let named_mask = vec![
            acl_entry(ACL_USER_OBJ, 7, POSIX_ACL_UNDEFINED_ID),
            acl_entry(ACL_USER, 6, 1000),
            acl_entry(ACL_GROUP_OBJ, 5, POSIX_ACL_UNDEFINED_ID),
            acl_entry(ACL_GROUP, 4, 100),
            acl_entry(ACL_MASK, 7, POSIX_ACL_UNDEFINED_ID),
            acl_entry(ACL_OTHER, 4, POSIX_ACL_UNDEFINED_ID),
        ];
        let inherited = inherit_posix_acl(&named_mask, 0o640).expect("inherit");
        assert_eq!(
            inherited,
            vec![
                acl_entry(ACL_USER_OBJ, 6, POSIX_ACL_UNDEFINED_ID),
                acl_entry(ACL_USER, 6, 1000),
                acl_entry(ACL_GROUP_OBJ, 5, POSIX_ACL_UNDEFINED_ID),
                acl_entry(ACL_GROUP, 4, 100),
                acl_entry(ACL_MASK, 4, POSIX_ACL_UNDEFINED_ID),
                acl_entry(ACL_OTHER, 0, POSIX_ACL_UNDEFINED_ID),
            ],
            "mode bits mask owner, mask and other; named entries stay behind the mask"
        );
        assert!(
            decode_posix_acl(&encode_posix_acl(&inherited).expect("encode")).is_ok(),
            "the inherited ACL is a valid stored value"
        );

        let no_mask = vec![
            acl_entry(ACL_USER_OBJ, 7, POSIX_ACL_UNDEFINED_ID),
            acl_entry(ACL_GROUP_OBJ, 7, POSIX_ACL_UNDEFINED_ID),
            acl_entry(ACL_OTHER, 7, POSIX_ACL_UNDEFINED_ID),
        ];
        assert_eq!(
            inherit_posix_acl(&no_mask, 0o604).expect("inherit without mask"),
            vec![
                acl_entry(ACL_USER_OBJ, 6, POSIX_ACL_UNDEFINED_ID),
                acl_entry(ACL_GROUP_OBJ, 0, POSIX_ACL_UNDEFINED_ID),
                acl_entry(ACL_OTHER, 4, POSIX_ACL_UNDEFINED_ID),
            ],
            "without a mask the owning group takes the mode's group bits"
        );
    }
}
